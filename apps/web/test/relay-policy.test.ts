// SPDX-License-Identifier: BUSL-1.1
// Copyright (c) 2026 0xcf02. Licensed under the Business Source License 1.1.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { ComputeBudgetProgram, Keypair, PublicKey, SystemProgram, Transaction, TransactionInstruction } from '@solana/web3.js';
import {
  createAssociatedTokenAccountIdempotentInstruction,
  createAssociatedTokenAccountInstruction,
  createTransferInstruction,
  getAssociatedTokenAddressSync,
} from '@solana/spl-token';
import { Buffer } from 'buffer';
import { buildTransaction, decodeTransaction, PqWallet, PROGRAM_ID, serializeTransaction } from '@0xcf02/solana-pq';
import {
  checkPolicy,
  checkRelayerOutflow,
  initializeCount,
  checkV1Config,
  isVersioned,
  LIMITS,
  LOADER_V3,
  PolicyError,
  sponsoredRentLamports,
  walletStates,
} from '../src/lib/relay-policy';

const relayer = Keypair.generate().publicKey;
const wallet = PqWallet.fromMasterSeed(new Uint8Array(32).fill(5));
const dest = Keypair.generate().publicKey;
const rentFor = (space: number) => 890_880 + space * 6_960;
/** The route resolves state accounts on chain; here only `wallet` is initialized. */
const walletOfState = (s: PublicKey) => (s.equals(wallet.state) ? wallet.address : null);
const ctx = { relayer, pqProgram: PROGRAM_ID, rentFor, walletOfState };
const tx = (...ixs: TransactionInstruction[]) =>
  new Transaction({ feePayer: relayer, blockhash: '11111111111111111111111111111111', lastValidBlockHeight: 1 }).add(...ixs);
const ok = (t: Transaction) => assert.doesNotThrow(() => checkPolicy(t, ctx));
const denied = (t: Transaction, re: RegExp) =>
  assert.throws(() => checkPolicy(t, ctx), (e: unknown) => e instanceof PolicyError && re.test(e.message));

test('sponsors PQ wallet actions, initialize rent and bounded compute budget', () => {
  ok(tx(wallet.initializeInstruction(relayer)));
  ok(tx(wallet.transferSol({ epoch: 0, expirySlot: 1_000n, leaf: 0, destination: dest, lamports: 1n }).instruction));
  ok(
    tx(
      ComputeBudgetProgram.setComputeUnitLimit({ units: 300_000 }),
      ComputeBudgetProgram.setComputeUnitPrice({ microLamports: 1_000 }),
      wallet.execute({ epoch: 0, expirySlot: 1_000n, leaf: 1, instruction: SystemProgram.transfer({ fromPubkey: wallet.address, toPubkey: dest, lamports: 1 }) }).instruction,
    ),
  );
});

test('protocol v3 and v4: RotateRoot, ConfirmRotation, RevokeLeaves, GuardianEscape and SetEscapeDelay are sponsored', () => {
  const rot = wallet.rotateRoot({ epoch: 0, expirySlot: 1_000n });
  ok(tx(rot.instruction));
  ok(tx(wallet.confirmRotation({ epoch: 0, expirySlot: 1_000n }).instruction));
  ok(tx(wallet.revokeLeaves({ epoch: 0, expirySlot: 0n, leaf: 4, leaves: [5, 6] }).instruction));
  ok(tx(wallet.guardianEscape({ epoch: 0, expirySlot: 1_000n, leaf: 7, currentGuardian: dest }).instruction));
  // Protocol v4: SetEscapeDelay (tag 9); the wallet PDA, not the relayer, pays the policy rent.
  ok(tx(wallet.setEscapeDelay({ epoch: 0, expirySlot: 1_000n, leaf: 8, guardian: dest, delaySecs: 86_400n }).instruction));
  // A tag past the protocol is still refused.
  const unknown = wallet.initializeInstruction(relayer);
  unknown.data = Buffer.from([10]);
  denied(tx(unknown), /unknown PQ wallet instruction/);
});

test('refuses the relayer anywhere it could be spent', () => {
  // A PQ-signed Execute whose inner instruction spends the relayer (its
  // signature would extend to the CPI).
  const drain = SystemProgram.transfer({ fromPubkey: relayer, toPubkey: dest, lamports: 1_000_000_000 });
  denied(tx(wallet.execute({ epoch: 0, expirySlot: 1_000n, leaf: 2, instruction: drain }).instruction), /relayer/);
  denied(tx(drain), /CreateAccount/);
  // Relayer as destination or extra account of a wallet action.
  denied(tx(wallet.transferSol({ epoch: 0, expirySlot: 1_000n, leaf: 3, destination: relayer, lamports: 1n }).instruction), /relayer/);
  // Relayer as Initialize payer at another index.
  const init = wallet.initializeInstruction(dest);
  init.keys.push({ pubkey: relayer, isSigner: false, isWritable: true });
  denied(tx(init), /relayer/);
});

test('refuses unknown programs, other fee payers and expensive budgets', () => {
  const token = createTransferInstruction(dest, dest, relayer, 1);
  denied(tx(token), /not sponsored/);
  const other = tx(wallet.initializeInstruction(relayer));
  other.feePayer = dest;
  denied(other, /fee payer/);
  denied(tx(ComputeBudgetProgram.setComputeUnitLimit({ units: 1_400_000 }), wallet.initializeInstruction(relayer)), /limit/);
  denied(tx(ComputeBudgetProgram.setComputeUnitPrice({ microLamports: 5_000_000 }), wallet.initializeInstruction(relayer)), /price/);
  denied(tx(ComputeBudgetProgram.setComputeUnitLimit({ units: 1_000 })), /only Solana PQ Wallet/);
});

test('governance buffers: small loader-v3 buffers at the rent minimum only', () => {
  const buffer = Keypair.generate().publicKey;
  const create = (space: number, lamports: number, owner = LOADER_V3) =>
    SystemProgram.createAccount({ fromPubkey: relayer, newAccountPubkey: buffer, lamports, space, programId: owner });
  const init = initBuffer(buffer, wallet.address, wallet.state);
  ok(tx(create(37, rentFor(37)), init));
  denied(tx(create(37, rentFor(37) + 1), init), /rent/);
  denied(tx(create(10_000, rentFor(10_000)), init), /too large/);
  denied(tx(create(37, rentFor(37), SystemProgram.programId), init), /loader-v3/);
  const write = new TransactionInstruction({ programId: LOADER_V3, keys: init.keys, data: Buffer.from([1, 0, 0, 0]) });
  denied(tx(write), /InitializeBuffer/);
});

test('associated token accounts: relayer only as rent payer', () => {
  const mint = Keypair.generate().publicKey;
  const ata = getAssociatedTokenAddressSync(mint, dest, true);
  const transfer = wallet.transferToken({ epoch: 0, expirySlot: 1_000n, leaf: 4, mint, destination: ata, amount: 1n, decimals: 0 }).instruction;
  ok(tx(createAssociatedTokenAccountIdempotentInstruction(relayer, ata, dest, mint), transfer));
  denied(tx(createAssociatedTokenAccountIdempotentInstruction(relayer, ata, relayer, mint)), /rent payer/);
});

// ------------------------------------------------- SR-03 (security review)

function initBuffer(buffer: PublicKey, authority: PublicKey, state?: PublicKey) {
  return new TransactionInstruction({
    programId: LOADER_V3,
    keys: [
      { pubkey: buffer, isSigner: false, isWritable: true },
      { pubkey: authority, isSigner: false, isWritable: false },
      ...(state ? [{ pubkey: state, isSigner: false, isWritable: false }] : []),
    ],
    data: Buffer.from([0, 0, 0, 0]),
  });
}
const createBuffer = (buffer: PublicKey, space = 64) =>
  SystemProgram.createAccount({ fromPubkey: relayer, newAccountPubkey: buffer, lamports: rentFor(space), space, programId: LOADER_V3 });

test('SR-03: the rent-recovery transaction from the review (attacker buffer authority, four attacker ATAs) is refused', () => {
  const attacker = Keypair.generate().publicKey;
  const buffer = Keypair.generate().publicKey;
  const atas = Array.from({ length: 4 }, () => {
    const mint = Keypair.generate().publicKey;
    return createAssociatedTokenAccountInstruction(relayer, getAssociatedTokenAddressSync(mint, attacker), attacker, mint);
  });
  denied(tx(createBuffer(buffer), initBuffer(buffer, attacker), ...atas), /buffer authority must be a PQ wallet PDA/);
  // Each half on its own is refused as well.
  denied(tx(createBuffer(buffer), initBuffer(buffer, attacker)), /PQ wallet PDA/);
  denied(tx(wallet.transferSol({ epoch: 0, expirySlot: 1_000n, leaf: 9, destination: dest, lamports: 1n }).instruction, atas[0]!), /token account must belong to a PQ wallet/);
});

test('SR-03: a sponsored buffer authority must be a PQ wallet PDA, proven by its state account or a PQ action', () => {
  const buffer = Keypair.generate().publicKey;
  ok(tx(createBuffer(buffer), initBuffer(buffer, wallet.address, wallet.state)));
  // A state account that is not this authority's (or not a PQ wallet at all).
  const other = PqWallet.fromMasterSeed(new Uint8Array(32).fill(8));
  denied(tx(createBuffer(buffer), initBuffer(buffer, other.address, wallet.state)), /PQ wallet PDA/);
  denied(tx(createBuffer(buffer), initBuffer(buffer, other.address, other.state)), /PQ wallet PDA/);
  denied(tx(createBuffer(buffer), initBuffer(buffer, wallet.address)), /PQ wallet PDA/);
  // Proven by a PQ-signed action of that wallet in the same transaction.
  const act = wallet.execute({ epoch: 0, expirySlot: 1_000n, leaf: 3, instruction: SystemProgram.transfer({ fromPubkey: wallet.address, toPubkey: dest, lamports: 1 }) });
  ok(tx(createBuffer(buffer), initBuffer(buffer, wallet.address), act.instruction));
});

test('SR-03: every account the relayer funds must be initialized as a buffer in the same transaction', () => {
  const buffer = Keypair.generate().publicKey;
  const pq = wallet.transferSol({ epoch: 0, expirySlot: 1_000n, leaf: 10, destination: dest, lamports: 1n }).instruction;
  // An uninitialized loader-v3 account can be closed by anyone, rent included.
  denied(tx(createBuffer(buffer), pq), /must be initialized as a buffer/);
  const elsewhere = Keypair.generate().publicKey;
  denied(tx(createBuffer(buffer), initBuffer(elsewhere, wallet.address, wallet.state)), /must be initialized as a buffer/);
});

test('SR-03: sponsored token accounts only for an acting PQ wallet or the destination of its TransferToken', () => {
  const mint = Keypair.generate().publicKey;
  const attacker = Keypair.generate().publicKey;
  const own = getAssociatedTokenAddressSync(mint, wallet.address, true);
  const send = wallet.transferSol({ epoch: 0, expirySlot: 1_000n, leaf: 11, destination: dest, lamports: 1n }).instruction;
  ok(tx(createAssociatedTokenAccountIdempotentInstruction(relayer, own, wallet.address, mint), send));
  const theirs = getAssociatedTokenAddressSync(mint, attacker);
  denied(tx(createAssociatedTokenAccountIdempotentInstruction(relayer, theirs, attacker, mint), send), /token account must belong/);
  const pay = wallet.transferToken({ epoch: 0, expirySlot: 1_000n, leaf: 12, mint, destination: theirs, amount: 1n, decimals: 0 }).instruction;
  ok(tx(createAssociatedTokenAccountIdempotentInstruction(relayer, theirs, attacker, mint), pay));
  // An Initialize is not a PQ-signed action: it proves no wallet.
  denied(tx(createAssociatedTokenAccountIdempotentInstruction(relayer, theirs, attacker, mint), wallet.initializeInstruction(relayer)), /token account/);
});

test('SR-03: the relayer may lose at most the fee plus the listed rent in simulation, and rent is counted', () => {
  const buffer = Keypair.generate().publicKey;
  const rent = sponsoredRentLamports(tx(createBuffer(buffer), initBuffer(buffer, wallet.address, wallet.state), wallet.initializeInstruction(relayer)), {
    pqProgram: PROGRAM_ID,
    stateRent: 1_000,
    tokenAccountRent: 2_000,
  });
  assert.equal(rent, rentFor(64) + 1_000);
  assert.equal(checkRelayerOutflow({ preLamports: 1_000_000, postLamports: 995_000, allowedLamports: 5_000 }), 5_000);
  assert.throws(() => checkRelayerOutflow({ preLamports: 1_000_000, postLamports: 994_999, allowedLamports: 5_000 }), PolicyError);
  assert.throws(() => checkRelayerOutflow({ preLamports: 1_000_000, postLamports: null, allowedLamports: 5_000 }), /did not report/);
  const big = LIMITS.maxRelayerOutflowLamports + 1;
  assert.throws(() => checkRelayerOutflow({ preLamports: big, postLamports: 0, allowedLamports: big }), /would take/);
});

test('versioned transactions are detected', () => {
  const legacy = tx(wallet.initializeInstruction(relayer)).serialize({ requireAllSignatures: false, verifySignatures: false });
  assert.equal(isVersioned(legacy), false);
  const v0 = Uint8Array.from(legacy);
  v0[1 + 64] = 0x80;
  assert.equal(isVersioned(v0), true);
});

test('priority fees are capped low so on-chain reverts cost the relayer little', () => {
  const init = wallet.initializeInstruction(relayer);
  ok(tx(ComputeBudgetProgram.setComputeUnitPrice({ microLamports: LIMITS.maxComputeUnitPriceMicroLamports }), init));
  denied(tx(ComputeBudgetProgram.setComputeUnitPrice({ microLamports: LIMITS.maxComputeUnitPriceMicroLamports + 1 }), init), /price/);
  const maxPriorityLamports = (LIMITS.maxComputeUnitPriceMicroLamports * LIMITS.maxComputeUnitLimit) / 1e6;
  assert.ok(maxPriorityLamports <= 500, `priority fee cap ${maxPriorityLamports} lamports`);
});

test('per-wallet budgets key on the state PDA of every PQ instruction', () => {
  const other = PqWallet.fromMasterSeed(new Uint8Array(32).fill(6));
  const state = wallet.state.toBase58();
  assert.deepEqual(walletStates(tx(wallet.initializeInstruction(relayer)), PROGRAM_ID), [state]);
  assert.deepEqual(walletStates(tx(wallet.transferSol({ epoch: 0, expirySlot: 1_000n, leaf: 0, destination: dest, lamports: 1n }).instruction), PROGRAM_ID), [state]);
  assert.deepEqual(walletStates(tx(other.rotateRoot({ epoch: 0 }).instruction), PROGRAM_ID), [other.state.toBase58()]);
  assert.deepEqual(walletStates(tx(ComputeBudgetProgram.setComputeUnitLimit({ units: 1 })), PROGRAM_ID), []);
  assert.equal(initializeCount(tx(wallet.initializeInstruction(relayer), other.initializeInstruction(relayer)), PROGRAM_ID), 2);
  assert.equal(initializeCount(tx(wallet.transferSol({ epoch: 0, expirySlot: 1_000n, leaf: 0, destination: dest, lamports: 1n }).instruction), PROGRAM_ID), 0);
});

// ---------------------------------------------------------------- gap 6: v0 / v1

test('v1: the config mask is held to the Compute Budget caps', () => {
  assert.throws(() => checkV1Config(undefined), /compute-unit limit must be set/);
  assert.throws(() => checkV1Config({ computeUnitLimit: 400_001 }), /above 400000/);
  assert.throws(() => checkV1Config({ computeUnitLimit: 200_000, priorityFeeLamports: 401n }), /priority fee/);
  assert.throws(() => checkV1Config({ computeUnitLimit: 200_000, heapSize: 512 * 1024 }), /heap/);
  checkV1Config({ computeUnitLimit: 400_000, loadedAccountsDataSizeLimit: 256 * 1024, priorityFeeLamports: 400n });
});

test('v1: a decoded PQ transfer passes the same policy as its legacy form', () => {
  const wallet = PqWallet.fromMasterSeed(new Uint8Array(32).fill(61));
  const action = wallet.transferSol({ epoch: 0, expirySlot: 1_000n, leaf: 0, destination: Keypair.generate().publicKey, lamports: 1n });
  const built = buildTransaction([action.instruction], { format: 'v1', feePayer: relayer, recentBlockhash: relayer.toBase58() });
  const decoded = decodeTransaction(serializeTransaction(built));
  checkPolicy(decoded, { relayer, pqProgram: PROGRAM_ID, rentFor: () => 0 });
  checkV1Config(decoded.v1Config);
  // A v1 transaction paid by someone else is still refused.
  const other = buildTransaction([action.instruction], { format: 'v1', feePayer: Keypair.generate().publicKey, recentBlockhash: relayer.toBase58() });
  assert.throws(() => checkPolicy(decodeTransaction(serializeTransaction(other)), { relayer, pqProgram: PROGRAM_ID, rentFor: () => 0 }), /fee payer/);
});

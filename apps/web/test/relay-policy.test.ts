// SPDX-License-Identifier: BUSL-1.1
// Copyright (c) 2026 0xcf02. Licensed under the Business Source License 1.1.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { ComputeBudgetProgram, Keypair, PublicKey, SystemProgram, Transaction, TransactionInstruction } from '@solana/web3.js';
import { createAssociatedTokenAccountIdempotentInstruction, createTransferInstruction } from '@solana/spl-token';
import { Buffer } from 'buffer';
import { PqWallet, PROGRAM_ID } from '@0xcf02/solana-pq';
import { checkPolicy, initializeCount, isVersioned, LIMITS, LOADER_V3, PolicyError, walletStates } from '../src/lib/relay-policy';

const relayer = Keypair.generate().publicKey;
const wallet = PqWallet.fromMasterSeed(new Uint8Array(32).fill(5));
const dest = Keypair.generate().publicKey;
const rentFor = (space: number) => 890_880 + space * 6_960;
const ctx = { relayer, pqProgram: PROGRAM_ID, rentFor };
const tx = (...ixs: TransactionInstruction[]) =>
  new Transaction({ feePayer: relayer, blockhash: '11111111111111111111111111111111', lastValidBlockHeight: 1 }).add(...ixs);
const ok = (t: Transaction) => assert.doesNotThrow(() => checkPolicy(t, ctx));
const denied = (t: Transaction, re: RegExp) =>
  assert.throws(() => checkPolicy(t, ctx), (e: unknown) => e instanceof PolicyError && re.test(e.message));

test('sponsors PQ wallet actions, initialize rent and bounded compute budget', () => {
  ok(tx(wallet.initializeInstruction(relayer)));
  ok(tx(wallet.transferSol({ epoch: 0, leaf: 0, destination: dest, lamports: 1n }).instruction));
  ok(
    tx(
      ComputeBudgetProgram.setComputeUnitLimit({ units: 300_000 }),
      ComputeBudgetProgram.setComputeUnitPrice({ microLamports: 1_000 }),
      wallet.execute({ epoch: 0, leaf: 1, instruction: SystemProgram.transfer({ fromPubkey: wallet.address, toPubkey: dest, lamports: 1 }) }).instruction,
    ),
  );
});

test('refuses the relayer anywhere it could be spent', () => {
  // A PQ-signed Execute whose inner instruction spends the relayer (its
  // signature would extend to the CPI).
  const drain = SystemProgram.transfer({ fromPubkey: relayer, toPubkey: dest, lamports: 1_000_000_000 });
  denied(tx(wallet.execute({ epoch: 0, leaf: 2, instruction: drain }).instruction), /relayer/);
  denied(tx(drain), /CreateAccount/);
  // Relayer as destination or extra account of a wallet action.
  denied(tx(wallet.transferSol({ epoch: 0, leaf: 3, destination: relayer, lamports: 1n }).instruction), /relayer/);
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
  const init = new TransactionInstruction({
    programId: LOADER_V3,
    keys: [
      { pubkey: buffer, isSigner: false, isWritable: true },
      { pubkey: wallet.address, isSigner: false, isWritable: false },
    ],
    data: Buffer.from([0, 0, 0, 0]),
  });
  ok(tx(create(37, rentFor(37)), init));
  denied(tx(create(37, rentFor(37) + 1), init), /rent/);
  denied(tx(create(10_000, rentFor(10_000)), init), /too large/);
  denied(tx(create(37, rentFor(37), SystemProgram.programId), init), /loader-v3/);
  const write = new TransactionInstruction({ programId: LOADER_V3, keys: init.keys, data: Buffer.from([1, 0, 0, 0]) });
  denied(tx(write), /InitializeBuffer/);
});

test('associated token accounts: relayer only as rent payer', () => {
  const mint = Keypair.generate().publicKey;
  const ata = new PublicKey(new Uint8Array(32).fill(9));
  ok(tx(createAssociatedTokenAccountIdempotentInstruction(relayer, ata, dest, mint), wallet.initializeInstruction(relayer)));
  denied(tx(createAssociatedTokenAccountIdempotentInstruction(relayer, ata, relayer, mint)), /rent payer/);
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
  assert.deepEqual(walletStates(tx(wallet.transferSol({ epoch: 0, leaf: 0, destination: dest, lamports: 1n }).instruction), PROGRAM_ID), [state]);
  assert.deepEqual(walletStates(tx(other.rotateRoot({ epoch: 0 }).instruction), PROGRAM_ID), [other.state.toBase58()]);
  assert.deepEqual(walletStates(tx(ComputeBudgetProgram.setComputeUnitLimit({ units: 1 })), PROGRAM_ID), []);
  assert.equal(initializeCount(tx(wallet.initializeInstruction(relayer), other.initializeInstruction(relayer)), PROGRAM_ID), 2);
  assert.equal(initializeCount(tx(wallet.transferSol({ epoch: 0, leaf: 0, destination: dest, lamports: 1n }).instruction), PROGRAM_ID), 0);
});

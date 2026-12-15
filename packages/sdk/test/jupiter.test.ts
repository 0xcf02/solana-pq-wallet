import { test } from 'node:test';
import assert from 'node:assert/strict';
import { Keypair, PublicKey, SystemProgram, TransactionInstruction } from '@solana/web3.js';
import { Buffer } from 'buffer';
import { anchorDiscriminator, decodeJupiterSwap, JUPITER_V6_PROGRAM } from '../src/jupiter.js';
import { estimateExecuteTransactionBytes } from '../src/budget.js';
import { inspectWalletInstruction } from '../src/inspect.js';
import { PqWallet } from '../src/wallet.js';
import { TX_PACKET_LIMIT } from '../src/constants.js';
import { wireSize } from '../src/client.js';
import { Transaction } from '@solana/web3.js';

const jup = (hex: string, accounts = 4) =>
  new TransactionInstruction({
    programId: JUPITER_V6_PROGRAM,
    keys: Array.from({ length: accounts }, () => ({ pubkey: Keypair.generate().publicKey, isSigner: false, isWritable: true })),
    data: Buffer.from(hex, 'hex'),
  });

// Instruction data captured from Jupiter v6 mainnet transactions (December 15, 2026).
const ROUTE_V1 = 'e517cb977ae3ad2a0100000026640001cdc8a800000000002853090000000000640000';
const ROUTE_V2_FEE_50 = 'bb64facc31c4af14a03422f3000000008ca2cf010000000056043200000001000000c20010270001';
const ROUTE_V2_TWO_STEPS = 'bb64facc31c4af143b9f1300000000009ea0130000000000000000000000020000009701102700014b0000000010270100';

test('anchor discriminators match the mainnet instruction prefixes', () => {
  assert.equal(Buffer.from(anchorDiscriminator('route')).toString('hex'), 'e517cb977ae3ad2a');
  assert.equal(Buffer.from(anchorDiscriminator('route_v2')).toString('hex'), 'bb64facc31c4af14');
});

test('decodes a v1 route: fee and slippage from the tail', () => {
  const d = decodeJupiterSwap(jup(ROUTE_V1))!;
  assert.equal(d.instruction, 'route');
  assert.equal(d.platformFeeBps, 0);
  assert.equal(d.slippageBps, 100);
  assert.equal(d.routeSteps, 1);
  assert.equal(d.amount, 0xa8c8cdn);
  assert.equal(d.quotedAmount, 0x095328n);
  assert.equal(d.swapMode, 'ExactIn');
});

test('decodes a v2 route with a 50 bps integrator fee', () => {
  const d = decodeJupiterSwap(jup(ROUTE_V2_FEE_50))!;
  assert.equal(d.instruction, 'route_v2');
  assert.equal(d.platformFeeBps, 50);
  assert.equal(d.slippageBps, 1110);
  assert.equal(d.positiveSlippageBps, 0);
  assert.equal(d.routeSteps, 1);
  assert.equal(d.amount, 0xf32234a0n);
  assert.equal(decodeJupiterSwap(jup(ROUTE_V2_TWO_STEPS))!.routeSteps, 2);
});

test('ignores other programs, unknown instructions and truncated data', () => {
  assert.equal(decodeJupiterSwap(SystemProgram.transfer({ fromPubkey: PublicKey.default, toPubkey: PublicKey.default, lamports: 1 })), null);
  assert.equal(decodeJupiterSwap(jup('e445a52e51cb9a1d0000')), null);
  assert.equal(decodeJupiterSwap(jup(ROUTE_V2_FEE_50.slice(0, 40))), null);
});

test('the P4 review still grades a Jupiter swap as an unverified CPI that needs acknowledgment', () => {
  const wallet = Keypair.generate().publicKey;
  const f = inspectWalletInstruction(jup(ROUTE_V2_FEE_50), wallet);
  assert.equal(f[0]!.level, 'high');
  assert.match(f[0]!.title, /Unverified CPI/);
});

test('execute budget equals the real signed transaction size', () => {
  const w = PqWallet.fromMasterSeed(new Uint8Array(32).fill(9));
  const feePayer = Keypair.generate().publicKey;
  const inner = SystemProgram.transfer({ fromPubkey: w.address, toPubkey: Keypair.generate().publicKey, lamports: 5 });
  const action = w.execute({ epoch: 0, expirySlot: 1_000n, leaf: 3, instruction: inner });
  const real = new Transaction({ feePayer, blockhash: PublicKey.default.toBase58(), lastValidBlockHeight: 0 }).add(action.instruction);
  const b = estimateExecuteTransactionBytes({ instruction: inner, wallet: w.address, state: w.state, feePayer });
  assert.equal(b.txBytes, wireSize(real));
  assert.ok(b.fits);
  assert.equal(b.headroom, TX_PACKET_LIMIT - b.txBytes);
});

test('execute budget refuses more than 16 inner accounts and oversized transactions', () => {
  const many = jup(ROUTE_V2_FEE_50, 20);
  const b = estimateExecuteTransactionBytes({ instruction: many });
  assert.equal(b.fits, false);
  assert.ok(b.reasons.some((r) => /at most 16/.test(r)));
  const big = new TransactionInstruction({ programId: JUPITER_V6_PROGRAM, keys: [], data: Buffer.alloc(700) });
  const b2 = estimateExecuteTransactionBytes({ instruction: big });
  assert.equal(b2.fits, false);
  assert.ok(b2.reasons.some((r) => /1232-byte|1,232/.test(r) || /packet limit/.test(r)));
});

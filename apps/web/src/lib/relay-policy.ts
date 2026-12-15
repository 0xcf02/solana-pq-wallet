// SPDX-License-Identifier: BUSL-1.1
// Copyright (c) 2026 0xcf02. Licensed under the Business Source License 1.1
// (see LICENSE-BSL at the repository root). Change Date: 2030-12-16.
// Change License: Apache-2.0.
/**
 * Sponsorship policy of the Devnet relayer (paymaster).
 *
 * The relayer signs as fee payer, and a fee payer's signature makes it a
 * signer of *every* instruction that lists it. The policy therefore allows a
 * short list of programs and instruction shapes, and refuses the relayer's
 * key in any position where a program could move its lamports, except the
 * bounded rent payments listed below.
 */
import { ComputeBudgetProgram, PublicKey, SystemProgram, Transaction, type TransactionInstruction } from '@solana/web3.js';

export const LOADER_V3 = new PublicKey('BPFLoaderUpgradeab1e11111111111111111111111');
export const ATA_PROGRAM = new PublicKey('ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL');
export const TOKEN_PROGRAMS = [
  new PublicKey('TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA'),
  new PublicKey('TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb'),
];

export const LIMITS = {
  maxSignatures: 3,
  maxInstructions: 6,
  maxComputeUnitLimit: 400_000,
  /**
   * Priority fee cap: 1,000 micro-lamports per CU, at most 400 lamports at
   * the 400k CU limit, below a tenth of the 5,000-lamport base fee. A
   * transaction that passes simulation and then reverts on chain therefore
   * costs the relayer little more than its base fee.
   */
  maxComputeUnitPriceMicroLamports: 1_000,
  /** Largest account the relayer may create (an empty loader-v3 buffer is 37 bytes). */
  maxCreatedAccountSpace: 64,
  pqWalletTags: [0, 1, 2, 3, 4, 5],
};

/** Sponsorship budgets enforced by the route (per server instance, in memory). */
export const CAPS = {
  /** Any transaction, per client IP. */
  txPerIp: { max: 40, windowMs: 10 * 60_000 },
  /** Sponsored (simulation-passing) transactions per PQ wallet. */
  txPerWallet: { max: 20, windowMs: 10 * 60_000 },
  /** Sponsored `Initialize` (relayer pays the state account's rent, 659,200 lamports) per client IP. */
  initializePerIp: { max: 3, windowMs: 60 * 60_000 },
  /** Sponsored `Initialize`, all clients together. */
  initializeGlobal: { max: 60, windowMs: 60 * 60_000 },
  /** Sponsored transactions, all clients together. */
  txGlobal: { max: 600, windowMs: 60 * 60_000 },
};

export const POLICY_SUMMARY = [
  'Fee payer must be the relayer; legacy transactions only; at most 3 signatures and 6 instructions.',
  'Solana PQ Wallet instructions: the relayer may only appear as the rent payer of Initialize.',
  'Compute Budget: unit limit <= 400,000, unit price <= 1,000 micro-lamports (priority fee <= 400 lamports).',
  'System CreateAccount: only loader-v3 buffers of <= 64 bytes, rent-exempt minimum only.',
  'Loader-v3: InitializeBuffer only (the PQ wallet becomes the buffer authority).',
  'Associated Token Account: Create / CreateIdempotent with the relayer as rent payer only.',
  'Every sponsored transaction is simulated with signature verification before broadcast.',
  'Budgets: 40 transactions per IP per 10 min, 20 sponsored transactions per PQ wallet per 10 min, 3 sponsored Initialize per IP per hour.',
];

export class PolicyError extends Error {}

const fail = (msg: string): never => {
  throw new PolicyError(msg);
};

function keyIndexes(ix: TransactionInstruction, key: PublicKey): number[] {
  const out: number[] = [];
  ix.keys.forEach((k, i) => k.pubkey.equals(key) && out.push(i));
  return out;
}

/** True when the serialized message is a versioned (v0) message. */
export function isVersioned(wire: Uint8Array): boolean {
  // shortvec signature count, then 64 bytes per signature, then the message.
  let n = 0;
  let shift = 0;
  let i = 0;
  for (;;) {
    const b = wire[i++]!;
    n |= (b & 0x7f) << shift;
    if ((b & 0x80) === 0) break;
    shift += 7;
    if (i > 3) return true;
  }
  const first = wire[i + 64 * n];
  return first === undefined || (first & 0x80) !== 0;
}

/**
 * Throws `PolicyError` unless `tx` may be sponsored. `rentFor(space)` must
 * return the rent-exempt minimum for an account of `space` bytes.
 */
export function checkPolicy(
  tx: Transaction,
  ctx: { relayer: PublicKey; pqProgram: PublicKey; rentFor: (space: number) => number },
): void {
  const { relayer, pqProgram } = ctx;
  if (!tx.feePayer?.equals(relayer)) fail('fee payer must be the relayer');
  if (tx.signatures.length > LIMITS.maxSignatures) fail(`at most ${LIMITS.maxSignatures} signatures`);
  if (tx.instructions.length === 0 || tx.instructions.length > LIMITS.maxInstructions) {
    fail(`1 to ${LIMITS.maxInstructions} instructions`);
  }
  let hasPqInstruction = false;

  for (const [n, ix] of tx.instructions.entries()) {
    const at = (msg: string) => fail(`instruction ${n}: ${msg}`);
    const relayerAt = keyIndexes(ix, relayer);
    const data = ix.data;

    if (ix.programId.equals(pqProgram)) {
      hasPqInstruction = true;
      const tag = data[0];
      if (tag === undefined || !LIMITS.pqWalletTags.includes(tag)) at('unknown PQ wallet instruction');
      const payerSlotOnly = tag === 0 && relayerAt.length === 1 && relayerAt[0] === 0;
      if (relayerAt.length > 0 && !payerSlotOnly) at('the relayer may only be the rent payer of Initialize');
    } else if (ix.programId.equals(ComputeBudgetProgram.programId)) {
      if (relayerAt.length) at('unexpected accounts');
      const kind = data[0];
      if (kind === 2) {
        if (data.length !== 5 || data.readUInt32LE(1) > LIMITS.maxComputeUnitLimit) at('compute unit limit too high');
      } else if (kind === 3) {
        if (data.length !== 9 || data.readBigUInt64LE(1) > BigInt(LIMITS.maxComputeUnitPriceMicroLamports)) {
          at('compute unit price too high');
        }
      } else at('compute budget instruction not allowed');
    } else if (ix.programId.equals(SystemProgram.programId)) {
      // CreateAccount { lamports u64, space u64, owner [32] } with [from, new].
      if (data.length !== 52 || data.readUInt32LE(0) !== 0) at('only CreateAccount is allowed');
      const lamports = Number(data.readBigUInt64LE(4));
      const space = Number(data.readBigUInt64LE(12));
      const owner = new PublicKey(data.subarray(20, 52));
      if (!owner.equals(LOADER_V3)) at('only loader-v3 buffers may be created');
      if (space > LIMITS.maxCreatedAccountSpace) at('account too large');
      if (lamports > ctx.rentFor(space)) at('more than the rent-exempt minimum');
      if (!(relayerAt.length === 1 && relayerAt[0] === 0) || ix.keys[1]?.pubkey.equals(relayer)) {
        at('the relayer may only fund the new account');
      }
    } else if (ix.programId.equals(LOADER_V3)) {
      if (data.length !== 4 || data.readUInt32LE(0) !== 0) at('only InitializeBuffer is allowed');
      if (relayerAt.length) at('the relayer cannot be a buffer or its authority');
    } else if (ix.programId.equals(ATA_PROGRAM)) {
      if (!(data.length === 0 || (data.length === 1 && (data[0] === 0 || data[0] === 1)))) at('only Create is allowed');
      if (!(relayerAt.length === 1 && relayerAt[0] === 0)) at('the relayer may only be the rent payer');
      const tokenProgram = ix.keys[5]?.pubkey;
      if (!tokenProgram || !TOKEN_PROGRAMS.some((t) => t.equals(tokenProgram))) at('unknown token program');
    } else {
      at(`program ${ix.programId.toBase58()} is not sponsored`);
    }
  }
  if (!hasPqInstruction && !tx.instructions.some((ix) => ix.programId.equals(LOADER_V3))) {
    fail('only Solana PQ Wallet transactions (or governance buffers) are sponsored');
  }
}

/**
 * PQ wallets a transaction acts on, identified by their state PDA (one
 * state PDA per wallet PDA, both derived from the same vault id). The state
 * PDA is account 1 of `Initialize` and account 0 of every PQ-signed action.
 */
export function walletStates(tx: Transaction, pqProgram: PublicKey): string[] {
  const out = new Set<string>();
  for (const ix of tx.instructions) {
    if (!ix.programId.equals(pqProgram)) continue;
    const state = ix.keys[ix.data[0] === 0 ? 1 : 0]?.pubkey;
    if (state) out.add(state.toBase58());
  }
  return [...out];
}

/** Number of PQ wallet `Initialize` instructions (each costs the relayer rent). */
export function initializeCount(tx: Transaction, pqProgram: PublicKey): number {
  return tx.instructions.filter((ix) => ix.programId.equals(pqProgram) && ix.data[0] === 0).length;
}

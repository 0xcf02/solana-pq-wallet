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
 *
 * Rent the relayer pays must stay with a PQ wallet (security review SR-03):
 * a sponsored loader-v3 buffer must be initialized in the same transaction
 * with a PQ wallet PDA as its authority, and a sponsored associated token
 * account must belong to a PQ wallet acting in the transaction or receive
 * its PQ-signed `TransferToken`. Otherwise the requester could close those
 * accounts and keep the rent. On top of that, the route charges all
 * sponsored rent to lamport budgets and rejects any transaction whose
 * simulated relayer balance drops by more than its fee plus that rent.
 */
import { ComputeBudgetProgram, PublicKey, SystemProgram, type TransactionInstruction } from '@solana/web3.js';
import type { V1Config } from '@0xcf02/solana-pq';

/**
 * What the policy reads from a transaction of any format (a web3.js
 * `Transaction`, or the SDK's `DecodedTransaction` for v0 / v1).
 */
export interface PolicyTx {
  feePayer?: PublicKey | null;
  signatures: readonly unknown[];
  instructions: TransactionInstruction[];
}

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
  /**
   * Every protocol v4 instruction: 0-5, plus RevokeLeaves (6), ConfirmRotation
   * (7, the second half of a two-phase rotation), GuardianEscape (8) and
   * SetEscapeDelay (9, whose policy account the wallet PDA pays for). None of
   * them lists the relayer; the outflow cap and simulation still apply.
   */
  pqWalletTags: [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
  /** Most lamports one sponsored transaction may take from the relayer (fees and rent together). */
  maxRelayerOutflowLamports: 10_000_000,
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
  /** Lamports of rent the relayer funds (state accounts, buffers, token accounts) per client IP. */
  rentLamportsPerIp: { max: 20_000_000, windowMs: 60 * 60_000 },
  /** Lamports of rent the relayer funds, all clients together. */
  rentLamportsGlobal: { max: 250_000_000, windowMs: 60 * 60_000 },
};

export const POLICY_SUMMARY = [
  'Fee payer must be the relayer; legacy, v0 (lookup tables resolved on chain) or v1 (4,096 B) transactions; at most 3 signatures and 6 instructions.',
  'v1 configuration: compute-unit limit set and <= 400,000, priority fee <= 400 lamports, heap <= 256 KiB, loaded-data limit <= 4 MiB.',
  'Solana PQ Wallet instructions: the relayer may only appear as the rent payer of Initialize.',
  'Compute Budget: unit limit <= 400,000, unit price <= 1,000 micro-lamports (priority fee <= 400 lamports).',
  'System CreateAccount: only loader-v3 buffers of <= 64 bytes, rent-exempt minimum only, each initialized in the same transaction.',
  'Loader-v3: InitializeBuffer only, with a PQ wallet PDA as authority (proven by its state account, listed third, or by a PQ action of that wallet in the transaction).',
  'Associated Token Account: Create / CreateIdempotent with the relayer as rent payer, for a PQ wallet acting in the transaction or the destination of its PQ TransferToken.',
  'Every sponsored transaction is simulated with signature verification; the relayer balance may drop by at most its fee plus the rent listed above (0.01 SOL at most).',
  'Budgets: 40 transactions per IP per 10 min, 20 sponsored transactions per PQ wallet per 10 min, 3 sponsored Initialize per IP per hour, 0.02 SOL of sponsored rent per IP per hour, 0.25 SOL per hour in total.',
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

/** PQ-signed action tags whose account 1 is the wallet PDA (checked on chain against the state). */
const TAGS_WITH_WALLET = [1, 2, 3];
const TRANSFER_TOKEN = 2;

/**
 * Wallet PDAs a transaction's PQ-signed actions act for (account 1 of
 * `TransferSol`, `TransferToken` and `Execute`; the program rejects the
 * action unless it matches the action's state PDA), and the destinations of
 * its `TransferToken` actions.
 */
export function pqActors(tx: PolicyTx, pqProgram: PublicKey): { wallets: PublicKey[]; tokenDestinations: PublicKey[] } {
  const wallets: PublicKey[] = [];
  const tokenDestinations: PublicKey[] = [];
  for (const ix of tx.instructions) {
    if (!ix.programId.equals(pqProgram)) continue;
    const tag = ix.data[0];
    if (tag === undefined || !TAGS_WITH_WALLET.includes(tag)) continue;
    const wallet = ix.keys[1]?.pubkey;
    if (wallet) wallets.push(wallet);
    const dest = ix.keys[4]?.pubkey;
    if (tag === TRANSFER_TOKEN && dest) tokenDestinations.push(dest);
  }
  return { wallets, tokenDestinations };
}

/**
 * State PDAs named by `InitializeBuffer` instructions (account 2) as proof
 * that the buffer authority (account 1) is that state's wallet PDA. The
 * route reads them on chain and passes `walletOfState` to `checkPolicy`.
 */
export function bufferAuthorityStates(tx: PolicyTx): PublicKey[] {
  return tx.instructions
    .filter((ix) => ix.programId.equals(LOADER_V3) && ix.data.length === 4 && ix.data.readUInt32LE(0) === 0)
    .map((ix) => ix.keys[2]?.pubkey)
    .filter((k): k is PublicKey => k !== undefined);
}

/**
 * Throws `PolicyError` unless `tx` may be sponsored. `rentFor(space)` must
 * return the rent-exempt minimum for an account of `space` bytes, and
 * `walletOfState(state)` the wallet PDA of an initialized PQ wallet state
 * account (read on chain), or null.
 */
export function checkPolicy(
  tx: PolicyTx,
  ctx: {
    relayer: PublicKey;
    pqProgram: PublicKey;
    rentFor: (space: number) => number;
    walletOfState?: (state: PublicKey) => PublicKey | null;
  },
): void {
  const { relayer, pqProgram } = ctx;
  const actors = pqActors(tx, pqProgram);
  const created: PublicKey[] = [];
  const initialized: PublicKey[] = [];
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
      created.push(ix.keys[1]!.pubkey);
    } else if (ix.programId.equals(LOADER_V3)) {
      if (data.length !== 4 || data.readUInt32LE(0) !== 0) at('only InitializeBuffer is allowed');
      if (relayerAt.length) at('the relayer cannot be a buffer or its authority');
      const buffer = ix.keys[0]?.pubkey;
      const authority = ix.keys[1]?.pubkey;
      if (!buffer || !authority) return at('InitializeBuffer needs a buffer and an authority');
      const state = ix.keys[2]?.pubkey;
      const proven = state ? ctx.walletOfState?.(state) : null;
      const acting = actors.wallets.some((w) => w.equals(authority));
      if (!acting && !proven?.equals(authority)) {
        at('the buffer authority must be a PQ wallet PDA (list its state account third, or act for that wallet in the transaction)');
      }
      initialized.push(buffer);
    } else if (ix.programId.equals(ATA_PROGRAM)) {
      if (!(data.length === 0 || (data.length === 1 && (data[0] === 0 || data[0] === 1)))) at('only Create is allowed');
      if (!(relayerAt.length === 1 && relayerAt[0] === 0)) at('the relayer may only be the rent payer');
      const tokenProgram = ix.keys[5]?.pubkey;
      if (!tokenProgram || !TOKEN_PROGRAMS.some((t) => t.equals(tokenProgram))) at('unknown token program');
      const ata = ix.keys[1]?.pubkey;
      const owner = ix.keys[2]?.pubkey;
      const forActingWallet = !!owner && actors.wallets.some((w) => w.equals(owner));
      const forTransfer = !!ata && actors.tokenDestinations.some((d) => d.equals(ata));
      if (!forActingWallet && !forTransfer) {
        at('a sponsored token account must belong to a PQ wallet acting in the transaction or receive its TransferToken');
      }
    } else {
      at(`program ${ix.programId.toBase58()} is not sponsored`);
    }
  }
  if (!hasPqInstruction && !tx.instructions.some((ix) => ix.programId.equals(LOADER_V3))) {
    fail('only Solana PQ Wallet transactions (or governance buffers) are sponsored');
  }
  // An uninitialized loader-v3 account can be closed by anyone, rent included.
  for (const acc of created) {
    if (!initialized.some((b) => b.equals(acc))) {
      fail(`created account ${acc.toBase58()} must be initialized as a buffer in the same transaction`);
    }
  }
}

/**
 * Upper bound of the rent the relayer funds for `tx`: `CreateAccount`
 * lamports, one state account per `Initialize`, one token account per
 * associated-token-account creation (an idempotent create of an existing
 * account costs nothing, so this over-counts).
 */
export function sponsoredRentLamports(tx: PolicyTx, ctx: { pqProgram: PublicKey; stateRent: number; tokenAccountRent: number }): number {
  let rent = 0;
  for (const ix of tx.instructions) {
    const d = ix.data;
    if (ix.programId.equals(SystemProgram.programId) && d.length === 52 && d.readUInt32LE(0) === 0) rent += Number(d.readBigUInt64LE(4));
    else if (ix.programId.equals(ctx.pqProgram) && d[0] === 0) rent += ctx.stateRent;
    else if (ix.programId.equals(ATA_PROGRAM)) rent += ctx.tokenAccountRent;
  }
  return rent;
}

/**
 * Compare the relayer's balance before simulation with its balance in the
 * simulated post-state. Throws `PolicyError` when the transaction would take
 * more than `allowedLamports` (its fee plus the rent the policy allows), or
 * more than `LIMITS.maxRelayerOutflowLamports` in any case, or when the
 * simulation did not report the relayer's account. Returns the outflow.
 */
export function checkRelayerOutflow(p: { preLamports: number; postLamports: number | null | undefined; allowedLamports: number }): number {
  const post = p.postLamports;
  if (post === null || post === undefined || !Number.isFinite(post)) return fail('simulation did not report the relayer balance');
  const outflow = p.preLamports - post;
  const cap = Math.min(p.allowedLamports, LIMITS.maxRelayerOutflowLamports);
  if (outflow > cap) fail(`the transaction would take ${outflow} lamports from the relayer (allowed: ${cap})`);
  return outflow;
}

/**
 * PQ wallets a transaction acts on, identified by their state PDA (one
 * state PDA per wallet PDA, both derived from the same vault id). The state
 * PDA is account 1 of `Initialize` and account 0 of every PQ-signed action.
 */
export function walletStates(tx: PolicyTx, pqProgram: PublicKey): string[] {
  const out = new Set<string>();
  for (const ix of tx.instructions) {
    if (!ix.programId.equals(pqProgram)) continue;
    const state = ix.keys[ix.data[0] === 0 ? 1 : 0]?.pubkey;
    if (state) out.add(state.toBase58());
  }
  return [...out];
}

/** Number of PQ wallet `Initialize` instructions (each costs the relayer rent). */
export function initializeCount(tx: PolicyTx, pqProgram: PublicKey): number {
  return tx.instructions.filter((ix) => ix.programId.equals(pqProgram) && ix.data[0] === 0).length;
}

/**
 * v1 transactions carry their compute budget in the config mask (SIMD-0385),
 * where Compute Budget instructions are ignored: hold it to the same caps.
 */
export function checkV1Config(cfg: V1Config | undefined): void {
  if (!cfg?.computeUnitLimit) fail('v1: compute-unit limit must be set (SIMD-0385 defaults it to 0)');
  if (cfg!.computeUnitLimit! > LIMITS.maxComputeUnitLimit) fail(`v1: compute-unit limit above ${LIMITS.maxComputeUnitLimit}`);
  if ((cfg!.priorityFeeLamports ?? 0n) > BigInt(V1_MAX_PRIORITY_FEE_LAMPORTS)) fail(`v1: priority fee above ${V1_MAX_PRIORITY_FEE_LAMPORTS} lamports`);
  if ((cfg!.heapSize ?? 0) > 256 * 1024) fail('v1: heap above 256 KiB');
  if ((cfg!.loadedAccountsDataSizeLimit ?? 0) > 4 * 1024 * 1024) fail('v1: loaded-data limit above 4 MiB');
}

/** Same bound as the Compute Budget path: 400,000 CU x 1,000 micro-lamports. */
export const V1_MAX_PRIORITY_FEE_LAMPORTS = 400;

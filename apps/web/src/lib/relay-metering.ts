// SPDX-License-Identifier: BUSL-1.1
// Copyright (c) 2026 0xcf02. Licensed under the Business Source License 1.1
// (see LICENSE-BSL at the repository root). Change Date: 2030-12-16.
// Change License: Apache-2.0.
/**
 * API-key tiers and off-chain metering of the paymaster (`/api/relay`).
 *
 * Tiers only change what is *recorded*. They never relax the anti-drain
 * policy, the budgets or the fee-payer-only invariant in relay-policy.ts:
 * every tier goes through the same checks, simulation and caps.
 *
 * Env (comma-separated keys, at least 24 characters each):
 *   PQ_PRO_API_KEYS, PQ_BUSINESS_API_KEYS, PQ_ENTERPRISE_API_KEYS
 *   PQ_ENTERPRISE_ACTION_FEE_USD   contract rate, clamped to $0.002-0.005
 *   PQ_ENTERPRISE_GAS_ADMIN_BPS    contract admin fee, clamped to 300-500
 *   PQ_METERING_SETTLEMENT         `devnet-free` (default) or `ledger`
 */
import { createHash, timingSafeEqual } from 'node:crypto';
import { ComputeBudgetProgram, SystemProgram, type PublicKey } from '@solana/web3.js';
import type { PolicyTx } from './relay-policy';
import {
  estimateNetworkLamports,
  meteringHeaders,
  quoteMetering,
  type MeteringEvent,
  type MeteringQuote,
  type PaymasterTierId,
  type TierOverrides,
} from '@0xcf02/solana-pq/paymaster';
import { ATA_PROGRAM } from './relay-policy';

export const MIN_API_KEY_LENGTH = 24;

type PaidTier = Exclude<PaymasterTierId, 'public-devnet'>;
const ENV_BY_TIER: Record<PaidTier, string> = {
  pro: 'PQ_PRO_API_KEYS',
  business: 'PQ_BUSINESS_API_KEYS',
  enterprise: 'PQ_ENTERPRISE_API_KEYS',
};

const digest = (s: string) => createHash('sha256').update(s, 'utf8').digest();

/** Public fingerprint of an API key, safe for logs and headers. */
export function apiKeyId(key: string): string {
  return `k_${digest(key).toString('hex').slice(0, 12)}`;
}

export type TierResolution =
  | { ok: true; tier: PaymasterTierId; keyId: string | null }
  | { ok: false; status: 401; error: string };

/**
 * Resolves `Authorization: Bearer <key>` to a tier. No header means the free
 * public Devnet tier; a header with an unknown key is refused (401) rather
 * than silently downgraded. Keys are compared as SHA-256 digests in constant
 * time.
 */
export class ApiKeyRegistry {
  private readonly entries: { hash: Buffer; tier: PaidTier }[] = [];

  constructor(env: Record<string, string | undefined>) {
    for (const tier of Object.keys(ENV_BY_TIER) as PaidTier[]) {
      for (const key of (env[ENV_BY_TIER[tier]] ?? '').split(',').map((k) => k.trim())) {
        if (key.length >= MIN_API_KEY_LENGTH) this.entries.push({ hash: digest(key), tier });
      }
    }
  }

  get size(): number {
    return this.entries.length;
  }

  resolve(authorization: string | null): TierResolution {
    if (!authorization) return { ok: true, tier: 'public-devnet', keyId: null };
    const m = /^Bearer\s+(\S+)\s*$/i.exec(authorization);
    if (!m) return { ok: false, status: 401, error: 'expected Authorization: Bearer <api key>' };
    const h = digest(m[1]!);
    let tier: PaidTier | null = null;
    // Visit every entry so timing does not depend on where a key matched.
    for (const e of this.entries) if (timingSafeEqual(e.hash, h)) tier = e.tier;
    if (!tier) return { ok: false, status: 401, error: 'invalid API key' };
    return { ok: true, tier, keyId: apiKeyId(m[1]!) };
  }
}

export function enterpriseOverrides(env: Record<string, string | undefined>): TierOverrides {
  const n = (v?: string) => (v === undefined || v.trim() === '' ? undefined : Number(v));
  return { actionFeeUsd: n(env.PQ_ENTERPRISE_ACTION_FEE_USD), gasAdminBps: n(env.PQ_ENTERPRISE_GAS_ADMIN_BPS) };
}

/** PQ wallet instruction tags of a transaction, in order. */
export function pqTags(tx: PolicyTx, pqProgram: PublicKey): number[] {
  return tx.instructions.filter((ix) => ix.programId.equals(pqProgram) && ix.data.length > 0).map((ix) => ix.data[0]!);
}

/** Rent-exempt minimum of an SPL token account (165 bytes), used for sponsored ATA creation. */
export const TOKEN_ACCOUNT_BYTES = 165;

/**
 * Network cost the relayer bears for `tx`: base fee per signature, priority
 * fee on the requested CU limit, and every rent it funds (loader buffers,
 * the state account of `Initialize`, associated token accounts).
 */
export function relayNetworkLamports(
  tx: PolicyTx,
  ctx: { pqProgram: PublicKey; stateRent: number; tokenAccountRent: number },
): number {
  let computeUnitLimit: number | undefined;
  let price = 0;
  let rent = 0;
  let instructions = 0;
  for (const ix of tx.instructions) {
    const d = ix.data;
    if (ix.programId.equals(ComputeBudgetProgram.programId)) {
      if (d[0] === 2 && d.length === 5) computeUnitLimit = d.readUInt32LE(1);
      if (d[0] === 3 && d.length === 9) price = Number(d.readBigUInt64LE(1));
      continue;
    }
    instructions++;
    if (ix.programId.equals(SystemProgram.programId) && d.length === 52 && d.readUInt32LE(0) === 0) rent += Number(d.readBigUInt64LE(4));
    else if (ix.programId.equals(ctx.pqProgram) && d[0] === 0) rent += ctx.stateRent;
    else if (ix.programId.equals(ATA_PROGRAM)) rent += ctx.tokenAccountRent;
  }
  return estimateNetworkLamports({
    signatures: requiredSignatures(tx),
    computeUnitLimit,
    instructions,
    computeUnitPriceMicroLamports: price,
    rentLamports: rent,
  });
}

export interface MeteringResult {
  quote: MeteringQuote;
  headers: Record<string, string>;
  event: MeteringEvent;
}

/** Price one sponsored transaction and build its headers and append-only event. */
export function meterSponsoredTransaction(p: {
  tx: PolicyTx;
  tier: PaymasterTierId;
  keyId: string | null;
  signature: string;
  feePayer: PublicKey;
  wallets: string[];
  pqProgram: PublicKey;
  networkLamports: number;
  cluster: string;
  settlement: 'devnet-free' | 'ledger';
  overrides?: TierOverrides;
  meteringId: string;
  now?: Date;
}): MeteringResult {
  const quote = quoteMetering({ tier: p.tier, tags: pqTags(p.tx, p.pqProgram), networkLamports: p.networkLamports, overrides: p.overrides });
  const headers = meteringHeaders(quote, { settlement: p.settlement, meteringId: p.meteringId });
  const event: MeteringEvent = {
    type: 'pq.paymaster.metering',
    version: 1,
    meteringId: p.meteringId,
    at: (p.now ?? new Date()).toISOString(),
    cluster: p.cluster,
    tier: quote.tier,
    apiKeyId: p.keyId,
    signature: p.signature,
    feePayer: p.feePayer.toBase58(),
    wallets: p.wallets,
    actions: quote.actions,
    billableActions: quote.billableActions,
    freeActions: quote.freeActions,
    walletCreations: quote.walletCreations,
    actionFeeUsd: quote.actionFeeUsd,
    gasAdminBps: quote.gasAdminBps,
    networkLamports: quote.networkLamports,
    gasAdminLamports: quote.gasAdminLamports,
    settlement: p.settlement,
  };
  return { quote, headers, event };
}

/** Settlement mode: Devnet traffic is recorded but never charged unless explicitly configured. */
export function settlementMode(env: Record<string, string | undefined>, cluster: string): 'devnet-free' | 'ledger' {
  return cluster !== 'devnet' || env.PQ_METERING_SETTLEMENT === 'ledger' ? 'ledger' : 'devnet-free';
}

/** Distinct required signers (the fee payer and every signer account), for any format. */
export function requiredSignatures(tx: PolicyTx): number {
  const keys = new Set<string>();
  if (tx.feePayer) keys.add(tx.feePayer.toBase58());
  for (const ix of tx.instructions) for (const k of ix.keys) if (k.isSigner) keys.add(k.pubkey.toBase58());
  return Math.max(keys.size, 1);
}

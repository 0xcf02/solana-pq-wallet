// SPDX-License-Identifier: BUSL-1.1
// Copyright (c) 2026 0xcf02. Licensed under the Business Source License 1.1
// (see LICENSE-BSL at the repository root). Change Date: 2030-12-16.
// Change License: Apache-2.0.
/**
 * Paymaster tiers and off-chain metering for the PQ WaaS & Paymaster API
 * (docs/BUSINESS_PLAN.md, sections 3.2.B and 5.2).
 *
 * Metering is bookkeeping only. The relayer still signs as fee payer and
 * nothing else: no fee is ever moved on chain by the paymaster, and a tier
 * never relaxes the anti-drain policy. A metered event is priced as
 * `action fee + network cost x (1 + gas admin %)`, with key rotation
 * (`RotateRoot` and `ConfirmRotation`) free.
 *
 * Exported at `@0xcf02/solana-pq/paymaster`.
 */
import { LEAVES, ROTATION_FALLBACK_LEAVES, Tag } from './constants.js';

export type PaymasterTierId = 'public-devnet' | 'pro' | 'business' | 'enterprise';

export interface PaymasterTier {
  id: PaymasterTierId;
  label: string;
  /** Monthly platform fee in USD (`null` = custom contract). */
  monthlyPlatformFeeUsd: number | null;
  /** Shown when the platform fee is a contract minimum. */
  monthlyPlatformFeeNote?: string;
  /** PQ actions included each month (`null` = unlimited on Devnet / committed volume). */
  includedActionsPerMonth: number | null;
  /** Price of one billable PQ action beyond the included volume, in USD. */
  actionFeeUsd: number;
  actionFeeUsdRange?: readonly [number, number];
  /** Admin fee on sponsored gas and rent, in basis points of the network cost. */
  gasAdminBps: number;
  gasAdminBpsRange?: readonly [number, number];
  monthlyActiveWallets: number | null;
  support: string;
}

/** Plan list prices (USD), docs/BUSINESS_PLAN.md section 3.2.B. */
export const PAYMASTER_TIERS: Readonly<Record<PaymasterTierId, PaymasterTier>> = {
  'public-devnet': {
    id: 'public-devnet',
    label: 'Free (public Devnet)',
    monthlyPlatformFeeUsd: 0,
    includedActionsPerMonth: null,
    actionFeeUsd: 0,
    gasAdminBps: 0,
    monthlyActiveWallets: 250,
    support: 'Community',
  },
  pro: {
    id: 'pro',
    label: 'Pro',
    monthlyPlatformFeeUsd: 199,
    includedActionsPerMonth: 10_000,
    actionFeeUsd: 0.015,
    gasAdminBps: 1_000,
    monthlyActiveWallets: 5_000,
    support: 'Email',
  },
  business: {
    id: 'business',
    label: 'Business',
    monthlyPlatformFeeUsd: 999,
    includedActionsPerMonth: 100_000,
    actionFeeUsd: 0.008,
    gasAdminBps: 800,
    monthlyActiveWallets: 50_000,
    support: 'Shared Slack, 99.9% SLA',
  },
  enterprise: {
    id: 'enterprise',
    label: 'Enterprise',
    monthlyPlatformFeeUsd: null,
    monthlyPlatformFeeNote: 'Custom, from $3,000/month',
    includedActionsPerMonth: null,
    actionFeeUsd: 0.005,
    actionFeeUsdRange: [0.002, 0.005],
    gasAdminBps: 500,
    gasAdminBpsRange: [300, 500],
    monthlyActiveWallets: null,
    support: '24/7, 99.95% SLA',
  },
};

export const PAYMASTER_TIER_IDS = Object.keys(PAYMASTER_TIERS) as PaymasterTierId[];

/** Contract terms that override an Enterprise tier's defaults (clamped to the plan's ranges). */
export interface TierOverrides {
  actionFeeUsd?: number;
  gasAdminBps?: number;
}

const clamp = (v: number, [lo, hi]: readonly [number, number]) => Math.min(hi, Math.max(lo, v));

/** The tier's effective terms, with any valid contract override applied. */
export function effectiveTier(id: PaymasterTierId, overrides: TierOverrides = {}): PaymasterTier {
  const t = PAYMASTER_TIERS[id];
  const out = { ...t };
  if (t.actionFeeUsdRange && Number.isFinite(overrides.actionFeeUsd)) out.actionFeeUsd = clamp(overrides.actionFeeUsd!, t.actionFeeUsdRange);
  if (t.gasAdminBpsRange && Number.isFinite(overrides.gasAdminBps)) out.gasAdminBps = Math.round(clamp(overrides.gasAdminBps!, t.gasAdminBpsRange));
  return out;
}

/** Instruction tags that count as PQ actions (one PQ-authorized instruction each). */
export const PQ_ACTION_NAMES: Readonly<Record<number, string>> = {
  [Tag.TransferSol]: 'TransferSol',
  [Tag.TransferToken]: 'TransferToken',
  [Tag.Execute]: 'Execute',
  [Tag.RotateRoot]: 'RotateRoot',
  [Tag.ConfirmRotation]: 'ConfirmRotation',
  [Tag.RevokeLeaves]: 'RevokeLeaves',
  [Tag.GuardianEscape]: 'GuardianEscape',
  [Tag.SetGuardian]: 'SetGuardian',
  [Tag.SetEscapeDelay]: 'SetEscapeDelay',
};

/**
 * PQ actions metered at a $0 action fee: key rotation, both protocol v3
 * steps (stage and confirm), once per tree.
 */
export const FREE_PQ_ACTIONS: ReadonlySet<number> = new Set([Tag.RotateRoot, Tag.ConfirmRotation]);

export interface MeteredActions {
  /** Names of the PQ actions in the transaction, in order. */
  actions: string[];
  billableActions: number;
  freeActions: number;
  /** `Initialize` instructions (wallet creation: rent pass-through, no action fee). */
  walletCreations: number;
}

/** Classify the PQ wallet instruction tags of one transaction. */
export function meterActionTags(tags: readonly number[]): MeteredActions {
  const out: MeteredActions = { actions: [], billableActions: 0, freeActions: 0, walletCreations: 0 };
  for (const tag of tags) {
    if (tag === Tag.Initialize) {
      out.walletCreations++;
      out.actions.push('Initialize');
      continue;
    }
    const name = PQ_ACTION_NAMES[tag];
    if (!name) continue;
    out.actions.push(name);
    if (FREE_PQ_ACTIONS.has(tag)) out.freeActions++;
    else out.billableActions++;
  }
  return out;
}

export const BASE_FEE_LAMPORTS_PER_SIGNATURE = 5_000;
/** Default compute-unit limit per instruction when no `SetComputeUnitLimit` is present. */
export const DEFAULT_CU_PER_INSTRUCTION = 200_000;
export const MAX_CU_PER_TRANSACTION = 1_400_000;

export interface NetworkCostInput {
  signatures: number;
  /** Explicit `SetComputeUnitLimit`, if any. */
  computeUnitLimit?: number;
  /** Non-compute-budget instructions (for the default limit). */
  instructions?: number;
  computeUnitPriceMicroLamports?: number;
  /** Rent the fee payer funds (new accounts). */
  rentLamports?: number;
}

/** Network cost the fee payer bears: base fee, priority fee (on the CU limit) and funded rent. */
export function estimateNetworkLamports(i: NetworkCostInput): number {
  const limit = i.computeUnitLimit ?? Math.min(MAX_CU_PER_TRANSACTION, DEFAULT_CU_PER_INSTRUCTION * Math.max(1, i.instructions ?? 1));
  const priority = Math.ceil((limit * (i.computeUnitPriceMicroLamports ?? 0)) / 1_000_000);
  return i.signatures * BASE_FEE_LAMPORTS_PER_SIGNATURE + priority + (i.rentLamports ?? 0);
}

export interface MeteringQuote {
  tier: PaymasterTierId;
  actions: string[];
  billableActions: number;
  freeActions: number;
  walletCreations: number;
  /** Per-action list price for this tier (0 on the free tier). */
  actionFeeUsdPerAction: number;
  /** `billableActions x actionFeeUsdPerAction`. */
  actionFeeUsd: number;
  gasAdminBps: number;
  networkLamports: number;
  /** `ceil(networkLamports x gasAdminBps / 10,000)`. */
  gasAdminLamports: number;
  /** True when the transaction carries at least one action billed at a non-zero price. */
  billable: boolean;
}

export function quoteMetering(p: { tier: PaymasterTierId; tags: readonly number[]; networkLamports: number; overrides?: TierOverrides }): MeteringQuote {
  const t = effectiveTier(p.tier, p.overrides);
  const m = meterActionTags(p.tags);
  const actionFeeUsd = round6(m.billableActions * t.actionFeeUsd);
  const gasAdminLamports = Math.ceil((p.networkLamports * t.gasAdminBps) / 10_000);
  return {
    tier: t.id,
    ...m,
    actionFeeUsdPerAction: t.actionFeeUsd,
    actionFeeUsd,
    gasAdminBps: t.gasAdminBps,
    networkLamports: p.networkLamports,
    gasAdminLamports,
    billable: actionFeeUsd > 0 || gasAdminLamports > 0,
  };
}

/**
 * Response headers of a metered relay call. The names and meaning are part
 * of the relay wire protocol (see `METERING_HEADERS` in the SDK core).
 */
export function meteringHeaders(q: MeteringQuote, extra: { settlement: string; meteringId: string }): Record<string, string> {
  return {
    'x-pq-tier': q.tier,
    'x-pq-action-fee-usd': q.actionFeeUsd.toFixed(6),
    'x-pq-gas-admin-bps': String(q.gasAdminBps),
    'x-pq-estimated-network-lamports': String(q.networkLamports),
    'x-pq-billable-action': String(q.billableActions > 0 && q.actionFeeUsdPerAction > 0),
    'x-pq-metered-actions': q.actions.join(',') || 'none',
    'x-pq-settlement': extra.settlement,
    'x-pq-metering-id': extra.meteringId,
  };
}

/** One append-only metering record, written after a sponsored transaction is broadcast. */
export interface MeteringEvent {
  type: 'pq.paymaster.metering';
  version: 1;
  meteringId: string;
  at: string;
  cluster: string;
  tier: PaymasterTierId;
  /** Short SHA-256 fingerprint of the API key (never the key itself); `null` on the public tier. */
  apiKeyId: string | null;
  signature: string;
  feePayer: string;
  /** State PDAs of the wallets acted on. */
  wallets: string[];
  actions: string[];
  billableActions: number;
  freeActions: number;
  walletCreations: number;
  actionFeeUsd: number;
  gasAdminBps: number;
  networkLamports: number;
  gasAdminLamports: number;
  /** `devnet-free` (recorded, never charged) or `ledger` (debited from credits / invoiced). */
  settlement: 'devnet-free' | 'ledger';
}

// ---------------------------------------------------------------- estimator

/** Regular one-time keys per tree: everything below the rotation fallback leaves and the rotation leaf. */
export const REGULAR_ACTIONS_PER_TREE = LEAVES - 1 - ROTATION_FALLBACK_LEAVES;

export interface MonthlyEstimateInput {
  tier: PaymasterTierId;
  /** Billable PQ actions per month (transfers, Execute, SetGuardian). */
  actionsPerMonth: number;
  /** New wallets per month (state PDA rent, about 0.00066 SOL each, passed through). */
  walletsCreatedPerMonth?: number;
  /** Average network cost of one sponsored action (base fee plus priority fee). */
  networkLamportsPerAction?: number;
  rentLamportsPerWallet?: number;
  solUsd: number;
  overrides?: TierOverrides;
}

export interface MonthlyEstimate {
  tier: PaymasterTierId;
  platformFeeUsd: number | null;
  includedActions: number | null;
  overageActions: number;
  actionFeesUsd: number;
  /** Free `RotateRoot` actions implied by the volume. */
  freeRotations: number;
  networkCostUsd: number;
  gasAdminUsd: number;
  /** Platform fee (0 when custom) + action fees + network cost + admin fee. */
  totalUsd: number;
  effectiveUsdPerAction: number;
}

/**
 * Default rent of the 128-byte state account: `getMinimumBalanceForRentExemption(128)`
 * returned 659,200 lamports on mainnet and Devnet on December 15, 2026. The relayer
 * always meters the live RPC value; this default only feeds estimates.
 */
export const STATE_RENT_LAMPORTS = 659_200;

const round6 = (v: number) => Math.round(v * 1e6) / 1e6;
const round2 = (v: number) => Math.round(v * 100) / 100;

/** Monthly bill estimate for a tier at a given volume (list prices, plan section 3.2.B). */
export function estimateMonthlyPaymasterCost(i: MonthlyEstimateInput): MonthlyEstimate {
  const t = effectiveTier(i.tier, i.overrides);
  const actions = Math.max(0, Math.floor(i.actionsPerMonth));
  const wallets = Math.max(0, Math.floor(i.walletsCreatedPerMonth ?? 0));
  const included = t.includedActionsPerMonth;
  // Enterprise has no included volume: every action is billed at the committed rate.
  const overageActions = t.actionFeeUsd === 0 ? 0 : Math.max(0, actions - (included ?? 0));
  const actionFeesUsd = round2(overageActions * t.actionFeeUsd);
  const freeRotations = Math.ceil(actions / REGULAR_ACTIONS_PER_TREE);
  const perAction = i.networkLamportsPerAction ?? BASE_FEE_LAMPORTS_PER_SIGNATURE;
  const rent = i.rentLamportsPerWallet ?? STATE_RENT_LAMPORTS;
  const lamports = (actions + freeRotations) * perAction + wallets * rent;
  const networkCostUsd = round2((lamports / 1e9) * i.solUsd);
  const gasAdminUsd = round2((networkCostUsd * t.gasAdminBps) / 10_000);
  const platform = t.monthlyPlatformFeeUsd;
  const totalUsd = round2((platform ?? 0) + actionFeesUsd + networkCostUsd + gasAdminUsd);
  return {
    tier: t.id,
    platformFeeUsd: platform,
    includedActions: included,
    overageActions,
    actionFeesUsd,
    freeRotations,
    networkCostUsd,
    gasAdminUsd,
    totalUsd,
    effectiveUsdPerAction: actions > 0 ? round6(totalUsd / actions) : 0,
  };
}

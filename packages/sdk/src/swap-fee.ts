// SPDX-License-Identifier: BUSL-1.1
// Copyright (c) 2026 0xcf02. Licensed under the Business Source License 1.1
// (see LICENSE-BSL at the repository root). Change Date: 2030-12-16.
// Change License: Apache-2.0.
/**
 * Non-custodial swap routing fee through Jupiter Swap V2 `/build`
 * (docs/BUSINESS_PLAN.md, sections 3.2.C and 5.3).
 *
 * The fee is a `platformFeeBps` parameter of the Jupiter swap instruction,
 * collected atomically by Jupiter's program into a fee token account owned by
 * our treasury. It is part of the bytes the user PQ-signs inside `Execute`,
 * so the user sees and authorizes it, and nothing else ever moves funds:
 * no second fee-transfer instruction is appended (`Execute` carries exactly
 * one CPI in a 1,232-byte legacy transaction).
 *
 * Routing restriction: Swap V2 `/build` has no direct-routes flag, so
 * `onlyDirectRoutes` is enforced here, client-side: the request caps
 * `maxAccounts` at what `Execute` can wrap, and the response is refused
 * unless its route plan is one step, its decoded fee matches the tier, and
 * the PQ transaction fits the packet (`checkJupiterBuild`).
 *
 * Exported at `@0xcf02/solana-pq/swap-fee`.
 */
import { PublicKey } from '@solana/web3.js';
import { getAssociatedTokenAddressSync, TOKEN_PROGRAM_ID } from '@solana/spl-token';
import { MAX_EXEC_ACCOUNTS } from './constants.js';

export type SwapFeeTierId = 'free' | 'vault-plus' | 'vault-private' | 'treasury-guard-business' | 'enterprise';

export interface SwapFeeTier {
  id: SwapFeeTierId;
  label: string;
  /** Product line the tier belongs to. */
  product: 'PQ Cold Vault' | 'PQ Authority & Treasury Guard';
  platformFeeBps: number;
}

/** Swap routing fee schedule (plan section 3.2.C). Undercuts the 50 bps self-custody benchmark. */
export const TREASURY_FEE_TIERS: Readonly<Record<SwapFeeTierId, SwapFeeTier>> = {
  free: { id: 'free', label: 'Free', product: 'PQ Cold Vault', platformFeeBps: 35 },
  'vault-plus': { id: 'vault-plus', label: 'Vault Plus', product: 'PQ Cold Vault', platformFeeBps: 20 },
  'vault-private': { id: 'vault-private', label: 'Vault Private', product: 'PQ Cold Vault', platformFeeBps: 10 },
  'treasury-guard-business': {
    id: 'treasury-guard-business',
    label: 'Treasury Guard Business',
    product: 'PQ Authority & Treasury Guard',
    platformFeeBps: 10,
  },
  enterprise: { id: 'enterprise', label: 'Treasury Guard Enterprise', product: 'PQ Authority & Treasury Guard', platformFeeBps: 5 },
};

export const SWAP_FEE_TIER_IDS = Object.keys(TREASURY_FEE_TIERS) as SwapFeeTierId[];

/** `platformFeeBps` for a tier. Throws on an unknown tier (never defaults to a fee). */
export function resolveSwapFeeBps(tier: SwapFeeTierId | string): number {
  const t = (TREASURY_FEE_TIERS as Record<string, SwapFeeTier | undefined>)[tier];
  if (!t) throw new Error(`unknown swap fee tier "${tier}"`);
  return t.platformFeeBps;
}

/** The tiers that charge exactly `bps` (empty when the fee is not one of ours). */
export function matchSwapFeeTiers(bps: number): SwapFeeTier[] {
  return SWAP_FEE_TIER_IDS.map((id) => TREASURY_FEE_TIERS[id]).filter((t) => t.platformFeeBps === bps);
}

/** Fee on a swap notional, in the notional's unit (indicative: Jupiter applies the bps on chain). */
export function estimateSwapFee(notional: number, bps: number): number {
  return (notional * bps) / 10_000;
}

/**
 * The treasury's fee token account for `mint`: the associated token account
 * of `treasuryOwner` (off-curve owners allowed, so the treasury can be a PQ
 * wallet PDA). It must exist before swaps that pay fees into it.
 */
export function treasuryFeeAccount(treasuryOwner: PublicKey, mint: PublicKey, tokenProgram: PublicKey = TOKEN_PROGRAM_ID): PublicKey {
  return getAssociatedTokenAddressSync(mint, treasuryOwner, true, tokenProgram);
}

export const JUPITER_SWAP_V2_BUILD_URL = 'https://api.jup.ag/swap/v2/build';

type KeyLike = PublicKey | string;
const b58 = (k: KeyLike) => (typeof k === 'string' ? new PublicKey(k).toBase58() : k.toBase58());

export interface JupiterSwapFeeQuoteInput {
  inputMint: KeyLike;
  outputMint: KeyLike;
  /** Input amount in base units (exact-in). */
  amount: bigint | number | string;
  /** Account that signs the swap: the PQ wallet PDA. */
  taker: KeyLike;
  tier: SwapFeeTierId;
  /** Treasury token account that collects the fee (see `treasuryFeeAccount`). */
  feeAccount: KeyLike;
  /** Default 50. */
  slippageBps?: number;
  /** Default true: only single-step routes are accepted (enforced by `checkJupiterBuild`). */
  onlyDirectRoutes?: boolean;
  /** Default and maximum: the accounts `Execute` can wrap (16). */
  maxAccounts?: number;
  baseUrl?: string;
}

export interface JupiterSwapFeeQuote {
  url: string;
  params: Record<string, string>;
  tier: SwapFeeTierId;
  platformFeeBps: number;
  feeAccount: string;
  onlyDirectRoutes: boolean;
  maxAccounts: number;
}

/**
 * Build the Jupiter Swap V2 `/build` request (GET) for a tier. Pure: no
 * network call. The API key goes in the `x-api-key` header, never in the URL.
 */
export function buildJupiterSwapFeeQuote(i: JupiterSwapFeeQuoteInput): JupiterSwapFeeQuote {
  const platformFeeBps = resolveSwapFeeBps(i.tier);
  const amount = BigInt(i.amount);
  if (amount <= 0n) throw new Error('amount must be positive');
  const slippageBps = i.slippageBps ?? 50;
  if (!Number.isInteger(slippageBps) || slippageBps < 0 || slippageBps > 10_000) throw new Error('slippageBps must be 0 to 10,000');
  const maxAccounts = Math.min(MAX_EXEC_ACCOUNTS, i.maxAccounts ?? MAX_EXEC_ACCOUNTS);
  if (!Number.isInteger(maxAccounts) || maxAccounts < 1) throw new Error('maxAccounts must be 1 to 16');
  const params: Record<string, string> = {
    inputMint: b58(i.inputMint),
    outputMint: b58(i.outputMint),
    amount: amount.toString(),
    taker: b58(i.taker),
    slippageBps: String(slippageBps),
    platformFeeBps: String(platformFeeBps),
    feeAccount: b58(i.feeAccount),
    maxAccounts: String(maxAccounts),
  };
  const url = `${i.baseUrl ?? JUPITER_SWAP_V2_BUILD_URL}?${new URLSearchParams(params).toString()}`;
  return { url, params, tier: i.tier, platformFeeBps, feeAccount: params.feeAccount!, onlyDirectRoutes: i.onlyDirectRoutes ?? true, maxAccounts };
}

// /build checks live in the Apache-2.0 core (swap-checks.ts); re-exported here.
export * from './swap-checks.js';
import type { JupiterBuildResponse } from './swap-checks.js';

type FetchLike = (url: string, init?: { headers?: Record<string, string> }) => Promise<{ ok: boolean; status: number; json(): Promise<unknown> }>;

/** Call `/build` for a quote (needs a Jupiter API key, sent as `x-api-key`). */
export async function fetchJupiterSwapBuild(
  quote: JupiterSwapFeeQuote,
  opts: { apiKey: string; fetch?: FetchLike },
): Promise<JupiterBuildResponse> {
  const f = opts.fetch ?? (globalThis.fetch as unknown as FetchLike);
  const res = await f(quote.url, { headers: { 'x-api-key': opts.apiKey, accept: 'application/json' } });
  const body = (await res.json().catch(() => ({}))) as JupiterBuildResponse & { error?: string };
  if (!res.ok || body.error) throw new Error(`jupiter /build: ${body.error ?? `HTTP ${res.status}`}`);
  if (!body.swapInstruction || !Array.isArray(body.routePlan)) throw new Error('jupiter /build: unexpected response');
  return body;
}

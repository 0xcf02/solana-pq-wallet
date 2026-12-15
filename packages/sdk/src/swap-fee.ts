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
import { PublicKey, TransactionInstruction } from '@solana/web3.js';
import { getAssociatedTokenAddressSync, TOKEN_PROGRAM_ID } from '@solana/spl-token';
import { Buffer } from 'buffer';
import { estimateExecuteTransactionBytes, type ExecuteBudget } from './budget.js';
import { MAX_EXEC_ACCOUNTS } from './constants.js';
import { decodeJupiterSwap, JUPITER_V6_PROGRAM, type JupiterSwapInfo } from './jupiter.js';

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

// ---------------------------------------------------------------- /build response

export interface JupiterBuildInstruction {
  programId: string;
  accounts: { pubkey: string; isSigner: boolean; isWritable: boolean }[];
  /** base64 */
  data: string;
}

export interface JupiterBuildResponse {
  inputMint: string;
  outputMint: string;
  inAmount: string;
  outAmount: string;
  otherAmountThreshold: string;
  swapMode: string;
  slippageBps: number;
  priceImpactPct?: string;
  routePlan: { swapInfo: { ammKey: string; label?: string; inputMint: string; outputMint: string; inAmount: string; outAmount: string }; percent?: number; bps?: number }[];
  computeBudgetInstructions?: JupiterBuildInstruction[];
  setupInstructions?: JupiterBuildInstruction[];
  swapInstruction: JupiterBuildInstruction;
  cleanupInstruction?: JupiterBuildInstruction | null;
  otherInstructions?: JupiterBuildInstruction[];
  addressesByLookupTableAddress?: Record<string, string[]> | null;
}

export function toTransactionInstruction(ix: JupiterBuildInstruction): TransactionInstruction {
  return new TransactionInstruction({
    programId: new PublicKey(ix.programId),
    keys: ix.accounts.map((a) => ({ pubkey: new PublicKey(a.pubkey), isSigner: a.isSigner, isWritable: a.isWritable })),
    data: Buffer.from(ix.data, 'base64'),
  });
}

export interface SwapFeePlan {
  quote: JupiterSwapFeeQuote;
  swapInstruction: TransactionInstruction;
  decoded: JupiterSwapInfo | null;
  routeSteps: number;
  budget: ExecuteBudget;
  /** Setup instructions (e.g. token-account creation) that must land in an earlier transaction. */
  setupInstructions: number;
  /** Empty when the swap can be PQ-signed as one `Execute`. */
  problems: string[];
  ok: boolean;
}

/**
 * Check a `/build` response against the quote before anything is signed:
 * direct route, the tier's exact fee in the signed bytes, the fee account,
 * the `Execute` account limit and the 1,232-byte packet budget.
 */
export function checkJupiterBuild(
  quote: JupiterSwapFeeQuote,
  res: JupiterBuildResponse,
  ctx: { wallet?: PublicKey; state?: PublicKey; feePayer?: PublicKey; guardian?: PublicKey } = {},
): SwapFeePlan {
  const problems: string[] = [];
  const swap = toTransactionInstruction(res.swapInstruction);
  const decoded = decodeJupiterSwap(swap);
  const routeSteps = decoded?.routeSteps ?? res.routePlan.length;

  if (!swap.programId.equals(JUPITER_V6_PROGRAM)) problems.push(`swap instruction targets ${swap.programId.toBase58()}, not the Jupiter v6 program`);
  if (!decoded) problems.push('swap instruction could not be decoded: the fee cannot be verified');
  else if (decoded.platformFeeBps !== quote.platformFeeBps) {
    problems.push(`signed platform fee is ${decoded.platformFeeBps} bps, the ${quote.tier} tier charges ${quote.platformFeeBps} bps`);
  }
  if (quote.onlyDirectRoutes && (res.routePlan.length !== 1 || routeSteps !== 1)) {
    problems.push(`route has ${Math.max(res.routePlan.length, routeSteps)} steps; only direct (single-pool) routes fit one Execute`);
  }
  if (quote.platformFeeBps > 0 && !swap.keys.some((k) => k.pubkey.toBase58() === quote.feeAccount)) {
    problems.push(`fee account ${quote.feeAccount} is not in the swap instruction`);
  }
  const budget = estimateExecuteTransactionBytes({
    instruction: swap,
    wallet: ctx.wallet,
    state: ctx.state,
    feePayer: ctx.feePayer,
    extraSigners: ctx.guardian ? [ctx.guardian] : [],
  });
  problems.push(...budget.reasons);
  return {
    quote,
    swapInstruction: swap,
    decoded,
    routeSteps,
    budget,
    setupInstructions: res.setupInstructions?.length ?? 0,
    problems,
    ok: problems.length === 0,
  };
}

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

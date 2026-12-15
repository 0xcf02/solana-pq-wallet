// SPDX-License-Identifier: Apache-2.0
/**
 * Pre-signing checks of a Jupiter `/build` swap against its quote (gap 5:
 * Apache-2.0 core). A wallet runs them before a swap is PQ-signed: the swap
 * must target the Jupiter v6 program, carry exactly the quoted platform fee
 * to the quoted fee account, follow a direct route when one was asked for,
 * and fit one `Execute`. The BSL `swap-fee.ts` builds quotes and re-exports
 * this module.
 */
import { PublicKey, TransactionInstruction } from '@solana/web3.js';
import { Buffer } from 'buffer';
import { estimateExecuteTransactionBytes, type ExecuteBudget } from './budget.js';
import { decodeJupiterSwap, JUPITER_V6_PROGRAM, type JupiterSwapInfo } from './jupiter.js';

/** The quoted terms a build is checked against (a subset of `JupiterSwapFeeQuote`). */
export interface SwapQuoteTerms {
  tier: string;
  platformFeeBps: number;
  feeAccount: string;
  onlyDirectRoutes: boolean;
}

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

export interface SwapFeePlan<Q extends SwapQuoteTerms = SwapQuoteTerms> {
  quote: Q;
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
export function checkJupiterBuild<Q extends SwapQuoteTerms>(
  quote: Q,
  res: JupiterBuildResponse,
  ctx: { wallet?: PublicKey; state?: PublicKey; feePayer?: PublicKey; guardian?: PublicKey } = {},
): SwapFeePlan<Q> {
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

/**
 * Read-only decoder for Jupiter aggregator (v6 program) swap instructions,
 * so a wallet can show the integrator fee, slippage and route length of a
 * swap before the user signs it.
 *
 * It never changes how an instruction is graded: `inspectWalletInstruction`
 * still labels the Jupiter program an unverified CPI that needs an explicit
 * acknowledgment. This module only adds fee transparency next to that review.
 *
 * Layouts (Anchor, little endian), checked against mainnet transactions on
 * December 15, 2026:
 * * v2 family (`route_v2`, `exact_out_route_v2`, and their `shared_accounts_`
 *   variants, which add a leading `id: u8`): `amount u64, quoted_amount u64,
 *   slippage_bps u16, platform_fee_bps u16, positive_slippage_bps u16,
 *   route_plan Vec<RoutePlanStepV2>`.
 * * v1 family (`route`, `shared_accounts_route`, `exact_out_route`, ...):
 *   `[id u8,] route_plan Vec<RoutePlanStep>, ..., slippage_bps u16,
 *   platform_fee_bps u8` (the fee and slippage are the last 3 bytes).
 */
import { PublicKey, type TransactionInstruction } from '@solana/web3.js';
import { sha256v } from './bytes.js';

/** Jupiter aggregator v6 program (mainnet). */
export const JUPITER_V6_PROGRAM = new PublicKey('JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4');

type Layout = { family: 'v1' | 'v2'; shared: boolean; exactOut: boolean; tokenLedger: boolean };

const LAYOUTS: Record<string, Layout> = {
  route: { family: 'v1', shared: false, exactOut: false, tokenLedger: false },
  shared_accounts_route: { family: 'v1', shared: true, exactOut: false, tokenLedger: false },
  exact_out_route: { family: 'v1', shared: false, exactOut: true, tokenLedger: false },
  shared_accounts_exact_out_route: { family: 'v1', shared: true, exactOut: true, tokenLedger: false },
  route_with_token_ledger: { family: 'v1', shared: false, exactOut: false, tokenLedger: true },
  shared_accounts_route_with_token_ledger: { family: 'v1', shared: true, exactOut: false, tokenLedger: true },
  route_v2: { family: 'v2', shared: false, exactOut: false, tokenLedger: false },
  shared_accounts_route_v2: { family: 'v2', shared: true, exactOut: false, tokenLedger: false },
  exact_out_route_v2: { family: 'v2', shared: false, exactOut: true, tokenLedger: false },
  shared_accounts_exact_out_route_v2: { family: 'v2', shared: true, exactOut: true, tokenLedger: false },
};

const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');

/** Anchor instruction discriminator: `sha256("global:<name>")[..8]`. */
export function anchorDiscriminator(name: string): Uint8Array {
  return sha256v(new TextEncoder().encode(`global:${name}`)).subarray(0, 8);
}

const BY_DISCRIMINATOR = new Map(Object.entries(LAYOUTS).map(([name, l]) => [hex(anchorDiscriminator(name)), { name, ...l }]));

export interface JupiterSwapInfo {
  /** Anchor instruction name, e.g. `route_v2`. */
  instruction: string;
  /** Integrator (platform) fee in basis points, signed into the instruction. */
  platformFeeBps: number;
  slippageBps: number;
  /** Exact-in: input amount; exact-out: output amount. `null` when not encoded (token-ledger variants). */
  amount: bigint | null;
  /** Exact-in: quoted output; exact-out: quoted input. */
  quotedAmount: bigint;
  swapMode: 'ExactIn' | 'ExactOut';
  /** Number of route-plan steps (1 = a single direct pool). */
  routeSteps: number;
  /** v2 only: share of positive slippage kept by the integrator. */
  positiveSlippageBps: number | null;
}

/**
 * Decode a Jupiter v6 swap instruction. Returns `null` for other programs,
 * other Jupiter instructions and anything malformed.
 */
export function decodeJupiterSwap(ix: TransactionInstruction): JupiterSwapInfo | null {
  if (!ix.programId.equals(JUPITER_V6_PROGRAM)) return null;
  const d = Uint8Array.from(ix.data);
  if (d.length < 8) return null;
  const layout = BY_DISCRIMINATOR.get(hex(d.subarray(0, 8)));
  if (!layout) return null;
  const v = new DataView(d.buffer, d.byteOffset, d.byteLength);
  const swapMode = layout.exactOut ? 'ExactOut' : 'ExactIn';
  const base = 8 + (layout.shared ? 1 : 0);
  try {
    if (layout.family === 'v2') {
      if (d.length < base + 30) return null;
      return {
        instruction: layout.name,
        amount: v.getBigUint64(base, true),
        quotedAmount: v.getBigUint64(base + 8, true),
        slippageBps: v.getUint16(base + 16, true),
        platformFeeBps: v.getUint16(base + 18, true),
        positiveSlippageBps: v.getUint16(base + 20, true),
        routeSteps: v.getUint32(base + 22, true),
        swapMode,
      };
    }
    // v1: the route plan comes first, the fixed-size tail last.
    const tail = layout.tokenLedger ? 11 : 19;
    if (d.length < base + 4 + tail) return null;
    const end = d.length;
    return {
      instruction: layout.name,
      amount: layout.tokenLedger ? null : v.getBigUint64(end - 19, true),
      quotedAmount: v.getBigUint64(end - 11, true),
      slippageBps: v.getUint16(end - 3, true),
      platformFeeBps: d[end - 1]!,
      positiveSlippageBps: null,
      routeSteps: v.getUint32(base, true),
      swapMode,
    };
  } catch {
    return null;
  }
}

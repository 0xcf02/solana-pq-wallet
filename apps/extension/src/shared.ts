/** Message protocol between popup / content script and the background worker. */

export const RPC_URL = 'https://api.devnet.solana.com';
export const CHAIN = 'solana:devnet' as const;

export type PopupRequest =
  | { type: 'status' }
  | { type: 'create'; password: string }
  | { type: 'import'; seedHex: string; password: string }
  | { type: 'unlock'; password: string }
  | { type: 'lock' }
  | { type: 'initialize' }
  | { type: 'sendSol'; to: string; sol: string }
  | { type: 'sendToken'; mint: string; to: string; amount: string }
  | { type: 'rotate' }
  | { type: 'exportSeed'; password: string }
  | { type: 'pending'; id: string }
  | { type: 'resolve'; id: string; approved: boolean; acknowledged?: boolean }
  | { type: 'forgetOrigin'; origin: string };

export type DappRequest =
  | { type: 'dapp:connect'; silent?: boolean }
  | { type: 'dapp:disconnect' }
  | { type: 'dapp:signAndSend'; transaction: string };

export interface Envelope<T> {
  channel: 'popup' | 'dapp';
  request: T;
}

export type Reply<T = unknown> = { ok: true; result: T } | { ok: false; error: string };

export interface StatusResult {
  hasVault: boolean;
  unlocked: boolean;
  address?: string;
  state?: string;
  initialized?: boolean;
  epoch?: number;
  spentBitmask?: string;
  /** One-time keys left for regular actions (leaves 61-63 are kept for rotation). */
  remainingLeaves?: number;
  /** Regular-action keys per tree (61). */
  keyTotal?: number;
  actions?: string;
  walletSol?: number;
  burner?: string;
  burnerSol?: number;
  origins: string[];
}

export interface ActionResult {
  signature: string;
  explorerUrl: string;
  txBytes: number;
  computeUnits: number | null;
  leaf?: number;
  epoch?: number;
}

export type RiskLevel = 'block' | 'high' | 'warn' | 'info';

export interface Finding {
  level: RiskLevel;
  title: string;
  detail: string;
}

export interface PendingView {
  id: string;
  origin: string;
  kind: 'connect' | 'signAndSend';
  summary: string[];
  /** Decoded review of the instruction the wallet PDA would sign (signAndSend, unlocked wallet). */
  findings?: Finding[];
  /** Most severe finding: `block` cannot be approved, `high` needs an acknowledgment. */
  risk?: RiskLevel;
  /** Decoded swap / routing fee of a Jupiter swap (display only; the P4 review above still gates approval). */
  swap?: SwapFeeView | null;
  /** Size of the PQ `Execute` transaction that would be signed. */
  budget?: BudgetView;
}

export interface SwapFeeView {
  instruction: string;
  platformFeeBps: number;
  slippageBps: number;
  routeSteps: number;
  /** Solana PQ Wallet tiers that charge exactly this fee (empty: the fee goes to the site's own fee account). */
  matchingTiers: string[];
}

export interface BudgetView {
  txBytes: number;
  limit: number;
  fits: boolean;
  reasons: string[];
}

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
  | { type: 'airdrop' }
  | { type: 'sendSol'; to: string; sol: string }
  | { type: 'sendToken'; mint: string; to: string; amount: string }
  | { type: 'rotate' }
  | { type: 'exportSeed'; password: string }
  | { type: 'pending'; id: string }
  | { type: 'resolve'; id: string; approved: boolean }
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
  remainingLeaves?: number;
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

export interface PendingView {
  id: string;
  origin: string;
  kind: 'connect' | 'signAndSend';
  summary: string[];
}

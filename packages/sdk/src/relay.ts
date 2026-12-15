/**
 * Client for a fee-sponsoring relayer (paymaster), such as the Devnet
 * `/api/relay` endpoint of the web hub.
 *
 * Solana L1 still requires an Ed25519 fee-payer signature. With a relayer
 * the user holds no Ed25519 key at all: the client builds the transaction
 * with the relayer as fee payer, adds any local signatures (new accounts,
 * the hybrid-mode guardian), and posts it. The relayer checks it against a
 * policy, signs as fee payer, and broadcasts. It can censor, but it cannot
 * steal or alter anything: every byte of a wallet action is covered by the
 * Merkle-Winternitz signature, and the relayer's own key is refused in any
 * instruction slot where it could be spent.
 *
 * Wire protocol (JSON over HTTPS):
 *   GET  <url>                         -> RelayInfo
 *   POST <url> { transaction: base64 } -> { signature, transaction: base64 }
 *   POST <url> { op: "drip", state, wallet } -> { signature, lamports }
 *   errors                             -> { error, logs? } with HTTP 4xx / 5xx
 *
 * An optional `Authorization: Bearer <api key>` selects a paid paymaster
 * tier; without it the free public tier applies. Sponsored responses carry
 * off-chain metering headers (`METERING_HEADERS`), exposed as `telemetry`.
 */
import { PublicKey, type Transaction } from '@solana/web3.js';
import { Buffer } from 'buffer';
import { decodeProgramError, PqWalletError } from './client.js';

/** Something that adds the fee-payer signature and broadcasts. */
export interface TransactionSubmitter {
  readonly publicKey: PublicKey;
  submit(tx: Transaction): Promise<{ signature: string; raw: Uint8Array }>;
}

export interface RelayInfo {
  relayer: string;
  cluster: string;
  programId: string;
  /** Lamports a `drip` sends to an initialized PQ wallet (0 = disabled). */
  dripLamports: number;
  policy: string[];
  /** Paymaster tier selected by the API key sent (absent on older relayers). */
  tier?: string;
}

/** Off-chain metering headers of a sponsored relay response. */
export const METERING_HEADERS = {
  tier: 'x-pq-tier',
  actionFeeUsd: 'x-pq-action-fee-usd',
  gasAdminBps: 'x-pq-gas-admin-bps',
  estimatedNetworkLamports: 'x-pq-estimated-network-lamports',
  billableAction: 'x-pq-billable-action',
  meteredActions: 'x-pq-metered-actions',
  settlement: 'x-pq-settlement',
  meteringId: 'x-pq-metering-id',
} as const;

/**
 * What the paymaster recorded for one sponsored transaction. Bookkeeping
 * only: the relayer signed as fee payer and moved nothing else.
 */
export interface PaymasterTelemetry {
  tier: string;
  /** USD action fee recorded for this transaction (`RotateRoot` and the free tier are $0). */
  actionFeeUsd: number;
  /** Admin fee on sponsored gas, in basis points of the network cost. */
  gasAdminBps: number;
  /** Base fee + priority fee + funded rent, as estimated by the relayer. */
  estimatedNetworkLamports: number;
  /** True when the transaction holds an action billed at a non-zero price. */
  billableAction: boolean;
  meteredActions: string[];
  /** `devnet-free` (recorded, never charged) or `ledger`. */
  settlement: string;
  meteringId: string;
}

interface HeadersLike {
  get(name: string): string | null;
}

/** Parse the metering headers of a relay response (`null` when absent). */
export function parsePaymasterTelemetry(headers: HeadersLike | undefined): PaymasterTelemetry | null {
  const tier = headers?.get(METERING_HEADERS.tier);
  if (!headers || !tier || headers.get(METERING_HEADERS.meteringId) === null) return null;
  const num = (h: string) => Number(headers.get(h) ?? 0);
  const actions = headers.get(METERING_HEADERS.meteredActions) ?? '';
  return {
    tier,
    actionFeeUsd: num(METERING_HEADERS.actionFeeUsd),
    gasAdminBps: num(METERING_HEADERS.gasAdminBps),
    estimatedNetworkLamports: num(METERING_HEADERS.estimatedNetworkLamports),
    billableAction: headers.get(METERING_HEADERS.billableAction) === 'true',
    meteredActions: actions && actions !== 'none' ? actions.split(',') : [],
    settlement: headers.get(METERING_HEADERS.settlement) ?? '',
    meteringId: headers.get(METERING_HEADERS.meteringId) ?? '',
  };
}

type FetchLike = (input: string, init?: { method?: string; headers?: Record<string, string>; body?: string }) => Promise<{
  ok: boolean;
  status: number;
  headers?: HeadersLike;
  json(): Promise<unknown>;
}>;

async function call<T>(fetchImpl: FetchLike, url: string, body?: unknown, apiKey?: string): Promise<{ json: T; headers?: HeadersLike }> {
  const auth: Record<string, string> = apiKey ? { authorization: `Bearer ${apiKey}` } : {};
  const res = await fetchImpl(
    url,
    body === undefined
      ? apiKey
        ? { headers: auth }
        : undefined
      : { method: 'POST', headers: { 'content-type': 'application/json', ...auth }, body: JSON.stringify(body) },
  );
  const json = (await res.json().catch(() => ({}))) as T & { error?: string; logs?: string[] };
  if (!res.ok || json.error) {
    const logs = json.logs ?? [];
    const text = `${json.error ?? `HTTP ${res.status}`}\n${logs.join('\n')}`;
    const decoded = decodeProgramError(text);
    throw new PqWalletError(decoded ? `${decoded.name}: ${decoded.message}` : `relay: ${json.error ?? res.status}`, decoded, logs);
  }
  return { json, headers: res.headers };
}

export interface RelayConnectOptions {
  /** Paymaster API key (Pro, Business or Enterprise); omit for the free public tier. */
  apiKey?: string;
}

export class RelayFeePayer implements TransactionSubmitter {
  /** Metering record of the last sponsored transaction, if the relayer sent one. */
  lastTelemetry: PaymasterTelemetry | null = null;

  private constructor(
    readonly url: string,
    readonly publicKey: PublicKey,
    readonly info: RelayInfo,
    private readonly fetchImpl: FetchLike,
    private readonly apiKey?: string,
  ) {}

  /** Discover the relayer key and policy (`GET url`). */
  static async connect(
    url: string,
    fetchImpl: FetchLike = globalThis.fetch as unknown as FetchLike,
    opts: RelayConnectOptions = {},
  ): Promise<RelayFeePayer> {
    const { json: info } = await call<RelayInfo>(fetchImpl, url, undefined, opts.apiKey);
    return new RelayFeePayer(url, new PublicKey(info.relayer), info, fetchImpl, opts.apiKey);
  }

  async submit(tx: Transaction): Promise<{ signature: string; raw: Uint8Array; telemetry?: PaymasterTelemetry }> {
    if (!tx.feePayer?.equals(this.publicKey)) throw new Error('transaction fee payer must be the relayer');
    const wire = tx.serialize({ requireAllSignatures: false, verifySignatures: false });
    const { json: out, headers } = await call<{ signature: string; transaction: string }>(
      this.fetchImpl,
      this.url,
      { transaction: Buffer.from(wire).toString('base64') },
      this.apiKey,
    );
    this.lastTelemetry = parsePaymasterTelemetry(headers);
    return {
      signature: out.signature,
      raw: Uint8Array.from(Buffer.from(out.transaction, 'base64')),
      ...(this.lastTelemetry ? { telemetry: this.lastTelemetry } : {}),
    };
  }

  /** Ask the relayer to send a little Devnet SOL to an initialized PQ wallet (state PDA + wallet PDA). */
  async drip(state: PublicKey, wallet: PublicKey): Promise<{ signature: string; lamports: number }> {
    const { json } = await call<{ signature: string; lamports: number }>(
      this.fetchImpl,
      this.url,
      { op: 'drip', state: state.toBase58(), wallet: wallet.toBase58() },
      this.apiKey,
    );
    return json;
  }
}

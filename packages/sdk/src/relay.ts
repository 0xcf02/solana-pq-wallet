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
 * The relayer's reply is not trusted either (security review SR-02):
 * `submit` accepts it only if the returned transaction carries exactly the
 * submitted message, a valid fee-payer signature from the relayer key, the
 * client's own signatures unchanged, and a reported signature that is that
 * fee-payer signature. Confirmation is then polled from the client's own RPC
 * connection, so a relayer cannot pass off another transaction as this one.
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
import { PublicKey, Transaction } from '@solana/web3.js';
import { decodeTransaction, serializeTransaction, verifySignatures, type BuiltTransaction, type DecodedTransaction } from './tx-format.js';
import { Buffer } from 'buffer';
import bs58 from './bs58.js';
import { bytesEqual } from './bytes.js';
import { decodeProgramError, PqWalletError } from './client.js';

/** Something that adds the fee-payer signature and broadcasts. */
export interface TransactionSubmitter {
  readonly publicKey: PublicKey;
  submit(tx: Transaction): Promise<{ signature: string; raw: Uint8Array }>;
  /** Any format (legacy, v0, v1): the submitter adds the fee-payer signature. */
  submitBuilt?(tx: BuiltTransaction): Promise<{ signature: string; raw: Uint8Array }>;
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
    const raw = verifyRelayReply(tx, this.publicKey, out);
    this.lastTelemetry = parsePaymasterTelemetry(headers);
    return {
      signature: out.signature,
      raw,
      ...(this.lastTelemetry ? { telemetry: this.lastTelemetry } : {}),
    };
  }

  /** Submit a legacy, v0 or v1 transaction (see `tx-format.ts`); same checks as `submit`. */
  async submitBuilt(tx: BuiltTransaction): Promise<{ signature: string; raw: Uint8Array; telemetry?: PaymasterTelemetry }> {
    if (!tx.signers[0]?.equals(this.publicKey)) throw new Error('transaction fee payer must be the relayer');
    const { json: out, headers } = await call<{ signature: string; transaction: string }>(
      this.fetchImpl,
      this.url,
      { transaction: Buffer.from(serializeTransaction(tx)).toString('base64') },
      this.apiKey,
    );
    const raw = verifyBuiltRelayReply(tx, this.publicKey, out);
    this.lastTelemetry = parsePaymasterTelemetry(headers);
    return { signature: out.signature, raw, ...(this.lastTelemetry ? { telemetry: this.lastTelemetry } : {}) };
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

/**
 * Check a relayer's reply against the transaction the client submitted and
 * return the signed wire bytes. Throws `PqWalletError` unless:
 *
 * - the returned transaction deserializes and its message is byte-identical
 *   to the submitted one;
 * - its first signature is the relayer's (the fee payer) and verifies;
 * - every signature the client had already added is unchanged, and every
 *   signature present verifies;
 * - the reported signature is that fee-payer signature, i.e. the id of this
 *   very transaction.
 */
export function verifyRelayReply(
  submitted: Transaction,
  relayer: PublicKey,
  reply: { signature?: unknown; transaction?: unknown },
): Uint8Array {
  const bad = (why: string): never => {
    throw new PqWalletError(`relay reply rejected: ${why}`, null);
  };
  if (typeof reply.signature !== 'string' || typeof reply.transaction !== 'string') bad('missing signature or transaction');
  const raw = Uint8Array.from(Buffer.from(reply.transaction as string, 'base64'));
  let returned: Transaction;
  try {
    returned = Transaction.from(raw);
  } catch {
    return bad('the returned transaction does not deserialize');
  }
  if (!bytesEqual(returned.serializeMessage(), submitted.serializeMessage())) bad('the relayer changed the transaction message');
  const fee = returned.signatures[0];
  if (!fee || !fee.publicKey.equals(relayer) || !fee.signature) bad('the fee-payer signature is missing');
  for (const mine of submitted.signatures) {
    if (!mine.signature) continue;
    const theirs = returned.signatures.find((s) => s.publicKey.equals(mine.publicKey));
    if (!theirs?.signature || !bytesEqual(theirs.signature, mine.signature)) bad(`the signature of ${mine.publicKey.toBase58()} was altered`);
  }
  if (!returned.verifySignatures(true)) bad('a signature is missing or does not verify');
  if (bs58.encode(fee!.signature!) !== reply.signature) bad('the reported signature is not this transaction\'s');
  return raw;
}

/**
 * `verifyRelayReply` for any transaction format: the reply must be the same
 * format with a byte-identical message, the relayer's fee-payer signature
 * first and valid, the client's signatures unchanged, every signature valid,
 * and the reported signature equal to the fee-payer signature.
 */
export function verifyBuiltRelayReply(
  submitted: BuiltTransaction,
  relayer: PublicKey,
  reply: { signature?: unknown; transaction?: unknown },
): Uint8Array {
  const bad = (why: string): never => {
    throw new PqWalletError(`relay reply rejected: ${why}`, null);
  };
  if (typeof reply.signature !== 'string' || typeof reply.transaction !== 'string') bad('missing signature or transaction');
  const raw = Uint8Array.from(Buffer.from(reply.transaction as string, 'base64'));
  let returned: DecodedTransaction;
  try {
    returned = decodeTransaction(raw);
  } catch {
    return bad('the returned transaction does not deserialize');
  }
  if (returned.format !== submitted.format) bad('the relayer changed the transaction format');
  if (!bytesEqual(returned.message, submitted.message)) bad('the relayer changed the transaction message');
  if (!returned.signers[0]?.equals(relayer)) bad('the fee payer is not the relayer');
  submitted.signatures.forEach((mine, i) => {
    if (mine.every((b) => b === 0)) return;
    if (!bytesEqual(returned.signatures[i] ?? new Uint8Array(0), mine)) bad(`the signature of ${submitted.signers[i]!.toBase58()} was altered`);
  });
  if (!verifySignatures(returned, true)) bad('a signature is missing or does not verify');
  if (bs58.encode(returned.signatures[0]!) !== reply.signature) bad("the reported signature is not this transaction's");
  return raw;
}

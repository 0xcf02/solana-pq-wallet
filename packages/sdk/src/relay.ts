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
}

type FetchLike = (input: string, init?: { method?: string; headers?: Record<string, string>; body?: string }) => Promise<{
  ok: boolean;
  status: number;
  json(): Promise<unknown>;
}>;

async function call<T>(fetchImpl: FetchLike, url: string, body?: unknown): Promise<T> {
  const res = await fetchImpl(url, body === undefined ? undefined : {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(body),
  });
  const json = (await res.json().catch(() => ({}))) as T & { error?: string; logs?: string[] };
  if (!res.ok || json.error) {
    const logs = json.logs ?? [];
    const text = `${json.error ?? `HTTP ${res.status}`}\n${logs.join('\n')}`;
    const decoded = decodeProgramError(text);
    throw new PqWalletError(decoded ? `${decoded.name}: ${decoded.message}` : `relay: ${json.error ?? res.status}`, decoded, logs);
  }
  return json;
}

export class RelayFeePayer implements TransactionSubmitter {
  private constructor(
    readonly url: string,
    readonly publicKey: PublicKey,
    readonly info: RelayInfo,
    private readonly fetchImpl: FetchLike,
  ) {}

  /** Discover the relayer key and policy (`GET url`). */
  static async connect(url: string, fetchImpl: FetchLike = globalThis.fetch as unknown as FetchLike): Promise<RelayFeePayer> {
    const info = await call<RelayInfo>(fetchImpl, url);
    return new RelayFeePayer(url, new PublicKey(info.relayer), info, fetchImpl);
  }

  async submit(tx: Transaction): Promise<{ signature: string; raw: Uint8Array }> {
    if (!tx.feePayer?.equals(this.publicKey)) throw new Error('transaction fee payer must be the relayer');
    const wire = tx.serialize({ requireAllSignatures: false, verifySignatures: false });
    const out = await call<{ signature: string; transaction: string }>(this.fetchImpl, this.url, {
      transaction: Buffer.from(wire).toString('base64'),
    });
    return { signature: out.signature, raw: Uint8Array.from(Buffer.from(out.transaction, 'base64')) };
  }

  /** Ask the relayer to send a little Devnet SOL to an initialized PQ wallet (state PDA + wallet PDA). */
  async drip(state: PublicKey, wallet: PublicKey): Promise<{ signature: string; lamports: number }> {
    return call(this.fetchImpl, this.url, { op: 'drip', state: state.toBase58(), wallet: wallet.toBase58() });
  }
}

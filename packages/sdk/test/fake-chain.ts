/**
 * In-memory stand-in for the RPC methods the client uses, for the client
 * safety and security-remediation tests. Not a test file itself (the test
 * glob is `test/*.test.ts`).
 */
import { decodeTransaction } from '../src/tx-format.js';
import bs58 from '../src/bs58.js';
import { PublicKey, Transaction, type Connection } from '@solana/web3.js';
import { Buffer } from 'buffer';
import { Tag, type KeyValueStore, type PqWallet } from '../src/index.js';

export const SLOT = 1_000_000;
export const tick = () => new Promise((r) => setTimeout(r, Math.random() * 3));

/** Async store with random latency, so unlocked read-modify-write would interleave. */
export function slowStore(): KeyValueStore & { data: Map<string, string> } {
  const data = new Map<string, string>();
  return {
    data,
    getItem: async (k) => {
      await tick();
      return data.get(k) ?? null;
    },
    setItem: async (k, v) => {
      await tick();
      data.set(k, v);
    },
  };
}

export function stateAccount(wallet: PqWallet, epoch = 0, spent = 0n): Buffer {
  const d = Buffer.alloc(128);
  d[0] = 0x50;
  d[1] = 2;
  d.writeUInt32LE(epoch, 4);
  d.writeBigUInt64LE(spent, 8);
  d.set(wallet.vaultId, 24);
  return d;
}

export interface HistoryEntry {
  signature: string;
  slot: number;
  failed: boolean;
  tx: Transaction;
  /** Transaction version as the RPC reports it (legacy if absent; SIMD-0385 v1 is 1). */
  version?: number;
  /** Log lines served in `meta.logMessages`. */
  logs?: string[];
}

export interface FakeChain {
  conn: Connection;
  /** Every transaction handed to `sendRawTransaction`, in order. */
  sent: Transaction[];
  /** The next `failSends` sends throw a network error. */
  failSends: number;
  slot: number;
  spent: bigint;
  epoch: number;
  /**
   * A sent `RotateRoot` stages the next tree and a sent `ConfirmRotation`
   * installs it, as protocol v3 does (true by default).
   */
  landRotations: boolean;
  /** Staged rotation (the pending PDA), if any. */
  pending: { nextEpoch: number; root: Uint8Array; pubSeed: Uint8Array } | null;
  /** Lamports in the wallet PDA (pays the pending account's rent). */
  walletBalance: number;
  /** Transactions touching the state PDA, newest first. */
  history: HistoryEntry[];
  /** `getSignaturesForAddress` throws. */
  historyUnavailable: boolean;
  /** Extra accounts served by `getAccountInfo`, by address. */
  accounts: Map<string, { owner: PublicKey; data: Buffer; lamports: number; executable: boolean }>;
  /** Record `tx` in the state PDA's history (newest first). */
  publish(tx: Transaction, opts: { failed: boolean; slot?: number; version?: number; logs?: string[] }): string;
}

export function fakeChain(wallet: PqWallet, spent = 0n): FakeChain {
  let n = 0;
  const chain: FakeChain = {
    sent: [],
    failSends: 0,
    slot: SLOT,
    spent,
    epoch: 0,
    landRotations: true,
    pending: null,
    walletBalance: 10_000_000_000,
    history: [],
    historyUnavailable: false,
    accounts: new Map(),
    publish(tx, opts) {
      const signature = `hist${++n}`;
      chain.history.unshift({ signature, slot: opts.slot ?? chain.slot, failed: opts.failed, tx, version: opts.version, logs: opts.logs });
      return signature;
    },
    conn: undefined as unknown as Connection,
  };
  const historyBySig = (sig: string) => chain.history.find((h) => h.signature === sig);
  chain.conn = {
    getAccountInfo: async (key: PublicKey) => {
      await tick();
      const extra = chain.accounts.get(key.toBase58());
      if (extra) return extra;
      if (key.equals(wallet.pending)) {
        if (!chain.pending) return null;
        const d = Buffer.alloc(40);
        d[0] = 0x52;
        d[1] = 1;
        d.writeUInt32LE(chain.pending.nextEpoch, 4);
        Buffer.from(chain.pending.root).copy(d, 8);
        Buffer.from(chain.pending.pubSeed).copy(d, 24);
        return { owner: wallet.programId, data: d, lamports: 1_000_000, executable: false };
      }
      if (!key.equals(wallet.state)) return null;
      return { owner: wallet.programId, data: stateAccount(wallet, chain.epoch, chain.spent), lamports: 1, executable: false };
    },
    getMinimumBalanceForRentExemption: async () => 1_169_280,
    getBalance: async (key: PublicKey) => (key.equals(wallet.address) ? chain.walletBalance : 0),
    getSlot: async () => chain.slot,
    getLatestBlockhash: async () => ({ blockhash: new PublicKey(new Uint8Array(32).fill(7)).toBase58(), lastValidBlockHeight: 10 }),
    sendRawTransaction: async (raw: Uint8Array) => {
      const decoded = decodeTransaction(raw);
      const tx = new Transaction().add(...decoded.instructions);
      tx.feePayer = decoded.feePayer;
      tx.recentBlockhash = decoded.recentBlockhash;
      chain.sent.push(tx);
      if (chain.failSends > 0) {
        chain.failSends -= 1;
        throw new Error('fetch failed: network timeout');
      }
      for (const ix of decoded.instructions) {
        if (!ix.programId.equals(wallet.programId) || !chain.landRotations) continue;
        const leaf = ix.data.readUInt32LE(1);
        if (ix.data[0] === Tag.RotateRoot) {
          // Protocol v4 (I7): a leaf-63 stage cannot replace a pending rotation
          // unless leaf 63 is the last unspent leaf.
          if (leaf === 63 && chain.pending && (chain.spent | (1n << 63n)) !== (1n << 64n) - 1n) {
            throw new Error('Transaction simulation failed: custom program error: 0x1c');
          }
          const args = ix.data.subarray(ix.data.length - 32);
          chain.spent |= 1n << BigInt(leaf);
          chain.pending = { nextEpoch: chain.epoch + 1, root: Uint8Array.from(args.subarray(0, 16)), pubSeed: Uint8Array.from(args.subarray(16)) };
        } else if (ix.data[0] === Tag.ConfirmRotation && chain.pending) {
          chain.epoch = chain.pending.nextEpoch;
          chain.spent = 1n << BigInt(leaf);
          chain.pending = null;
        }
      }
      return decoded.signatures[0] ? bs58.encode(decoded.signatures[0]) : 'sig' + chain.sent.length;
    },
    getSignatureStatuses: async () => ({ value: [{ confirmationStatus: 'confirmed', err: null }] }),
    getBlockHeight: async () => 1,
    getSignaturesForAddress: async (_addr: PublicKey, opts: { before?: string; limit?: number } = {}) => {
      await tick();
      if (chain.historyUnavailable) throw new Error('429 Too Many Requests');
      let list = chain.history;
      if (opts.before) list = list.slice(list.findIndex((h) => h.signature === opts.before) + 1);
      return list.slice(0, opts.limit ?? 1000).map((h) => ({ signature: h.signature, slot: h.slot, err: h.failed ? { InstructionError: [0, { Custom: 4 }] } : null }));
    },
    getTransaction: async (sig: string, opts: { maxSupportedTransactionVersion?: number } = {}) => {
      const h = historyBySig(sig);
      if (!h) return { slot: SLOT, meta: { computeUnitsConsumed: 1 } };
      // The RPC refuses a versioned transaction above the client's stated maximum (error -32015).
      if (h.version !== undefined && (opts.maxSupportedTransactionVersion === undefined || h.version > opts.maxSupportedTransactionVersion)) {
        throw new Error(`failed to get transaction: Transaction version (${h.version}) is not supported by the requesting client`);
      }
      return {
        slot: h.slot,
        version: h.version ?? 'legacy',
        meta: { err: h.failed ? { InstructionError: [0, { Custom: 4 }] } : null, computeUnitsConsumed: 1, logMessages: h.logs ?? [] },
        transaction: { message: h.tx.compileMessage(), signatures: [] },
      };
    },
  } as unknown as Connection;
  return chain;
}

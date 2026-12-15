/**
 * In-memory stand-in for the RPC methods the client uses, for the client
 * safety and security-remediation tests. Not a test file itself (the test
 * glob is `test/*.test.ts`).
 */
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
  /** A sent `RotateRoot` advances the epoch (true by default). */
  landRotations: boolean;
  /** Transactions touching the state PDA, newest first. */
  history: HistoryEntry[];
  /** `getSignaturesForAddress` throws. */
  historyUnavailable: boolean;
  /** Extra accounts served by `getAccountInfo`, by address. */
  accounts: Map<string, { owner: PublicKey; data: Buffer; lamports: number; executable: boolean }>;
  /** Record `tx` in the state PDA's history (newest first). */
  publish(tx: Transaction, opts: { failed: boolean; slot?: number }): string;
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
    history: [],
    historyUnavailable: false,
    accounts: new Map(),
    publish(tx, opts) {
      const signature = `hist${++n}`;
      chain.history.unshift({ signature, slot: opts.slot ?? chain.slot, failed: opts.failed, tx });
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
      if (!key.equals(wallet.state)) return null;
      return { owner: wallet.programId, data: stateAccount(wallet, chain.epoch, chain.spent), lamports: 1, executable: false };
    },
    getSlot: async () => chain.slot,
    getLatestBlockhash: async () => ({ blockhash: new PublicKey(new Uint8Array(32).fill(7)).toBase58(), lastValidBlockHeight: 10 }),
    sendRawTransaction: async (raw: Uint8Array) => {
      const tx = Transaction.from(raw);
      chain.sent.push(tx);
      if (chain.failSends > 0) {
        chain.failSends -= 1;
        throw new Error('fetch failed: network timeout');
      }
      const rotates = tx.instructions.some((ix) => ix.programId.equals(wallet.programId) && ix.data[0] === Tag.RotateRoot);
      if (rotates && chain.landRotations) {
        chain.epoch += 1;
        chain.spent = 0n;
      }
      return 'sig' + chain.sent.length;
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
    getTransaction: async (sig: string) => {
      const h = historyBySig(sig);
      if (!h) return { slot: SLOT, meta: { computeUnitsConsumed: 1 } };
      return {
        slot: h.slot,
        meta: { err: h.failed ? { InstructionError: [0, { Custom: 4 }] } : null, computeUnitsConsumed: 1 },
        transaction: { message: h.tx.compileMessage(), signatures: [] },
      };
    },
  } as unknown as Connection;
  return chain;
}

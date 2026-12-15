/**
 * A WOTS+ key must never sign two different messages. The on-chain bitmask
 * only records leaves of transactions that landed; a signature that was
 * broadcast but failed (or was dropped) is public while its leaf still looks
 * unused. LeafTrackers remember every leaf the client has *attempted* so it
 * is never reused, whatever happened to the transaction.
 *
 * Two rules make this hold under concurrency and storage failures:
 *
 * 1. A leaf is chosen and recorded in one critical section (`reserve`), so
 *    two concurrent requests can never pick the same leaf. The lock is
 *    in-process (a FIFO mutex per wallet) and, where the Web Locks API
 *    exists (browser tabs, extension service workers), also cross-context.
 * 2. Every write is read back. If the record cannot be persisted, `reserve`
 *    throws and nothing is signed.
 *
 * Leaf state is local to one device. A single seed must not be used
 * concurrently on several devices: they cannot see each other's attempts.
 * When that local record is missing (new install, restored seed, cleared
 * storage, a fresh in-memory tracker), the client rebuilds it from the
 * chain before its first signature in a tree (`scanLeafExposures`), and
 * records here that the scan is done.
 */
import { ROTATION_LEAF } from './constants.js';
import { isLeafSpent } from './state.js';

/**
 * A PQ-signed instruction stored before broadcast, so a retry resends the
 * exact same signed bytes instead of signing the same leaf again (used for
 * `RotateRoot`). It holds no secret: the signature is public once sent.
 */
export interface PendingIntent {
  tag: number;
  epoch: number;
  leaf: number;
  /** Decimal string (JSON-safe u64). */
  expirySlot: string;
  programId: string;
  keys: { pubkey: string; isSigner: boolean; isWritable: boolean }[];
  /** Instruction data, hex. */
  dataHex: string;
}

export interface LeafTracker {
  attempted(stateKey: string, epoch: number): Promise<number[]>;
  markAttempted(stateKey: string, epoch: number, leaf: number): Promise<void>;
  /**
   * Atomically choose a leaf with `pick` and record it as attempted before
   * returning it. Optional for custom trackers: `reserveLeaf` falls back to
   * an in-process lock around `attempted` + `markAttempted`.
   */
  reserve?(stateKey: string, epoch: number, pick: (attempted: number[]) => number | null): Promise<number | null>;
  /** Persist (or clear, with `null`) the wallet's pending rotation intent. */
  savePendingRotation?(stateKey: string, intent: PendingIntent | null): Promise<void>;
  loadPendingRotation?(stateKey: string): Promise<PendingIntent | null>;
  /**
   * Whether this tracker's leaf record of tree `epoch` already includes the
   * leaves found by the on-chain history scan. Kept in the same storage as
   * the leaf record, so losing one loses the other and forces a new scan.
   * Trackers without it are scanned once per client instance.
   */
  historySynced?(stateKey: string, epoch: number): Promise<boolean>;
  markHistorySynced?(stateKey: string, epoch: number): Promise<void>;
}

/** Leaf state could not be read or persisted: nothing was signed. */
export class LeafStateError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'LeafStateError';
  }
}

// ------------------------------------------------------------------ locking

interface LockManagerLike {
  request<T>(name: string, callback: () => Promise<T>): Promise<T>;
}

const localLocks = new Map<string, Promise<void>>();

/**
 * Run `fn` under the lock `name`: an in-process FIFO mutex, plus the Web
 * Locks API (`navigator.locks`) when the runtime has it, so browser tabs and
 * extension contexts sharing one storage also exclude each other.
 */
export async function withLeafLock<T>(name: string, fn: () => Promise<T>): Promise<T> {
  const prev = localLocks.get(name) ?? Promise.resolve();
  let release!: () => void;
  const mine = new Promise<void>((r) => (release = r));
  const tail = prev.then(() => mine);
  localLocks.set(name, tail);
  await prev;
  try {
    const locks = (globalThis as { navigator?: { locks?: LockManagerLike } }).navigator?.locks;
    return locks ? await locks.request(name, fn) : await fn();
  } finally {
    release();
    if (localLocks.get(name) === tail) localLocks.delete(name);
  }
}

const lockName = (stateKey: string) => `pqw-leaves:${stateKey}`;

/**
 * Reserve a leaf: choose it with `pick` and record it as attempted, under a
 * lock, before any signature exists. Throws `LeafStateError` if the record
 * cannot be persisted.
 */
export async function reserveLeaf(
  tracker: LeafTracker,
  stateKey: string,
  epoch: number,
  pick: (attempted: number[]) => number | null,
): Promise<number | null> {
  try {
    if (tracker.reserve) return await tracker.reserve(stateKey, epoch, pick);
    return await withLeafLock(`pqw-client:${stateKey}`, async () => {
      const leaf = pick(await tracker.attempted(stateKey, epoch));
      if (leaf !== null) await tracker.markAttempted(stateKey, epoch, leaf);
      return leaf;
    });
  } catch (e) {
    if (e instanceof LeafStateError) throw e;
    throw new LeafStateError(`leaf state could not be persisted, nothing was signed: ${e instanceof Error ? e.message : String(e)}`);
  }
}

// ----------------------------------------------------------------- trackers

export class MemoryLeafTracker implements LeafTracker {
  private readonly map = new Map<string, Set<number>>();
  private readonly pending = new Map<string, PendingIntent>();
  private readonly synced = new Set<string>();

  async attempted(stateKey: string, epoch: number): Promise<number[]> {
    return [...(this.map.get(`${stateKey}:${epoch}`) ?? [])];
  }
  async markAttempted(stateKey: string, epoch: number, leaf: number): Promise<void> {
    const k = `${stateKey}:${epoch}`;
    const set = this.map.get(k) ?? new Set<number>();
    set.add(leaf);
    this.map.set(k, set);
  }
  /** Synchronous between read and write, hence atomic in a single JS context. */
  async reserve(stateKey: string, epoch: number, pick: (attempted: number[]) => number | null): Promise<number | null> {
    const k = `${stateKey}:${epoch}`;
    const set = this.map.get(k) ?? new Set<number>();
    const leaf = pick([...set]);
    if (leaf !== null) {
      set.add(leaf);
      this.map.set(k, set);
    }
    return leaf;
  }
  async savePendingRotation(stateKey: string, intent: PendingIntent | null): Promise<void> {
    if (intent) this.pending.set(stateKey, intent);
    else this.pending.delete(stateKey);
  }
  async loadPendingRotation(stateKey: string): Promise<PendingIntent | null> {
    return this.pending.get(stateKey) ?? null;
  }
  async historySynced(stateKey: string, epoch: number): Promise<boolean> {
    return this.synced.has(`${stateKey}:${epoch}`);
  }
  async markHistorySynced(stateKey: string, epoch: number): Promise<void> {
    this.synced.add(`${stateKey}:${epoch}`);
  }
}

/** Minimal async key-value interface (localStorage, chrome.storage, AsyncStorage, SecureStore...). */
export interface KeyValueStore {
  getItem(key: string): Promise<string | null> | string | null;
  setItem(key: string, value: string): Promise<void> | void;
  /**
   * Atomic compare-and-set: write `next` only if the stored value is still
   * `expected` (null = absent), and report whether it did. With it, leaf
   * reservation is safe across processes and hosts that share the store
   * (security review SR-16). Without it, a `StorageLeafTracker` is safe only
   * within one runtime (in-process lock) or one browser origin (Web Locks):
   * use one host per seed, and rely on the on-chain `RevokeLeaves` for any
   * leaf whose signature may have leaked.
   */
  compareAndSet?(key: string, expected: string | null, next: string): Promise<boolean> | boolean;
}

/** In-memory `KeyValueStore` with `compareAndSet` (reference and tests). */
export class MemoryKeyValueStore implements KeyValueStore {
  private readonly map = new Map<string, string>();
  getItem(key: string): string | null {
    return this.map.get(key) ?? null;
  }
  setItem(key: string, value: string): void {
    this.map.set(key, value);
  }
  compareAndSet(key: string, expected: string | null, next: string): boolean {
    if ((this.map.get(key) ?? null) !== expected) return false;
    this.map.set(key, next);
    return true;
  }
}

export class StorageLeafTracker implements LeafTracker {
  constructor(
    private readonly store: KeyValueStore,
    private readonly prefix = 'pqw:leaves:',
  ) {}

  private leavesKey(stateKey: string, epoch: number): string {
    return `${this.prefix}${stateKey}:${epoch}`;
  }

  private pendingKey(stateKey: string): string {
    return `${this.prefix}pending-rotation:${stateKey}`;
  }

  private syncedKey(stateKey: string, epoch: number): string {
    return `${this.prefix}history-synced:${stateKey}:${epoch}`;
  }

  private async read(stateKey: string, epoch: number): Promise<number[]> {
    return this.parse(await this.store.getItem(this.leavesKey(stateKey, epoch)));
  }

  private parse(raw: string | null): number[] {
    if (!raw) return [];
    const parsed = JSON.parse(raw) as unknown;
    if (!Array.isArray(parsed) || !parsed.every((n) => Number.isInteger(n))) {
      throw new LeafStateError('leaf tracker: stored leaf list is corrupted; refusing to sign');
    }
    return parsed as number[];
  }

  /** Write, then read back: a write that did not stick aborts before signing. */
  private async writeVerified(key: string, value: string): Promise<void> {
    await this.store.setItem(key, value);
    if ((await this.store.getItem(key)) !== value) {
      throw new LeafStateError('leaf tracker: storage write could not be verified; refusing to sign');
    }
  }

  async attempted(stateKey: string, epoch: number): Promise<number[]> {
    return this.read(stateKey, epoch);
  }

  async markAttempted(stateKey: string, epoch: number, leaf: number): Promise<void> {
    await this.reserve(stateKey, epoch, () => leaf);
  }

  /**
   * Pick and record a leaf in one step. With `compareAndSet` the record is
   * re-read and the pick repeated until an atomic write succeeds, so two
   * hosts can never both reserve the same leaf; otherwise the lock covers
   * one runtime and the write is read back.
   */
  async reserve(stateKey: string, epoch: number, pick: (attempted: number[]) => number | null): Promise<number | null> {
    const key = this.leavesKey(stateKey, epoch);
    return withLeafLock(lockName(stateKey), async () => {
      for (let attempt = 0; attempt < 16; attempt++) {
        const raw = await this.store.getItem(key);
        const cur = this.parse(raw);
        const leaf = pick(cur);
        if (leaf === null || cur.includes(leaf)) return leaf;
        const next = JSON.stringify([...new Set([...cur, leaf])].sort((a, b) => a - b));
        if (!this.store.compareAndSet) {
          await this.writeVerified(key, next);
          return leaf;
        }
        if (await this.store.compareAndSet(key, raw, next)) return leaf;
      }
      throw new LeafStateError('leaf tracker: concurrent writers kept changing the leaf record; refusing to sign');
    });
  }

  async savePendingRotation(stateKey: string, intent: PendingIntent | null): Promise<void> {
    await this.writeVerified(this.pendingKey(stateKey), intent ? JSON.stringify(intent) : '');
  }

  async loadPendingRotation(stateKey: string): Promise<PendingIntent | null> {
    const raw = await this.store.getItem(this.pendingKey(stateKey));
    return raw ? (JSON.parse(raw) as PendingIntent) : null;
  }

  async historySynced(stateKey: string, epoch: number): Promise<boolean> {
    return (await this.store.getItem(this.syncedKey(stateKey, epoch))) === '1';
  }

  async markHistorySynced(stateKey: string, epoch: number): Promise<void> {
    await this.writeVerified(this.syncedKey(stateKey, epoch), '1');
  }
}

/**
 * Lowest regular leaf that is neither spent on chain nor attempted locally.
 * `keep` leaves at the top of the regular range (just below the rotation
 * leaf) are left alone, so a rotation can still fall back on them.
 */
export function pickNextLeaf(spent: bigint, attempted: Iterable<number>, keep = 0): number | null {
  const used = new Set(attempted);
  for (let i = 0; i < ROTATION_LEAF - keep; i++) if (!isLeafSpent(spent, i) && !used.has(i)) return i;
  return null;
}

export { LEAVES } from './constants.js';

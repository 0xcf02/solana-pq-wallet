/**
 * A WOTS+ key must never sign two different messages. The on-chain bitmask
 * only records leaves of transactions that landed; a signature that was
 * broadcast but failed (or was dropped) is public while its leaf still looks
 * unused. LeafTrackers remember every leaf the client has *attempted* so it
 * is never reused, whatever happened to the transaction.
 */
import { LEAVES, ROTATION_LEAF } from './constants.js';
import { isLeafSpent } from './state.js';

export interface LeafTracker {
  attempted(stateKey: string, epoch: number): Promise<number[]>;
  markAttempted(stateKey: string, epoch: number, leaf: number): Promise<void>;
}

export class MemoryLeafTracker implements LeafTracker {
  private readonly map = new Map<string, Set<number>>();
  async attempted(stateKey: string, epoch: number): Promise<number[]> {
    return [...(this.map.get(`${stateKey}:${epoch}`) ?? [])];
  }
  async markAttempted(stateKey: string, epoch: number, leaf: number): Promise<void> {
    const k = `${stateKey}:${epoch}`;
    const set = this.map.get(k) ?? new Set<number>();
    set.add(leaf);
    this.map.set(k, set);
  }
}

/** Minimal async key-value interface (localStorage, chrome.storage, AsyncStorage, SecureStore...). */
export interface KeyValueStore {
  getItem(key: string): Promise<string | null> | string | null;
  setItem(key: string, value: string): Promise<void> | void;
}

export class StorageLeafTracker implements LeafTracker {
  constructor(
    private readonly store: KeyValueStore,
    private readonly prefix = 'pqw:leaves:',
  ) {}
  async attempted(stateKey: string, epoch: number): Promise<number[]> {
    const raw = await this.store.getItem(`${this.prefix}${stateKey}:${epoch}`);
    return raw ? (JSON.parse(raw) as number[]) : [];
  }
  async markAttempted(stateKey: string, epoch: number, leaf: number): Promise<void> {
    const cur = new Set(await this.attempted(stateKey, epoch));
    cur.add(leaf);
    await this.store.setItem(`${this.prefix}${stateKey}:${epoch}`, JSON.stringify([...cur].sort((a, b) => a - b)));
  }
}

/** Lowest regular leaf that is neither spent on chain nor attempted locally. */
export function pickNextLeaf(spent: bigint, attempted: Iterable<number>): number | null {
  const used = new Set(attempted);
  for (let i = 0; i < ROTATION_LEAF; i++) if (!isLeafSpent(spent, i) && !used.has(i)) return i;
  return null;
}

export { LEAVES };

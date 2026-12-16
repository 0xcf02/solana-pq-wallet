// SPDX-License-Identifier: Apache-2.0
/**
 * A `KeyValueStore` in a JSON file (mode 600), for the Devnet operator
 * scripts. With it, a `StorageLeafTracker` remembers across runs every leaf a
 * script reserved, including leaves whose signature reached an RPC node in a
 * preflight that failed: such a signature leaves no trace on chain, so the
 * history scan cannot find it, and a fresh in-memory tracker would sign the
 * same leaf again with another randomizer (one-time key reuse).
 * One process at a time per file; every write is read back.
 */
import { existsSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import type { KeyValueStore } from '../src/index.js';

export class FileKeyValueStore implements KeyValueStore {
  constructor(private readonly path: string) {}

  private load(): Record<string, string> {
    if (!existsSync(this.path)) return {};
    const doc = JSON.parse(readFileSync(this.path, 'utf8')) as unknown;
    if (typeof doc !== 'object' || doc === null || Array.isArray(doc)) throw new Error(`${this.path} is not a leaf store`);
    return doc as Record<string, string>;
  }

  getItem(key: string): string | null {
    return this.load()[key] ?? null;
  }

  setItem(key: string, value: string): void {
    const doc = { ...this.load(), [key]: value };
    const tmp = `${this.path}.tmp`;
    writeFileSync(tmp, JSON.stringify(doc, null, 2) + '\n', { mode: 0o600 });
    renameSync(tmp, this.path);
  }

  compareAndSet(key: string, expected: string | null, next: string): boolean {
    if (this.getItem(key) !== expected) return false;
    this.setItem(key, next);
    return this.getItem(key) === next;
  }
}

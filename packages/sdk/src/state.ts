import { LEAVES, ROTATION_LEAF, STATE_LEN } from './constants.js';

/** Decoded 88-byte state account. */
export interface WalletState {
  version: number;
  stateBump: number;
  walletBump: number;
  /** Tree generation; +1 on every RotateRoot. */
  epoch: number;
  /** Spent-leaf bitmask: bit i set = leaf i used. */
  spent: bigint;
  /** Total PQ-authorized actions executed. */
  actions: bigint;
  vaultId: Uint8Array;
  root: Uint8Array;
  pubSeed: Uint8Array;
}

export function decodeState(data: Uint8Array): WalletState {
  if (data.length !== STATE_LEN) throw new Error(`state account must be ${STATE_LEN} bytes`);
  if (data[0] !== 0x50) throw new Error('not a PQ wallet state account');
  const v = new DataView(data.buffer, data.byteOffset, data.byteLength);
  return {
    version: data[1]!,
    stateBump: data[2]!,
    walletBump: data[3]!,
    epoch: v.getUint32(4, true),
    spent: v.getBigUint64(8, true),
    actions: v.getBigUint64(16, true),
    vaultId: data.slice(24, 56),
    root: data.slice(56, 72),
    pubSeed: data.slice(72, 88),
  };
}

export function isLeafSpent(spent: bigint, leaf: number): boolean {
  return ((spent >> BigInt(leaf)) & 1n) === 1n;
}

/** Indices of spent leaves. */
export function spentLeaves(spent: bigint): number[] {
  const out: number[] = [];
  for (let i = 0; i < LEAVES; i++) if (isLeafSpent(spent, i)) out.push(i);
  return out;
}

/** Regular (non-rotation) leaves still available. */
export function remainingLeaves(spent: bigint): number {
  let n = 0;
  for (let i = 0; i < ROTATION_LEAF; i++) if (!isLeafSpent(spent, i)) n++;
  return n;
}

/** Bitmask rendered as 64 characters, leaf 0 first ('1' = spent). */
export function bitmaskString(spent: bigint): string {
  let s = '';
  for (let i = 0; i < LEAVES; i++) s += isLeafSpent(spent, i) ? '1' : '0';
  return s;
}

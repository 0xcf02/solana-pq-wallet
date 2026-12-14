/**
 * Merkle-Winternitz (XMSS-style WOTS+) primitives. Bit-for-bit mirror of the
 * Rust crate `crates/pq-xmss`, enforced by cross-language test vectors.
 *
 * Tweakable hash: T(PK.seed, ADRS, M) = Trunc16(SHA-256(PK.seed || ADRS || M)).
 * ADRS (8 bytes) = [type, a, b, 0, index_be32].
 */
import {
  AdrsType,
  AUTH_PATH_BYTES,
  HEIGHT,
  LEAVES,
  LEN,
  LEN1,
  N,
  PUB_SEED_DOMAIN,
  SIG_BYTES,
  SK_SEED_DOMAIN,
  W,
} from './constants.js';
import { bytesEqual, concat, sha256v, u32le } from './bytes.js';

export function adrs(kind: number, a: number, b: number, index: number): Uint8Array {
  const out = new Uint8Array(8);
  out[0] = kind;
  out[1] = a;
  out[2] = b;
  new DataView(out.buffer).setUint32(4, index >>> 0, false);
  return out;
}

const trunc = (h: Uint8Array): Uint8Array => h.slice(0, N);

/** Advance a chain value `x` from position `start` by `steps` hashes. */
export function chain(
  pubSeed: Uint8Array,
  leaf: number,
  chainIdx: number,
  x: Uint8Array,
  start: number,
  steps: number,
): Uint8Array {
  const buf = new Uint8Array(N + 8 + N);
  buf.set(pubSeed, 0);
  buf.set(adrs(AdrsType.WotsHash, chainIdx, 0, leaf), N);
  buf.set(x, N + 8);
  let pos = start;
  for (let i = 0; i < steps; i++) {
    buf[N + 2] = pos;
    buf.set(sha256v(buf).subarray(0, N), N + 8);
    pos++;
  }
  return buf.slice(N + 8);
}

/** 32 base-16 digits of the digest plus the 3-digit checksum. */
export function baseWWithChecksum(digest: Uint8Array): number[] {
  if (digest.length !== N) throw new Error('digest must be 16 bytes');
  const d: number[] = [];
  let csum = 0;
  for (const byte of digest) {
    const hi = byte >> 4;
    const lo = byte & 0x0f;
    d.push(hi, lo);
    csum += W - 1 - hi + (W - 1 - lo);
  }
  d.push((csum >> 8) & 0x0f, (csum >> 4) & 0x0f, csum & 0x0f);
  return d;
}

export function compressWotsPk(pubSeed: Uint8Array, leaf: number, pk: Uint8Array): Uint8Array {
  return trunc(sha256v(pubSeed, adrs(AdrsType.WotsPk, 0, 0, leaf), pk));
}

export function nodeHash(
  pubSeed: Uint8Array,
  height: number,
  index: number,
  left: Uint8Array,
  right: Uint8Array,
): Uint8Array {
  return trunc(sha256v(pubSeed, adrs(AdrsType.Tree, height, 0, index), left, right));
}

export function leafFromSignature(
  pubSeed: Uint8Array,
  leaf: number,
  digest: Uint8Array,
  sig: Uint8Array,
): Uint8Array {
  if (sig.length !== SIG_BYTES) throw new Error('signature must be 560 bytes');
  const digits = baseWWithChecksum(digest);
  const pk = new Uint8Array(SIG_BYTES);
  for (let i = 0; i < LEN; i++) {
    const di = digits[i]!;
    pk.set(chain(pubSeed, leaf, i, sig.subarray(i * N, (i + 1) * N), di, W - 1 - di), i * N);
  }
  return compressWotsPk(pubSeed, leaf, pk);
}

export function rootFromAuthPath(
  pubSeed: Uint8Array,
  leafIndex: number,
  leafNode: Uint8Array,
  authPath: Uint8Array,
): Uint8Array {
  if (authPath.length !== AUTH_PATH_BYTES) throw new Error('auth path must be 96 bytes');
  let node = leafNode;
  let idx = leafIndex;
  for (let h = 0; h < HEIGHT; h++) {
    const sib = authPath.subarray(h * N, (h + 1) * N);
    node = (idx & 1) === 0 ? nodeHash(pubSeed, h + 1, idx >> 1, node, sib) : nodeHash(pubSeed, h + 1, idx >> 1, sib, node);
    idx >>= 1;
  }
  return node;
}

/** Off-chain verification, identical to what the program runs. */
export function verify(
  root: Uint8Array,
  pubSeed: Uint8Array,
  leafIndex: number,
  digest: Uint8Array,
  sig: Uint8Array,
  authPath: Uint8Array,
): boolean {
  if (leafIndex < 0 || leafIndex >= LEAVES) return false;
  const leaf = leafFromSignature(pubSeed, leafIndex, digest, sig);
  return bytesEqual(rootFromAuthPath(pubSeed, leafIndex, leaf, authPath), root);
}

/** `root_0 || pub_seed_0`: the permanent seed of both wallet PDAs. */
export function vaultId(root: Uint8Array, pubSeed: Uint8Array): Uint8Array {
  return concat(root, pubSeed);
}

/**
 * A 64-leaf Merkle-Winternitz key pair for one tree generation (`epoch`),
 * deterministically derived from a 32-byte master seed:
 *
 *   SK.seed = SHA-256("SOLANA-PQ-WALLET/sk-seed"  || master || epoch_le32)
 *   PK.seed = Trunc16(SHA-256("SOLANA-PQ-WALLET/pub-seed" || master || epoch_le32))
 *   sk[leaf][i] = Trunc16(SHA-256(PK.seed || ADRS(WOTS_PRF, i, 0, leaf) || SK.seed))
 */
export class XmssKeypair {
  readonly epoch: number;
  readonly pubSeed: Uint8Array;
  private readonly skSeed: Uint8Array;
  /** levels[0] = 64 leaves ... levels[HEIGHT] = [root]. */
  private readonly levels: Uint8Array[][];

  private constructor(epoch: number, skSeed: Uint8Array, pubSeed: Uint8Array) {
    this.epoch = epoch;
    this.skSeed = skSeed;
    this.pubSeed = pubSeed;
    const leaves: Uint8Array[] = [];
    for (let l = 0; l < LEAVES; l++) leaves.push(this.wotsLeaf(l));
    this.levels = [leaves];
    for (let h = 1; h <= HEIGHT; h++) {
      const prev = this.levels[h - 1]!;
      const next: Uint8Array[] = [];
      for (let k = 0; k < prev.length / 2; k++) next.push(nodeHash(pubSeed, h, k, prev[2 * k]!, prev[2 * k + 1]!));
      this.levels.push(next);
    }
  }

  static fromMasterSeed(master: Uint8Array, epoch = 0): XmssKeypair {
    if (master.length !== 32) throw new Error('master seed must be 32 bytes');
    const e = u32le(epoch);
    const skSeed = sha256v(SK_SEED_DOMAIN, master, e);
    const pubSeed = trunc(sha256v(PUB_SEED_DOMAIN, master, e));
    return new XmssKeypair(epoch, skSeed, pubSeed);
  }

  get root(): Uint8Array {
    return this.levels[HEIGHT]![0]!;
  }

  leaf(index: number): Uint8Array {
    return this.levels[0]![index]!;
  }

  private wotsSecret(leaf: number, chainIdx: number): Uint8Array {
    return trunc(sha256v(this.pubSeed, adrs(AdrsType.WotsPrf, chainIdx, 0, leaf), this.skSeed));
  }

  private wotsLeaf(leaf: number): Uint8Array {
    const pk = new Uint8Array(SIG_BYTES);
    for (let i = 0; i < LEN; i++) pk.set(chain(this.pubSeed, leaf, i, this.wotsSecret(leaf, i), 0, W - 1), i * N);
    return compressWotsPk(this.pubSeed, leaf, pk);
  }

  /**
   * WOTS+ signature of `digest` with one-time key `leaf`. Never sign two
   * different digests with the same leaf: use a LeafTracker.
   */
  sign(leaf: number, digest: Uint8Array): Uint8Array {
    if (leaf < 0 || leaf >= LEAVES) throw new Error('leaf out of range');
    const digits = baseWWithChecksum(digest);
    const sig = new Uint8Array(SIG_BYTES);
    for (let i = 0; i < LEN; i++) sig.set(chain(this.pubSeed, leaf, i, this.wotsSecret(leaf, i), 0, digits[i]!), i * N);
    return sig;
  }

  authPath(leaf: number): Uint8Array {
    const out = new Uint8Array(AUTH_PATH_BYTES);
    let idx = leaf;
    for (let h = 0; h < HEIGHT; h++) {
      out.set(this.levels[h]![idx ^ 1]!, h * N);
      idx >>= 1;
    }
    return out;
  }
}

/** Number of message chains, exported for UIs that visualize digits. */
export const MESSAGE_CHAINS = LEN1;

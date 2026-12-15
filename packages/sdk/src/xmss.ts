/**
 * Merkle-Winternitz (XMSS-style WOTS+) primitives. Bit-for-bit mirror of the
 * Rust crate `crates/pq-xmss`, enforced by cross-language test vectors.
 *
 * Tweakable hash (v2): T(seed, ADRS, M) = Trunc16(SHA-256(seed || ADRS || M)),
 *   seed = Trunc16(SHA-256("SOLANA-PQ-WALLET/v2/tweak" || program_id
 *                          || genesis_pub_seed || pub_seed || epoch_le32))
 *   ADRS (16 bytes) = [type, chain, step, height, epoch_be32, leaf_be32, index_be32]
 */
import {
  AdrsType,
  ADRS_BYTES,
  AUTH_PATH_BYTES,
  HEIGHT,
  LEAVES,
  LEN,
  LEN1,
  N,
  PROGRAM_ID,
  PUB_SEED_DOMAIN,
  RANDOMIZER_DOMAIN,
  SIG_BYTES,
  SK_SEED_DOMAIN,
  TWEAK_DOMAIN,
  W,
} from './constants.js';
import { bytesEqual, concat, sha256v, u32le } from './bytes.js';

/** 16-byte hash address `[type, chain, step, height, epoch_be32, leaf_be32, index_be32]`. */
export function adrs(
  kind: number,
  chain: number,
  step: number,
  height: number,
  epoch: number,
  leaf: number,
  index: number,
): Uint8Array {
  const out = new Uint8Array(ADRS_BYTES);
  out[0] = kind;
  out[1] = chain;
  out[2] = step;
  out[3] = height;
  const v = new DataView(out.buffer);
  v.setUint32(4, epoch >>> 0, false);
  v.setUint32(8, leaf >>> 0, false);
  v.setUint32(12, index >>> 0, false);
  return out;
}

const trunc = (h: Uint8Array): Uint8Array => h.slice(0, N);

/** Hashing context of one tree generation (tweak seed + epoch). */
export interface TreeCtx {
  seed: Uint8Array;
  epoch: number;
}

/** Per-tree tweak seed binding program, wallet (genesis public seed), tree and epoch. */
export function treeCtx(
  programId: Uint8Array,
  genesisPubSeed: Uint8Array,
  pubSeed: Uint8Array,
  epoch: number,
): TreeCtx {
  return { seed: trunc(sha256v(TWEAK_DOMAIN, programId, genesisPubSeed, pubSeed, u32le(epoch))), epoch };
}

/** Advance a chain value `x` from position `start` by `steps` hashes. */
export function chain(
  ctx: TreeCtx,
  leaf: number,
  chainIdx: number,
  x: Uint8Array,
  start: number,
  steps: number,
): Uint8Array {
  const buf = new Uint8Array(N + ADRS_BYTES + N);
  buf.set(ctx.seed, 0);
  buf.set(adrs(AdrsType.WotsHash, chainIdx, 0, 0, ctx.epoch, leaf, 0), N);
  buf.set(x, N + ADRS_BYTES);
  let pos = start;
  for (let i = 0; i < steps; i++) {
    buf[N + 2] = pos;
    buf.set(sha256v(buf).subarray(0, N), N + ADRS_BYTES);
    pos++;
  }
  return buf.slice(N + ADRS_BYTES);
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

export function compressWotsPk(ctx: TreeCtx, leaf: number, pk: Uint8Array): Uint8Array {
  return trunc(sha256v(ctx.seed, adrs(AdrsType.WotsPk, 0, 0, 0, ctx.epoch, leaf, 0), pk));
}

export function nodeHash(ctx: TreeCtx, height: number, index: number, left: Uint8Array, right: Uint8Array): Uint8Array {
  return trunc(sha256v(ctx.seed, adrs(AdrsType.Tree, 0, 0, height, ctx.epoch, 0, index), left, right));
}

export function leafFromSignature(ctx: TreeCtx, leaf: number, digest: Uint8Array, sig: Uint8Array): Uint8Array {
  if (sig.length !== SIG_BYTES) throw new Error('signature must be 560 bytes');
  const digits = baseWWithChecksum(digest);
  const pk = new Uint8Array(SIG_BYTES);
  for (let i = 0; i < LEN; i++) {
    const di = digits[i]!;
    pk.set(chain(ctx, leaf, i, sig.subarray(i * N, (i + 1) * N), di, W - 1 - di), i * N);
  }
  return compressWotsPk(ctx, leaf, pk);
}

export function rootFromAuthPath(ctx: TreeCtx, leafIndex: number, leafNode: Uint8Array, authPath: Uint8Array): Uint8Array {
  if (authPath.length !== AUTH_PATH_BYTES) throw new Error('auth path must be 96 bytes');
  let node = leafNode;
  let idx = leafIndex;
  for (let h = 0; h < HEIGHT; h++) {
    const sib = authPath.subarray(h * N, (h + 1) * N);
    node = (idx & 1) === 0 ? nodeHash(ctx, h + 1, idx >> 1, node, sib) : nodeHash(ctx, h + 1, idx >> 1, sib, node);
    idx >>= 1;
  }
  return node;
}

/** Off-chain verification, identical to what the program runs. */
export function verify(
  root: Uint8Array,
  ctx: TreeCtx,
  leafIndex: number,
  digest: Uint8Array,
  sig: Uint8Array,
  authPath: Uint8Array,
): boolean {
  if (leafIndex < 0 || leafIndex >= LEAVES) return false;
  const leaf = leafFromSignature(ctx, leafIndex, digest, sig);
  return bytesEqual(rootFromAuthPath(ctx, leafIndex, leaf, authPath), root);
}

/** `root_0 || pub_seed_0`: the permanent seed of both wallet PDAs. */
export function vaultId(root: Uint8Array, pubSeed: Uint8Array): Uint8Array {
  return concat(root, pubSeed);
}

/** Public seed of tree generation `epoch` (no tree construction needed). */
export function pubSeedFor(master: Uint8Array, epoch: number): Uint8Array {
  return trunc(sha256v(PUB_SEED_DOMAIN, master, u32le(epoch)));
}

/**
 * A 64-leaf Merkle-Winternitz key pair for one tree generation (`epoch`) of
 * a wallet under `programId`, deterministically derived from a 32-byte master seed:
 *
 *   SK.seed  = SHA-256("SOLANA-PQ-WALLET/v2/sk-seed"  || master || epoch_le32)
 *   PK.seed  = Trunc16(SHA-256("SOLANA-PQ-WALLET/v2/pub-seed" || master || epoch_le32))
 *   ctx      = treeCtx(programId, PK.seed of epoch 0, PK.seed, epoch)
 *   sk[leaf][i] = Trunc16(SHA-256(ctx.seed || ADRS(WOTS_PRF, chain=i, leaf) || SK.seed))
 */
export class XmssKeypair {
  readonly epoch: number;
  readonly pubSeed: Uint8Array;
  readonly ctx: TreeCtx;
  private readonly skSeed: Uint8Array;
  /** levels[0] = 64 leaves ... levels[HEIGHT] = [root]. */
  private readonly levels: Uint8Array[][];

  private constructor(epoch: number, skSeed: Uint8Array, pubSeed: Uint8Array, ctx: TreeCtx) {
    this.epoch = epoch;
    this.skSeed = skSeed;
    this.pubSeed = pubSeed;
    this.ctx = ctx;
    const leaves: Uint8Array[] = [];
    for (let l = 0; l < LEAVES; l++) leaves.push(this.wotsLeaf(l));
    this.levels = [leaves];
    for (let h = 1; h <= HEIGHT; h++) {
      const prev = this.levels[h - 1]!;
      const next: Uint8Array[] = [];
      for (let k = 0; k < prev.length / 2; k++) next.push(nodeHash(ctx, h, k, prev[2 * k]!, prev[2 * k + 1]!));
      this.levels.push(next);
    }
  }

  static fromMasterSeed(master: Uint8Array, epoch = 0, programId: Uint8Array = PROGRAM_ID.toBytes()): XmssKeypair {
    if (master.length !== 32) throw new Error('master seed must be 32 bytes');
    if (programId.length !== 32) throw new Error('program id must be 32 bytes');
    const skSeed = sha256v(SK_SEED_DOMAIN, master, u32le(epoch));
    const pubSeed = pubSeedFor(master, epoch);
    const ctx = treeCtx(programId, pubSeedFor(master, 0), pubSeed, epoch);
    return new XmssKeypair(epoch, skSeed, pubSeed, ctx);
  }

  get root(): Uint8Array {
    return this.levels[HEIGHT]![0]!;
  }

  leaf(index: number): Uint8Array {
    return this.levels[0]![index]!;
  }

  private wotsSecret(leaf: number, chainIdx: number): Uint8Array {
    return trunc(sha256v(this.ctx.seed, adrs(AdrsType.WotsPrf, chainIdx, 0, 0, this.epoch, leaf, 0), this.skSeed));
  }

  private wotsLeaf(leaf: number): Uint8Array {
    const pk = new Uint8Array(SIG_BYTES);
    for (let i = 0; i < LEN; i++) pk.set(chain(this.ctx, leaf, i, this.wotsSecret(leaf, i), 0, W - 1), i * N);
    return compressWotsPk(this.ctx, leaf, pk);
  }

  /**
   * WOTS+ signature of `digest` with one-time key `leaf`. Never sign two
   * different digests with the same leaf: use a LeafTracker.
   */
  sign(leaf: number, digest: Uint8Array): Uint8Array {
    if (leaf < 0 || leaf >= LEAVES) throw new Error('leaf out of range');
    const digits = baseWWithChecksum(digest);
    const sig = new Uint8Array(SIG_BYTES);
    for (let i = 0; i < LEN; i++) sig.set(chain(this.ctx, leaf, i, this.wotsSecret(leaf, i), 0, digits[i]!), i * N);
    return sig;
  }

  /**
   * The base-16 chain positions that `sig` reveals, if it was produced by
   * this key pair's one-time key `leaf`; `null` otherwise.
   *
   * Every element of a genuine signature is the secret chain start of that
   * leaf advanced by 0 to 15 steps. Nobody without the secret seed can
   * produce such a value except by copying it from a signature this key
   * already published on that leaf, so a match proves that this leaf's
   * signature is public. Used by the on-chain history scan
   * (`scanLeafExposures`) to recognise this wallet's own exposed leaves and
   * ignore look-alike instructions that anyone can submit to fail.
   */
  revealedDigits(leaf: number, sig: Uint8Array): number[] | null {
    if (leaf < 0 || leaf >= LEAVES || sig.length !== SIG_BYTES) return null;
    const digits: number[] = [];
    for (let i = 0; i < LEN; i++) {
      const want = sig.subarray(i * N, (i + 1) * N);
      let x = this.wotsSecret(leaf, i);
      let found = -1;
      for (let d = 0; d < W; d++) {
        if (bytesEqual(x, want)) {
          found = d;
          break;
        }
        if (d < W - 1) x = chain(this.ctx, leaf, i, x, d, 1);
      }
      if (found < 0) return null;
      digits.push(found);
    }
    return digits;
  }

  /**
   * Deterministic message randomizer R (the SLH-DSA PRF_msg role):
   * Trunc16(SHA-256("SOLANA-PQ-WALLET/v2/msg-rand" || SK.seed || leaf_le32 || message)).
   * Unpredictable without the secret seed; fixed per (leaf, message).
   */
  randomizer(leaf: number, ...message: Uint8Array[]): Uint8Array {
    return trunc(sha256v(RANDOMIZER_DOMAIN, this.skSeed, u32le(leaf), ...message));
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

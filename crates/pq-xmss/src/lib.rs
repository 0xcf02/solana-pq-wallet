//! # pq-xmss
//!
//! Merkle-Winternitz (XMSS-style) one-time-signature primitives used by the
//! Solana PQ Wallet program.
//!
//! The construction follows the WOTS+ and Merkle-tree layers of SLH-DSA
//! (FIPS 205, "simple" SHA-2 instantiation) with the parameters of the
//! NIST security category 1 parameter sets:
//!
//! | Parameter | Value | Meaning                                   |
//! |-----------|-------|-------------------------------------------|
//! | `n`       | 16    | hash output / security parameter (bytes)  |
//! | `w`       | 16    | Winternitz parameter (4 bits per chain)   |
//! | `len1`    | 32    | message chains                            |
//! | `len2`    | 3     | checksum chains                           |
//! | `len`     | 35    | total chains = 560-byte signature         |
//! | `h`       | 6     | Merkle height = 64 one-time keys per tree |
//!
//! ## Domain separation (v2, RFC 8391 / FIPS 205 style)
//!
//! Every hash call is a tweakable hash
//! `T(seed, ADRS, M) = Trunc_n(SHA-256(seed || ADRS || M))`.
//!
//! * `seed` is a per-tree tweak seed computed once per verification:
//!   `Trunc16(SHA-256("SOLANA-PQ-WALLET/v2/tweak" || program_id ||
//!   genesis_pub_seed || pub_seed || epoch_le32))`. It binds every hash to
//!   one program deployment, one wallet (its permanent genesis public seed,
//!   which is half of the wallet PDA seed) and one tree generation.
//! * `ADRS` is a 16-byte address
//!   `[type, chain, step, height, epoch_be32, leaf_be32, index_be32]` that
//!   gives every chain step, leaf compression and tree node its own
//!   function, so a multi-target (precomputation) attack against the
//!   truncated 128-bit outputs cannot amortize across positions, leaves,
//!   trees, wallets or deployments.
//!
//! `seed || ADRS || chain value` is 48 bytes: one SHA-256 compression per
//! chain step, the same as v1. On Solana the hash is computed with the
//! native `sol_sha256` syscall, off-chain with the `sha2` crate. Both are
//! bit-for-bit identical, which the test vectors in this crate and in the
//! TypeScript SDK enforce.
//!
//! The wallet PDA itself cannot enter the tree hashes: it is derived from
//! the first root, so the first root cannot depend on it. It is bound
//! instead through the genesis public seed above and, explicitly, in every
//! signed intent digest ([`message_digest`]).
//!
//! The crate is `no_std` and allocation-free unless the `signer` feature is
//! enabled. The on-chain program only ever uses the verification half.

#![cfg_attr(not(any(feature = "std", test)), no_std)]

#[cfg(feature = "signer")]
pub mod signer;

/// Security parameter: bytes per hash value. 16 (NIST category 1) by
/// default; 24 (category 3) with the `n24` feature, which is a separate
/// program build (Section "Parameter sets" of the whitepaper).
#[cfg(not(feature = "n24"))]
pub const N: usize = 16;
/// Security parameter: bytes per hash value (category 3 build).
#[cfg(feature = "n24")]
pub const N: usize = 24;
/// Bits per Winternitz digit.
pub const LOG_W: usize = 4;
/// Winternitz parameter.
pub const W: usize = 1 << LOG_W;
/// Number of message digits (8 * N / LOG_W): 32 for n = 16, 48 for n = 24.
pub const LEN1: usize = 8 * N / LOG_W;
/// Number of checksum digits: floor(log2(LEN1 * (W - 1)) / LOG_W) + 1.
/// 3 for both parameter sets (max checksum 480 and 720, both < 16^3).
pub const LEN2: usize = 3;
/// Parameter-set identifier carried by tooling and benchmarks.
#[cfg(not(feature = "n24"))]
pub const PARAM_SET: &str = "wots16-n16-h6";
/// Parameter-set identifier carried by tooling and benchmarks.
#[cfg(feature = "n24")]
pub const PARAM_SET: &str = "wots16-n24-h6";
/// Total number of hash chains per one-time key.
pub const LEN: usize = LEN1 + LEN2;
/// Merkle tree height.
pub const HEIGHT: usize = 6;
/// One-time keys per tree (fits the on-chain u64 spent-leaf bitmask).
pub const LEAVES: usize = 1 << HEIGHT;
/// Serialized WOTS+ signature size in bytes.
pub const SIG_BYTES: usize = LEN * N;
/// Serialized Merkle authentication path size in bytes.
pub const AUTH_PATH_BYTES: usize = HEIGHT * N;
/// Size of the hash address (tweak) in bytes.
pub const ADRS_BYTES: usize = 16;
/// Size of the per-signature message randomizer `R` in bytes.
pub const RANDOMIZER_BYTES: usize = N;
/// Size of a wallet identifier: the first tree's `root || pub_seed`.
pub const VAULT_ID_BYTES: usize = 2 * N;

/// Domain separator mixed into every signed wallet intent.
pub const MESSAGE_DOMAIN: &[u8] = b"SOLANA-PQ-WALLET-v2";
/// Domain separator of the per-tree tweak seed.
pub const TWEAK_DOMAIN: &[u8] = b"SOLANA-PQ-WALLET/v2/tweak";

/// A truncated hash value.
pub type Hash = [u8; N];

/// Hash address types (first byte of `ADRS`).
pub mod adrs_type {
    /// One step inside a WOTS+ hash chain.
    pub const WOTS_HASH: u8 = 0;
    /// Compression of the 35 chain ends into a Merkle leaf.
    pub const WOTS_PK: u8 = 1;
    /// Internal Merkle tree node.
    pub const TREE: u8 = 2;
    /// Pseudo-random derivation of a WOTS+ secret chain start (signer only).
    pub const WOTS_PRF: u8 = 3;
}

/// Build a 16-byte hash address:
/// `[type, chain, step, height, epoch_be32, leaf_be32, index_be32]`.
///
/// * `WOTS_HASH`: `chain`, `step` (position in the chain), `leaf`.
/// * `WOTS_PK`:   `leaf`.
/// * `TREE`:      `height` (1..=HEIGHT), `index` (node index at that height).
/// * `WOTS_PRF`:  `chain`, `leaf`.
#[inline(always)]
pub const fn adrs(kind: u8, chain: u8, step: u8, height: u8, epoch: u32, leaf: u32, index: u32) -> [u8; ADRS_BYTES] {
    let e = epoch.to_be_bytes();
    let l = leaf.to_be_bytes();
    let i = index.to_be_bytes();
    [kind, chain, step, height, e[0], e[1], e[2], e[3], l[0], l[1], l[2], l[3], i[0], i[1], i[2], i[3]]
}

/// Offset of the `step` byte inside `ADRS`.
const ADRS_STEP: usize = 2;

/// SHA-256 over the concatenation of `parts`.
#[cfg(target_os = "solana")]
#[inline(always)]
pub fn sha256v(parts: &[&[u8]]) -> [u8; 32] {
    let mut out = core::mem::MaybeUninit::<[u8; 32]>::uninit();
    // SAFETY: `&[u8]` has the (ptr, len) layout the syscall expects and the
    // output buffer is exactly 32 bytes.
    unsafe {
        solana_define_syscall::definitions::sol_sha256(
            parts.as_ptr() as *const u8,
            parts.len() as u64,
            out.as_mut_ptr() as *mut u8,
        );
        out.assume_init()
    }
}

/// SHA-256 over the concatenation of `parts`.
#[cfg(not(target_os = "solana"))]
#[inline(always)]
pub fn sha256v(parts: &[&[u8]]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

/// Truncate a SHA-256 output to `N` bytes.
#[inline(always)]
pub fn truncate(h: &[u8; 32]) -> Hash {
    let mut out = [0u8; N];
    out.copy_from_slice(&h[..N]);
    out
}

/// Hashing context of one tree generation: the tweak seed and the epoch
/// that every `ADRS` of the tree carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TreeCtx {
    pub seed: Hash,
    pub epoch: u32,
}

impl TreeCtx {
    /// `seed = Trunc16(SHA-256(TWEAK_DOMAIN || program_id || genesis_pub_seed
    /// || pub_seed || epoch_le32))`.
    #[inline(always)]
    pub fn new(program_id: &[u8; 32], genesis_pub_seed: &Hash, pub_seed: &Hash, epoch: u32) -> Self {
        let e = epoch.to_le_bytes();
        let seed = truncate(&sha256v(&[TWEAK_DOMAIN, program_id, genesis_pub_seed, pub_seed, &e]));
        Self { seed, epoch }
    }
}

/// Advance a WOTS+ chain value `x` from position `start` by `steps` hashes.
#[inline(always)]
pub fn chain(ctx: &TreeCtx, leaf: u32, chain_idx: u8, x: &Hash, start: u8, steps: u8) -> Hash {
    // One contiguous buffer, `seed || ADRS || x`, rewritten in place, so each
    // step is a single-slice syscall over one 48-byte SHA-256 block.
    let mut buf = [0u8; N + ADRS_BYTES + N];
    buf[..N].copy_from_slice(&ctx.seed);
    buf[N..N + ADRS_BYTES].copy_from_slice(&adrs(adrs_type::WOTS_HASH, chain_idx, 0, 0, ctx.epoch, leaf, 0));
    buf[N + ADRS_BYTES..].copy_from_slice(x);
    let mut pos = start;
    let mut i = 0;
    while i < steps {
        buf[N + ADRS_STEP] = pos;
        let h = sha256v(&[&buf]);
        buf[N + ADRS_BYTES..].copy_from_slice(&h[..N]);
        pos += 1;
        i += 1;
    }
    let mut out = [0u8; N];
    out.copy_from_slice(&buf[N + ADRS_BYTES..]);
    out
}

/// Split a 16-byte digest into 32 base-16 digits and append the 3-digit
/// checksum `sum(w - 1 - d_i)`. The checksum makes any digit increase on the
/// message part force a digit decrease on the checksum part, which an
/// attacker cannot produce without inverting the hash chain.
#[inline(always)]
pub fn base_w_with_checksum(digest: &Hash) -> [u8; LEN] {
    let mut d = [0u8; LEN];
    let mut csum: u32 = 0;
    let mut i = 0;
    while i < N {
        let hi = digest[i] >> 4;
        let lo = digest[i] & 0x0f;
        d[2 * i] = hi;
        d[2 * i + 1] = lo;
        csum += (W as u32 - 1 - hi as u32) + (W as u32 - 1 - lo as u32);
        i += 1;
    }
    // csum <= LEN1 * 15 (480 or 720) < 16^3: three digits, most significant first.
    d[LEN1] = ((csum >> 8) & 0x0f) as u8;
    d[LEN1 + 1] = ((csum >> 4) & 0x0f) as u8;
    d[LEN1 + 2] = (csum & 0x0f) as u8;
    d
}

/// Compress the 35 WOTS+ chain ends into a Merkle leaf.
#[inline(always)]
pub fn compress_wots_pk(ctx: &TreeCtx, leaf: u32, pk: &[u8; SIG_BYTES]) -> Hash {
    let a = adrs(adrs_type::WOTS_PK, 0, 0, 0, ctx.epoch, leaf, 0);
    truncate(&sha256v(&[&ctx.seed, &a, pk]))
}

/// Hash two children into their parent at `height` (1..=HEIGHT), `index`.
#[inline(always)]
pub fn node_hash(ctx: &TreeCtx, height: u8, index: u32, left: &Hash, right: &Hash) -> Hash {
    let a = adrs(adrs_type::TREE, 0, 0, height, ctx.epoch, 0, index);
    truncate(&sha256v(&[&ctx.seed, &a, left, right]))
}

/// Recompute the Merkle leaf (compressed WOTS+ public key) from a signature.
pub fn leaf_from_signature(ctx: &TreeCtx, leaf: u32, digest: &Hash, sig: &[u8; SIG_BYTES]) -> Hash {
    let digits = base_w_with_checksum(digest);
    let mut pk = [0u8; SIG_BYTES];
    let mut i = 0;
    while i < LEN {
        let mut x = [0u8; N];
        x.copy_from_slice(&sig[i * N..(i + 1) * N]);
        let d = digits[i];
        let end = chain(ctx, leaf, i as u8, &x, d, (W as u8 - 1) - d);
        pk[i * N..(i + 1) * N].copy_from_slice(&end);
        i += 1;
    }
    compress_wots_pk(ctx, leaf, &pk)
}

/// Walk an authentication path from `leaf_node` at `leaf_index` to the root.
pub fn root_from_auth_path(
    ctx: &TreeCtx,
    leaf_index: u32,
    leaf_node: &Hash,
    auth_path: &[u8; AUTH_PATH_BYTES],
) -> Hash {
    let mut node = *leaf_node;
    let mut idx = leaf_index;
    let mut h = 0;
    while h < HEIGHT {
        let mut sibling = [0u8; N];
        sibling.copy_from_slice(&auth_path[h * N..(h + 1) * N]);
        node = if idx & 1 == 0 {
            node_hash(ctx, (h + 1) as u8, idx >> 1, &node, &sibling)
        } else {
            node_hash(ctx, (h + 1) as u8, idx >> 1, &sibling, &node)
        };
        idx >>= 1;
        h += 1;
    }
    node
}

/// Verify a Merkle-Winternitz signature of `digest` by one-time key
/// `leaf_index` of the tree described by `ctx` against `root`.
pub fn verify(
    root: &Hash,
    ctx: &TreeCtx,
    leaf_index: u32,
    digest: &Hash,
    sig: &[u8; SIG_BYTES],
    auth_path: &[u8; AUTH_PATH_BYTES],
) -> bool {
    if leaf_index as usize >= LEAVES {
        return false;
    }
    let leaf = leaf_from_signature(ctx, leaf_index, digest, sig);
    let computed = root_from_auth_path(ctx, leaf_index, &leaf, auth_path);
    constant_time_eq(&computed, root)
}

#[inline(always)]
fn constant_time_eq(a: &Hash, b: &Hash) -> bool {
    let mut acc = 0u8;
    let mut i = 0;
    while i < N {
        acc |= a[i] ^ b[i];
        i += 1;
    }
    acc == 0
}

/// Wallet identifier: the first tree's `root || pub_seed`. It is the seed of
/// both wallet PDAs, so the address never changes across key rotations.
pub fn vault_id(root: &Hash, pub_seed: &Hash) -> [u8; VAULT_ID_BYTES] {
    let mut id = [0u8; VAULT_ID_BYTES];
    id[..N].copy_from_slice(root);
    id[N..].copy_from_slice(pub_seed);
    id
}

/// The genesis public seed stored in the second half of a wallet id.
pub fn genesis_pub_seed(vault_id: &[u8; VAULT_ID_BYTES]) -> Hash {
    let mut s = [0u8; N];
    s.copy_from_slice(&vault_id[N..]);
    s
}

/// Maximum number of body parts accepted by [`message_digest`].
pub const MAX_BODY_PARTS: usize = 48;

/// Compute the 16-byte digest a wallet intent is signed over:
///
/// ```text
/// Trunc16(SHA-256( "SOLANA-PQ-WALLET-v2" || R || program_id || state_pda || wallet_pda
///                  || epoch_le32 || leaf_le32 || expiry_slot_le64
///                  || action_tag || action_body ))
/// ```
///
/// `R` is a 16-byte randomizer chosen by the signer and sent with the
/// signature, as in SLH-DSA's `H_msg(R, ...)`. Without it, whoever composes
/// an action (a dApp proposing an `Execute`) could search offline for two
/// bodies with the same 128-bit digest in ~2^64 work and replay a signature
/// of the benign one on the malicious one. With `R` unknown until signing,
/// a forgery needs a second preimage of a fixed digest instead (2^128
/// classically, 2^64 with Grover: NIST category 1).
///
/// The program id binds the signature to one deployment, the state and
/// wallet PDAs to one wallet, the epoch to one tree generation; the leaf
/// index is the one-time nonce and the expiry slot bounds how long a signed
/// but unlanded intent can be submitted. The Solana blockhash is not signed,
/// so an intent can be produced on an air-gapped machine and submitted later
/// by any relayer, without durable nonces.
#[allow(clippy::too_many_arguments)]
pub fn message_digest(
    randomizer: &Hash,
    program_id: &[u8; 32],
    state: &[u8; 32],
    wallet: &[u8; 32],
    epoch: u32,
    leaf: u32,
    expiry_slot: u64,
    tag: u8,
    body: &[&[u8]],
) -> Option<Hash> {
    if body.len() > MAX_BODY_PARTS {
        return None;
    }
    let epoch_b = epoch.to_le_bytes();
    let leaf_b = leaf.to_le_bytes();
    let expiry_b = expiry_slot.to_le_bytes();
    let tag_b = [tag];
    let mut parts: [&[u8]; 9 + MAX_BODY_PARTS] = [&[]; 9 + MAX_BODY_PARTS];
    parts[0] = MESSAGE_DOMAIN;
    parts[1] = randomizer;
    parts[2] = program_id;
    parts[3] = state;
    parts[4] = wallet;
    parts[5] = &epoch_b;
    parts[6] = &leaf_b;
    parts[7] = &expiry_b;
    parts[8] = &tag_b;
    let mut k = 9;
    for b in body {
        parts[k] = b;
        k += 1;
    }
    Some(truncate(&sha256v(&parts[..k])))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parameters_are_consistent() {
        assert_eq!(LEN1, 8 * N / LOG_W);
        // floor(log2(LEN1 * (W - 1)) / LOG_W) + 1
        let max_csum = (LEN1 * (W - 1)) as f64;
        assert_eq!(LEN2, (max_csum.log2() / LOG_W as f64).floor() as usize + 1);
        const { assert!(LEN1 * (W - 1) < W * W * W, "checksum fits LEN2 digits") };
        #[cfg(not(feature = "n24"))]
        {
            assert_eq!((LEN1, SIG_BYTES, AUTH_PATH_BYTES), (32, 560, 96));
        }
        #[cfg(feature = "n24")]
        {
            assert_eq!((LEN1, SIG_BYTES, AUTH_PATH_BYTES), (48, 1224, 144));
        }
        assert_eq!(LEAVES, 64);
    }

    #[test]
    fn checksum_bounds() {
        let zero = [0u8; N];
        let d = base_w_with_checksum(&zero);
        // csum = LEN1 * 15: 480 = 0x1E0 (n = 16) or 720 = 0x2D0 (n = 24)
        let max = (LEN1 * 15) as u32;
        assert_eq!(&d[LEN1..], &[(max >> 8) as u8, ((max >> 4) & 0xf) as u8, (max & 0xf) as u8]);
        let ff = [0xffu8; N];
        let d = base_w_with_checksum(&ff);
        assert_eq!(&d[LEN1..], &[0, 0, 0]);
    }

    #[test]
    fn adrs_layout() {
        assert_eq!(
            adrs(2, 3, 4, 5, 0x0a0b0c0d, 0x01020304, 0x11121314),
            [2, 3, 4, 5, 0x0a, 0x0b, 0x0c, 0x0d, 1, 2, 3, 4, 0x11, 0x12, 0x13, 0x14]
        );
    }

    #[test]
    fn tweak_seed_binds_program_wallet_tree_and_epoch() {
        let base = TreeCtx::new(&[1; 32], &[2; N], &[3; N], 0);
        assert_ne!(base.seed, TreeCtx::new(&[9; 32], &[2; N], &[3; N], 0).seed);
        assert_ne!(base.seed, TreeCtx::new(&[1; 32], &[9; N], &[3; N], 0).seed);
        assert_ne!(base.seed, TreeCtx::new(&[1; 32], &[2; N], &[9; N], 0).seed);
        assert_ne!(base.seed, TreeCtx::new(&[1; 32], &[2; N], &[3; N], 1).seed);
    }

    /// Every hash of one tree runs under a distinct (seed, ADRS) pair: the
    /// same chain value hashed at two different positions must differ.
    #[test]
    fn every_position_is_a_distinct_function() {
        let ctx = TreeCtx::new(&[1; 32], &[2; N], &[3; N], 7);
        let x = [0x42u8; N];
        let a = chain(&ctx, 0, 0, &x, 0, 1);
        assert_ne!(a, chain(&ctx, 1, 0, &x, 0, 1), "leaf");
        assert_ne!(a, chain(&ctx, 0, 1, &x, 0, 1), "chain");
        assert_ne!(a, chain(&ctx, 0, 0, &x, 1, 1), "step");
        let other_epoch = TreeCtx { epoch: 8, ..ctx };
        assert_ne!(a, chain(&other_epoch, 0, 0, &x, 0, 1), "epoch in ADRS");
        let l = [1u8; N];
        let r = [2u8; N];
        assert_ne!(node_hash(&ctx, 1, 0, &l, &r), node_hash(&ctx, 2, 0, &l, &r));
        assert_ne!(node_hash(&ctx, 1, 0, &l, &r), node_hash(&ctx, 1, 1, &l, &r));
    }

    #[test]
    fn digest_binds_every_field() {
        let p = [1u8; 32];
        let s = [2u8; 32];
        let w = [3u8; 32];
        let r = [4u8; N];
        let d = |p: &[u8; 32], s: &[u8; 32], w: &[u8; 32], e, l, x, t, b: &[&[u8]]| {
            message_digest(&r, p, s, w, e, l, x, t, b).unwrap()
        };
        assert_ne!(
            d(&p, &s, &w, 0, 1, 99, 1, &[b"abc"]),
            message_digest(&[5u8; N], &p, &s, &w, 0, 1, 99, 1, &[b"abc"]).unwrap(),
            "randomizer"
        );
        let base = d(&p, &s, &w, 0, 1, 99, 1, &[b"abc"]);
        assert_ne!(base, d(&[9u8; 32], &s, &w, 0, 1, 99, 1, &[b"abc"]));
        assert_ne!(base, d(&p, &[9u8; 32], &w, 0, 1, 99, 1, &[b"abc"]));
        assert_ne!(base, d(&p, &s, &[9u8; 32], 0, 1, 99, 1, &[b"abc"]));
        assert_ne!(base, d(&p, &s, &w, 1, 1, 99, 1, &[b"abc"]));
        assert_ne!(base, d(&p, &s, &w, 0, 2, 99, 1, &[b"abc"]));
        assert_ne!(base, d(&p, &s, &w, 0, 1, 98, 1, &[b"abc"]));
        assert_ne!(base, d(&p, &s, &w, 0, 1, 99, 2, &[b"abc"]));
        assert_ne!(base, d(&p, &s, &w, 0, 1, 99, 1, &[b"abd"]));
        // Splitting the body differently hashes the same bytes: every action
        // body has a fixed-width or length-prefixed layout, so this is intended.
        assert_eq!(base, d(&p, &s, &w, 0, 1, 99, 1, &[b"a", b"bc"]));
        let too_many: [&[u8]; MAX_BODY_PARTS + 1] = [b"x"; MAX_BODY_PARTS + 1];
        assert!(message_digest(&r, &p, &s, &w, 0, 1, 99, 1, &too_many).is_none());
    }
}

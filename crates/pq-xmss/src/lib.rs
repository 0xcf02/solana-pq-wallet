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
//! Every hash call is a tweakable hash
//! `T(PK.seed, ADRS, M) = Trunc_n(SHA-256(PK.seed || ADRS || M))`,
//! where `ADRS` is an 8-byte address that separates every chain step, every
//! leaf compression and every tree node. On Solana the hash is computed with
//! the native `sol_sha256` syscall, off-chain with the `sha2` crate. Both are
//! bit-for-bit identical, which the test vectors in this crate and in the
//! TypeScript SDK enforce.
//!
//! The crate is `no_std` and allocation-free unless the `signer` feature is
//! enabled. The on-chain program only ever uses the verification half.

#![cfg_attr(not(any(feature = "std", test)), no_std)]

#[cfg(feature = "signer")]
pub mod signer;

/// Security parameter: bytes per hash value.
pub const N: usize = 16;
/// Bits per Winternitz digit.
pub const LOG_W: usize = 4;
/// Winternitz parameter.
pub const W: usize = 1 << LOG_W;
/// Number of message digits (8 * N / LOG_W).
pub const LEN1: usize = 32;
/// Number of checksum digits: floor(log2(LEN1 * (W - 1)) / LOG_W) + 1.
pub const LEN2: usize = 3;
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
pub const ADRS_BYTES: usize = 8;

/// Domain separator mixed into every signed vault message.
pub const MESSAGE_DOMAIN: &[u8] = b"SOLANA-PQ-WALLET-v1";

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

/// Build an 8-byte hash address: `[type, a, b, 0, index_be32]`.
///
/// * `WOTS_HASH`: `a` = chain index, `b` = position in chain, `index` = leaf.
/// * `WOTS_PK`:   `a` = `b` = 0, `index` = leaf.
/// * `TREE`:      `a` = node height (1..=HEIGHT), `index` = node index.
/// * `WOTS_PRF`:  `a` = chain index, `index` = leaf.
#[inline(always)]
pub const fn adrs(kind: u8, a: u8, b: u8, index: u32) -> [u8; ADRS_BYTES] {
    let i = index.to_be_bytes();
    [kind, a, b, 0, i[0], i[1], i[2], i[3]]
}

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

/// Advance a WOTS+ chain value `x` from position `start` by `steps` hashes.
#[inline(always)]
pub fn chain(pub_seed: &Hash, leaf: u32, chain_idx: u8, x: &Hash, start: u8, steps: u8) -> Hash {
    // One contiguous buffer, `PK.seed || ADRS || x`, rewritten in place, so
    // each step is a single-slice syscall.
    let mut buf = [0u8; N + ADRS_BYTES + N];
    buf[..N].copy_from_slice(pub_seed);
    buf[N..N + ADRS_BYTES].copy_from_slice(&adrs(adrs_type::WOTS_HASH, chain_idx, 0, leaf));
    buf[N + ADRS_BYTES..].copy_from_slice(x);
    let mut pos = start;
    let mut i = 0;
    while i < steps {
        buf[N + 2] = pos;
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
    // csum <= 32 * 15 = 480 < 16^3: three digits, most significant first.
    d[LEN1] = ((csum >> 8) & 0x0f) as u8;
    d[LEN1 + 1] = ((csum >> 4) & 0x0f) as u8;
    d[LEN1 + 2] = (csum & 0x0f) as u8;
    d
}

/// Compress the 35 WOTS+ chain ends into a Merkle leaf.
#[inline(always)]
pub fn compress_wots_pk(pub_seed: &Hash, leaf: u32, pk: &[u8; SIG_BYTES]) -> Hash {
    let a = adrs(adrs_type::WOTS_PK, 0, 0, leaf);
    truncate(&sha256v(&[pub_seed, &a, pk]))
}

/// Hash two children into their parent at `height` (1..=HEIGHT), `index`.
#[inline(always)]
pub fn node_hash(pub_seed: &Hash, height: u8, index: u32, left: &Hash, right: &Hash) -> Hash {
    let a = adrs(adrs_type::TREE, height, 0, index);
    truncate(&sha256v(&[pub_seed, &a, left, right]))
}

/// Recompute the Merkle leaf (compressed WOTS+ public key) from a signature.
pub fn leaf_from_signature(
    pub_seed: &Hash,
    leaf: u32,
    digest: &Hash,
    sig: &[u8; SIG_BYTES],
) -> Hash {
    let digits = base_w_with_checksum(digest);
    let mut pk = [0u8; SIG_BYTES];
    let mut i = 0;
    while i < LEN {
        let mut x = [0u8; N];
        x.copy_from_slice(&sig[i * N..(i + 1) * N]);
        let d = digits[i];
        let end = chain(pub_seed, leaf, i as u8, &x, d, (W as u8 - 1) - d);
        pk[i * N..(i + 1) * N].copy_from_slice(&end);
        i += 1;
    }
    compress_wots_pk(pub_seed, leaf, &pk)
}

/// Walk an authentication path from `leaf_node` at `leaf_index` to the root.
pub fn root_from_auth_path(
    pub_seed: &Hash,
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
            node_hash(pub_seed, (h + 1) as u8, idx >> 1, &node, &sibling)
        } else {
            node_hash(pub_seed, (h + 1) as u8, idx >> 1, &sibling, &node)
        };
        idx >>= 1;
        h += 1;
    }
    node
}

/// Verify a Merkle-Winternitz signature of `digest` by one-time key
/// `leaf_index` against `root`.
pub fn verify(
    root: &Hash,
    pub_seed: &Hash,
    leaf_index: u32,
    digest: &Hash,
    sig: &[u8; SIG_BYTES],
    auth_path: &[u8; AUTH_PATH_BYTES],
) -> bool {
    if leaf_index as usize >= LEAVES {
        return false;
    }
    let leaf = leaf_from_signature(pub_seed, leaf_index, digest, sig);
    let computed = root_from_auth_path(pub_seed, leaf_index, &leaf, auth_path);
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

/// Vault identifier: the first tree's `root || pub_seed`. It is the seed of
/// both vault PDAs, so the vault address never changes across key rotations.
pub fn vault_id(root: &Hash, pub_seed: &Hash) -> [u8; 32] {
    let mut id = [0u8; 32];
    id[..N].copy_from_slice(root);
    id[N..].copy_from_slice(pub_seed);
    id
}

/// Maximum number of body parts accepted by [`message_digest`].
pub const MAX_BODY_PARTS: usize = 48;

/// Compute the 16-byte digest a vault action is signed over:
///
/// ```text
/// Trunc16(SHA-256( "SOLANA-PQ-WALLET-v1" || program_id || state_pda
///                  || epoch_le32 || leaf_le32 || expiry_slot_le64
///                  || action_tag || action_body ))
/// ```
///
/// The program id and the state PDA bind the signature to one deployment and
/// one vault; the epoch binds it to one tree generation; the leaf index is
/// the one-time nonce; the expiry slot bounds how long a signed but unlanded
/// intent can be replayed into the chain.
#[allow(clippy::too_many_arguments)]
pub fn message_digest(
    program_id: &[u8; 32],
    state: &[u8; 32],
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
    let mut parts: [&[u8]; 7 + MAX_BODY_PARTS] = [&[]; 7 + MAX_BODY_PARTS];
    parts[0] = MESSAGE_DOMAIN;
    parts[1] = program_id;
    parts[2] = state;
    parts[3] = &epoch_b;
    parts[4] = &leaf_b;
    parts[5] = &expiry_b;
    parts[6] = &tag_b;
    let mut k = 7;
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
        assert_eq!(SIG_BYTES, 560);
        assert_eq!(AUTH_PATH_BYTES, 96);
        assert_eq!(LEAVES, 64);
    }

    #[test]
    fn checksum_bounds() {
        let zero = [0u8; N];
        let d = base_w_with_checksum(&zero);
        // csum = 32 * 15 = 480 = 0x1E0
        assert_eq!(&d[LEN1..], &[0x1, 0xE, 0x0]);
        let ff = [0xffu8; N];
        let d = base_w_with_checksum(&ff);
        assert_eq!(&d[LEN1..], &[0, 0, 0]);
    }

    #[test]
    fn adrs_layout() {
        assert_eq!(adrs(2, 3, 4, 0x01020304), [2, 3, 4, 0, 1, 2, 3, 4]);
    }

    #[test]
    fn digest_binds_every_field() {
        let p = [1u8; 32];
        let s = [2u8; 32];
        let d = |p: &[u8; 32], s: &[u8; 32], e, l, x, t, b: &[&[u8]]| {
            message_digest(p, s, e, l, x, t, b).unwrap()
        };
        let base = d(&p, &s, 0, 1, 99, 1, &[b"abc"]);
        assert_ne!(base, d(&[9u8; 32], &s, 0, 1, 99, 1, &[b"abc"]));
        assert_ne!(base, d(&p, &[9u8; 32], 0, 1, 99, 1, &[b"abc"]));
        assert_ne!(base, d(&p, &s, 1, 1, 99, 1, &[b"abc"]));
        assert_ne!(base, d(&p, &s, 0, 2, 99, 1, &[b"abc"]));
        assert_ne!(base, d(&p, &s, 0, 1, 98, 1, &[b"abc"]));
        assert_ne!(base, d(&p, &s, 0, 1, 99, 2, &[b"abc"]));
        assert_ne!(base, d(&p, &s, 0, 1, 99, 1, &[b"abd"]));
        // Splitting the body differently hashes the same bytes: every action
        // body has a fixed-width or length-prefixed layout, so this is intended.
        assert_eq!(base, d(&p, &s, 0, 1, 99, 1, &[b"a", b"bc"]));
        let too_many: [&[u8]; MAX_BODY_PARTS + 1] = [b"x"; MAX_BODY_PARTS + 1];
        assert!(message_digest(&p, &s, 0, 1, 99, 1, &too_many).is_none());
    }
}

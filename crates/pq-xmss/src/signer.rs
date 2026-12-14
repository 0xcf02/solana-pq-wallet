//! Off-chain key generation and signing. Mirrors `packages/sdk/src/xmss.ts`.
//!
//! Key derivation from a 32-byte master seed for tree generation `epoch`:
//!
//! ```text
//! SK.seed = SHA-256("SOLANA-PQ-WALLET/sk-seed"  || master || epoch_le32)
//! PK.seed = Trunc16(SHA-256("SOLANA-PQ-WALLET/pub-seed" || master || epoch_le32))
//! sk[leaf][i] = Trunc16(SHA-256(PK.seed || ADRS(WOTS_PRF, i, 0, leaf) || SK.seed))
//! ```
//!
//! The PRF has the same shape as the SLH-DSA SHA-2 PRF (FIPS 205, 11.2.2).

use crate::*;
use std::vec::Vec;

pub const SK_SEED_DOMAIN: &[u8] = b"SOLANA-PQ-WALLET/sk-seed";
pub const PUB_SEED_DOMAIN: &[u8] = b"SOLANA-PQ-WALLET/pub-seed";

/// A full Merkle-Winternitz key pair for one tree generation (`epoch`).
pub struct XmssKeypair {
    pub epoch: u32,
    sk_seed: [u8; 32],
    pub pub_seed: Hash,
    /// `levels[0]` holds the 64 leaves, `levels[HEIGHT]` holds the root.
    levels: Vec<Vec<Hash>>,
}

impl XmssKeypair {
    pub fn from_master_seed(master: &[u8; 32], epoch: u32) -> Self {
        let e = epoch.to_le_bytes();
        let sk_seed = sha256v(&[SK_SEED_DOMAIN, master, &e]);
        let pub_seed = truncate(&sha256v(&[PUB_SEED_DOMAIN, master, &e]));
        let mut kp = Self { epoch, sk_seed, pub_seed, levels: Vec::new() };
        let leaves: Vec<Hash> = (0..LEAVES as u32).map(|l| kp.wots_leaf(l)).collect();
        kp.levels.push(leaves);
        for h in 1..=HEIGHT {
            let prev = &kp.levels[h - 1];
            let next: Vec<Hash> = (0..prev.len() / 2)
                .map(|k| node_hash(&kp.pub_seed, h as u8, k as u32, &prev[2 * k], &prev[2 * k + 1]))
                .collect();
            kp.levels.push(next);
        }
        kp
    }

    pub fn root(&self) -> Hash {
        self.levels[HEIGHT][0]
    }

    pub fn leaf(&self, leaf: u32) -> Hash {
        self.levels[0][leaf as usize]
    }

    fn wots_secret(&self, leaf: u32, chain_idx: u8) -> Hash {
        let a = adrs(adrs_type::WOTS_PRF, chain_idx, 0, leaf);
        truncate(&sha256v(&[&self.pub_seed, &a, &self.sk_seed]))
    }

    fn wots_leaf(&self, leaf: u32) -> Hash {
        let mut pk = [0u8; SIG_BYTES];
        for i in 0..LEN {
            let sk = self.wots_secret(leaf, i as u8);
            let end = chain(&self.pub_seed, leaf, i as u8, &sk, 0, (W - 1) as u8);
            pk[i * N..(i + 1) * N].copy_from_slice(&end);
        }
        compress_wots_pk(&self.pub_seed, leaf, &pk)
    }

    /// Produce the WOTS+ signature of `digest` with one-time key `leaf`.
    ///
    /// The caller is responsible for never signing two different digests
    /// with the same leaf. The on-chain bitmask enforces this for landed
    /// transactions; the SDK additionally tracks attempted leaves.
    pub fn sign(&self, leaf: u32, digest: &Hash) -> [u8; SIG_BYTES] {
        assert!((leaf as usize) < LEAVES, "leaf out of range");
        let digits = base_w_with_checksum(digest);
        let mut sig = [0u8; SIG_BYTES];
        for i in 0..LEN {
            let sk = self.wots_secret(leaf, i as u8);
            let v = chain(&self.pub_seed, leaf, i as u8, &sk, 0, digits[i]);
            sig[i * N..(i + 1) * N].copy_from_slice(&v);
        }
        sig
    }

    /// Merkle authentication path (siblings from the leaf level up).
    pub fn auth_path(&self, leaf: u32) -> [u8; AUTH_PATH_BYTES] {
        let mut out = [0u8; AUTH_PATH_BYTES];
        let mut idx = leaf as usize;
        for h in 0..HEIGHT {
            let sib = self.levels[h][idx ^ 1];
            out[h * N..(h + 1) * N].copy_from_slice(&sib);
            idx >>= 1;
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kp() -> XmssKeypair {
        XmssKeypair::from_master_seed(&[7u8; 32], 0)
    }

    #[test]
    fn every_leaf_signs_and_verifies() {
        let kp = kp();
        let root = kp.root();
        for leaf in 0..LEAVES as u32 {
            let digest = truncate(&sha256v(&[b"msg", &leaf.to_le_bytes()]));
            let sig = kp.sign(leaf, &digest);
            let path = kp.auth_path(leaf);
            assert!(verify(&root, &kp.pub_seed, leaf, &digest, &sig, &path), "leaf {leaf}");
        }
    }

    #[test]
    fn rejects_wrong_digest_leaf_path_and_root() {
        let kp = kp();
        let root = kp.root();
        let digest = [0x5au8; N];
        let sig = kp.sign(3, &digest);
        let path = kp.auth_path(3);
        assert!(verify(&root, &kp.pub_seed, 3, &digest, &sig, &path));
        let mut other = digest;
        other[0] ^= 1;
        assert!(!verify(&root, &kp.pub_seed, 3, &other, &sig, &path));
        assert!(!verify(&root, &kp.pub_seed, 4, &digest, &sig, &path));
        assert!(!verify(&root, &kp.pub_seed, 64, &digest, &sig, &path));
        let mut bad_path = path;
        bad_path[50] ^= 0x80;
        assert!(!verify(&root, &kp.pub_seed, 3, &digest, &sig, &bad_path));
        let mut bad_sig = sig;
        bad_sig[0] ^= 1;
        assert!(!verify(&root, &kp.pub_seed, 3, &digest, &bad_sig, &path));
        let other_kp = XmssKeypair::from_master_seed(&[7u8; 32], 1);
        assert!(!verify(&other_kp.root(), &other_kp.pub_seed, 3, &digest, &sig, &path));
    }

    /// The classic WOTS forgery is to take a signature and hash some chains
    /// forward, producing a valid signature for a digest whose digits are all
    /// greater or equal. The checksum must defeat every such attempt.
    #[test]
    fn checksum_blocks_chain_advance_forgery() {
        let kp = kp();
        let root = kp.root();
        let digest = [0x11u8; N];
        let sig = kp.sign(9, &digest);
        let path = kp.auth_path(9);
        let digits = base_w_with_checksum(&digest);
        for pos in 0..LEN1 {
            if digits[pos] as usize == W - 1 {
                continue;
            }
            // Advance message chain `pos` by one step.
            let mut forged = sig;
            let mut x = [0u8; N];
            x.copy_from_slice(&sig[pos * N..(pos + 1) * N]);
            let y = chain(&kp.pub_seed, 9, pos as u8, &x, digits[pos], 1);
            forged[pos * N..(pos + 1) * N].copy_from_slice(&y);
            let mut forged_digest = digest;
            let byte = pos / 2;
            if pos % 2 == 0 {
                forged_digest[byte] += 0x10;
            } else {
                forged_digest[byte] += 0x01;
            }
            assert!(!verify(&root, &kp.pub_seed, 9, &forged_digest, &forged, &path));
        }
    }

    #[test]
    fn keys_are_deterministic_and_epoch_separated() {
        let a = XmssKeypair::from_master_seed(&[1u8; 32], 0);
        let b = XmssKeypair::from_master_seed(&[1u8; 32], 0);
        let c = XmssKeypair::from_master_seed(&[1u8; 32], 1);
        assert_eq!(a.root(), b.root());
        assert_ne!(a.root(), c.root());
        assert_ne!(a.pub_seed, c.pub_seed);
    }
}

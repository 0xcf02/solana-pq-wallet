//! Off-chain key generation and signing. Mirrors `packages/sdk/src/xmss.ts`.
//!
//! Key derivation from a 32-byte master seed for tree generation `epoch` of
//! a wallet under `program_id`:
//!
//! ```text
//! SK.seed  = SHA-256("SOLANA-PQ-WALLET/v2/sk-seed" || master || epoch_le32)
//! PK.seed  = Trunc16(SHA-256("SOLANA-PQ-WALLET/v2/pub-seed" || master || epoch_le32))
//! genesis  = PK.seed of epoch 0 (permanent, half of the wallet PDA seed)
//! ctx.seed = TreeCtx::new(program_id, genesis, PK.seed, epoch).seed
//! sk[leaf][i] = Trunc16(SHA-256(ctx.seed || ADRS(WOTS_PRF, chain=i, leaf) || SK.seed))
//! ```
//!
//! The PRF has the same shape as the SLH-DSA SHA-2 PRF (FIPS 205, 11.2.2).

use crate::*;
use std::vec::Vec;

pub const SK_SEED_DOMAIN: &[u8] = b"SOLANA-PQ-WALLET/v2/sk-seed";
pub const PUB_SEED_DOMAIN: &[u8] = b"SOLANA-PQ-WALLET/v2/pub-seed";
pub const RANDOMIZER_DOMAIN: &[u8] = b"SOLANA-PQ-WALLET/v2/msg-rand";

/// Public seed of tree generation `epoch` (no tree construction needed).
pub fn pub_seed_for(master: &[u8; 32], epoch: u32) -> Hash {
    truncate(&sha256v(&[PUB_SEED_DOMAIN, master, &epoch.to_le_bytes()]))
}

/// A full Merkle-Winternitz key pair for one tree generation (`epoch`).
pub struct XmssKeypair {
    pub epoch: u32,
    sk_seed: [u8; 32],
    pub pub_seed: Hash,
    /// Tweak seed and epoch used by every hash of this tree.
    pub ctx: TreeCtx,
    /// `levels[0]` holds the 64 leaves, `levels[HEIGHT]` holds the root.
    levels: Vec<Vec<Hash>>,
}

impl XmssKeypair {
    pub fn from_master_seed(master: &[u8; 32], epoch: u32, program_id: &[u8; 32]) -> Self {
        let e = epoch.to_le_bytes();
        let sk_seed = sha256v(&[SK_SEED_DOMAIN, master, &e]);
        let pub_seed = pub_seed_for(master, epoch);
        let genesis = pub_seed_for(master, 0);
        let ctx = TreeCtx::new(program_id, &genesis, &pub_seed, epoch);
        let mut kp = Self { epoch, sk_seed, pub_seed, ctx, levels: Vec::new() };
        let leaves: Vec<Hash> = (0..LEAVES as u32).map(|l| kp.wots_leaf(l)).collect();
        kp.levels.push(leaves);
        for h in 1..=HEIGHT {
            let prev = &kp.levels[h - 1];
            let next: Vec<Hash> = (0..prev.len() / 2)
                .map(|k| node_hash(&kp.ctx, h as u8, k as u32, &prev[2 * k], &prev[2 * k + 1]))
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
        let a = adrs(adrs_type::WOTS_PRF, chain_idx, 0, 0, self.epoch, leaf, 0);
        truncate(&sha256v(&[&self.ctx.seed, &a, &self.sk_seed]))
    }

    fn wots_leaf(&self, leaf: u32) -> Hash {
        let mut pk = [0u8; SIG_BYTES];
        for i in 0..LEN {
            let sk = self.wots_secret(leaf, i as u8);
            let end = chain(&self.ctx, leaf, i as u8, &sk, 0, (W - 1) as u8);
            pk[i * N..(i + 1) * N].copy_from_slice(&end);
        }
        compress_wots_pk(&self.ctx, leaf, &pk)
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
            let v = chain(&self.ctx, leaf, i as u8, &sk, 0, digits[i]);
            sig[i * N..(i + 1) * N].copy_from_slice(&v);
        }
        sig
    }

    /// Deterministic message randomizer `R` (the SLH-DSA `PRF_msg` role):
    /// `Trunc16(SHA-256("SOLANA-PQ-WALLET/v2/msg-rand" || SK.seed || leaf_le32
    /// || message parts))`. Unpredictable to anyone without the secret seed,
    /// and fixed for a given (leaf, message), so retries stay identical.
    pub fn randomizer(&self, leaf: u32, message: &[&[u8]]) -> Hash {
        let leaf_b = leaf.to_le_bytes();
        let mut parts: Vec<&[u8]> = vec![RANDOMIZER_DOMAIN, &self.sk_seed, &leaf_b];
        parts.extend_from_slice(message);
        truncate(&sha256v(&parts))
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

    const PID: [u8; 32] = [0xab; 32];

    fn kp() -> XmssKeypair {
        XmssKeypair::from_master_seed(&[7u8; 32], 0, &PID)
    }

    #[test]
    fn every_leaf_signs_and_verifies() {
        let kp = kp();
        let root = kp.root();
        for leaf in 0..LEAVES as u32 {
            let digest = truncate(&sha256v(&[b"msg", &leaf.to_le_bytes()]));
            let sig = kp.sign(leaf, &digest);
            let path = kp.auth_path(leaf);
            assert!(verify(&root, &kp.ctx, leaf, &digest, &sig, &path), "leaf {leaf}");
        }
    }

    #[test]
    fn rejects_wrong_digest_leaf_path_and_root() {
        let kp = kp();
        let root = kp.root();
        let digest = [0x5au8; N];
        let sig = kp.sign(3, &digest);
        let path = kp.auth_path(3);
        assert!(verify(&root, &kp.ctx, 3, &digest, &sig, &path));
        let mut other = digest;
        other[0] ^= 1;
        assert!(!verify(&root, &kp.ctx, 3, &other, &sig, &path));
        assert!(!verify(&root, &kp.ctx, 4, &digest, &sig, &path));
        assert!(!verify(&root, &kp.ctx, 64, &digest, &sig, &path));
        let mut bad_path = path;
        bad_path[50] ^= 0x80;
        assert!(!verify(&root, &kp.ctx, 3, &digest, &sig, &bad_path));
        let mut bad_sig = sig;
        bad_sig[0] ^= 1;
        assert!(!verify(&root, &kp.ctx, 3, &digest, &bad_sig, &path));
        let other_kp = XmssKeypair::from_master_seed(&[7u8; 32], 1, &PID);
        assert!(!verify(&other_kp.root(), &other_kp.ctx, 3, &digest, &sig, &path));
    }

    /// A signature is only valid under the tweak context it was made in:
    /// the same master seed deployed under another program id, or a forged
    /// context with the right root, must not verify.
    #[test]
    fn signatures_are_bound_to_program_and_tree_context() {
        let kp = kp();
        let digest = [0x77u8; N];
        let sig = kp.sign(5, &digest);
        let path = kp.auth_path(5);
        assert!(verify(&kp.root(), &kp.ctx, 5, &digest, &sig, &path));
        let other_program = TreeCtx::new(&[0xcd; 32], &kp.pub_seed, &kp.pub_seed, 0);
        assert!(!verify(&kp.root(), &other_program, 5, &digest, &sig, &path));
        let other_wallet = TreeCtx::new(&PID, &[1u8; N], &kp.pub_seed, 0);
        assert!(!verify(&kp.root(), &other_wallet, 5, &digest, &sig, &path));
        let other_epoch = TreeCtx { epoch: 1, ..kp.ctx };
        assert!(!verify(&kp.root(), &other_epoch, 5, &digest, &sig, &path));
        let same_seed_other_program = XmssKeypair::from_master_seed(&[7u8; 32], 0, &[0xcd; 32]);
        assert_ne!(same_seed_other_program.root(), kp.root());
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
            let y = chain(&kp.ctx, 9, pos as u8, &x, digits[pos], 1);
            forged[pos * N..(pos + 1) * N].copy_from_slice(&y);
            let mut forged_digest = digest;
            let byte = pos / 2;
            if pos % 2 == 0 {
                forged_digest[byte] += 0x10;
            } else {
                forged_digest[byte] += 0x01;
            }
            assert!(!verify(&root, &kp.ctx, 9, &forged_digest, &forged, &path));
        }
    }

    #[test]
    fn randomizer_is_secret_dependent_and_message_bound() {
        let a = kp();
        let b = XmssKeypair::from_master_seed(&[8u8; 32], 0, &PID);
        let m: [&[u8]; 1] = [b"intent"];
        assert_eq!(a.randomizer(1, &m), a.randomizer(1, &m), "deterministic");
        assert_ne!(a.randomizer(1, &m), a.randomizer(2, &m), "leaf");
        assert_ne!(a.randomizer(1, &m), a.randomizer(1, &[b"intent2"]), "message");
        assert_ne!(a.randomizer(1, &m), b.randomizer(1, &m), "secret seed");
    }

    #[test]
    fn keys_are_deterministic_and_epoch_separated() {
        let a = XmssKeypair::from_master_seed(&[1u8; 32], 0, &PID);
        let b = XmssKeypair::from_master_seed(&[1u8; 32], 0, &PID);
        let c = XmssKeypair::from_master_seed(&[1u8; 32], 1, &PID);
        assert_eq!(a.root(), b.root());
        assert_ne!(a.root(), c.root());
        assert_ne!(a.pub_seed, c.pub_seed);
        assert_ne!(a.ctx.seed, c.ctx.seed);
    }
}

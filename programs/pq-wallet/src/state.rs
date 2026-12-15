//! Wallet state account layout (128 bytes, little-endian, no padding).
//!
//! | Offset | Size | Field         | Notes                                    |
//! |--------|------|---------------|------------------------------------------|
//! | 0      | 1    | discriminator | `0x50` ('P')                             |
//! | 1      | 1    | version       | `2`                                      |
//! | 2      | 1    | state_bump    | canonical bump of the state PDA          |
//! | 3      | 1    | wallet_bump   | canonical bump of the wallet PDA         |
//! | 4      | 4    | epoch         | tree generation, +1 on every rotation    |
//! | 8      | 8    | spent         | bit `i` set = leaf `i` already used      |
//! | 16     | 8    | actions       | total PQ-authorized actions executed     |
//! | 24     | 32   | vault_id      | `root_0 || pub_seed_0`, PDA seed         |
//! | 56     | 16   | root          | current Merkle root                      |
//! | 72     | 16   | pub_seed      | current public seed                      |
//! | 88     | 32   | guardian      | Ed25519 co-signer, all-zero = PQ only    |
//! | 120    | 8    | reserved      | zero                                     |

use pq_xmss::{Hash, N};

pub const DISCRIMINATOR: u8 = 0x50;
pub const VERSION: u8 = 2;
pub const STATE_LEN: usize = 128;

pub const OFF_DISC: usize = 0;
pub const OFF_VERSION: usize = 1;
pub const OFF_STATE_BUMP: usize = 2;
pub const OFF_WALLET_BUMP: usize = 3;
pub const OFF_EPOCH: usize = 4;
pub const OFF_SPENT: usize = 8;
pub const OFF_ACTIONS: usize = 16;
pub const OFF_VAULT_ID: usize = 24;
pub const OFF_ROOT: usize = 56;
pub const OFF_PUB_SEED: usize = 72;
pub const OFF_GUARDIAN: usize = 88;

/// Guardian value meaning "no classical co-signer".
pub const NO_GUARDIAN: [u8; 32] = [0u8; 32];

/// Zero-copy view over the raw state bytes.
pub struct VaultState<'a>(pub &'a mut [u8]);

impl VaultState<'_> {
    #[inline(always)]
    pub fn wallet_bump(&self) -> u8 {
        self.0[OFF_WALLET_BUMP]
    }
    #[inline(always)]
    pub fn epoch(&self) -> u32 {
        u32::from_le_bytes(self.0[OFF_EPOCH..OFF_EPOCH + 4].try_into().unwrap())
    }
    #[inline(always)]
    pub fn set_epoch(&mut self, v: u32) {
        self.0[OFF_EPOCH..OFF_EPOCH + 4].copy_from_slice(&v.to_le_bytes());
    }
    #[inline(always)]
    pub fn spent(&self) -> u64 {
        u64::from_le_bytes(self.0[OFF_SPENT..OFF_SPENT + 8].try_into().unwrap())
    }
    #[inline(always)]
    pub fn set_spent(&mut self, v: u64) {
        self.0[OFF_SPENT..OFF_SPENT + 8].copy_from_slice(&v.to_le_bytes());
    }
    #[inline(always)]
    pub fn actions(&self) -> u64 {
        u64::from_le_bytes(self.0[OFF_ACTIONS..OFF_ACTIONS + 8].try_into().unwrap())
    }
    #[inline(always)]
    pub fn set_actions(&mut self, v: u64) {
        self.0[OFF_ACTIONS..OFF_ACTIONS + 8].copy_from_slice(&v.to_le_bytes());
    }
    #[inline(always)]
    pub fn vault_id(&self) -> [u8; 32] {
        self.0[OFF_VAULT_ID..OFF_VAULT_ID + 32].try_into().unwrap()
    }
    #[inline(always)]
    pub fn root(&self) -> Hash {
        self.0[OFF_ROOT..OFF_ROOT + N].try_into().unwrap()
    }
    #[inline(always)]
    pub fn pub_seed(&self) -> Hash {
        self.0[OFF_PUB_SEED..OFF_PUB_SEED + N].try_into().unwrap()
    }
    #[inline(always)]
    pub fn set_tree(&mut self, root: &Hash, pub_seed: &Hash) {
        self.0[OFF_ROOT..OFF_ROOT + N].copy_from_slice(root);
        self.0[OFF_PUB_SEED..OFF_PUB_SEED + N].copy_from_slice(pub_seed);
    }
    #[inline(always)]
    pub fn guardian(&self) -> [u8; 32] {
        self.0[OFF_GUARDIAN..OFF_GUARDIAN + 32].try_into().unwrap()
    }
    #[inline(always)]
    pub fn set_guardian(&mut self, g: &[u8; 32]) {
        self.0[OFF_GUARDIAN..OFF_GUARDIAN + 32].copy_from_slice(g);
    }
}

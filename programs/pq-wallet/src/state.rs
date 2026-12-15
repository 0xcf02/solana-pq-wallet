//! Wallet state account layout (little-endian, no padding). With n = 16 it
//! is 128 bytes and byte-compatible with protocol v2:
//!
//! | Offset (n=16) | Size | Field         | Notes                                    |
//! |---------------|------|---------------|------------------------------------------|
//! | 0             | 1    | discriminator | `0x50` ('P')                             |
//! | 1             | 1    | version       | `3` (a `2` is read and upgraded lazily)  |
//! | 2             | 1    | state_bump    | canonical bump of the state PDA          |
//! | 3             | 1    | wallet_bump   | canonical bump of the wallet PDA         |
//! | 4             | 4    | epoch         | tree generation, +1 on every rotation    |
//! | 8             | 8    | spent         | bit `i` set = leaf `i` used or revoked   |
//! | 16            | 8    | actions       | total PQ-authorized actions executed     |
//! | 24            | 2n   | vault_id      | `root_0 || pub_seed_0`, PDA seed(s)      |
//! | 24+2n         | n    | root          | current Merkle root                      |
//! | 24+3n         | n    | pub_seed      | current public seed                      |
//! | 24+4n         | 32   | guardian      | Ed25519 co-signer, all-zero = PQ only    |
//! | 56+4n         | 8    | escape_after  | guardian-escape ready slot, 0 = none     |
//!
//! `escape_after` occupies the 8 bytes that protocol v2 reserved (and kept
//! zero), so a v2 state is a valid v3 state: this is the version dispatch
//! that closes SR-26 for this upgrade. A later layout change must add a
//! separate account, as the pending rotation below does, or ship a resizing
//! `Migrate`.
//!
//! Pending rotation, PDA(["pq-pending", vault_id]), program-owned:
//!
//! | Offset | Size | Field         |
//! |--------|------|---------------|
//! | 0      | 1    | `0x52`        |
//! | 1      | 1    | version `1`   |
//! | 2      | 1    | bump          |
//! | 3      | 1    | zero          |
//! | 4      | 4    | next epoch    |
//! | 8      | n    | next root     |
//! | 8+n    | n    | next pub_seed |

use pq_xmss::{Hash, N, VAULT_ID_BYTES};

pub const DISCRIMINATOR: u8 = 0x50;
/// Version written by this program.
pub const VERSION: u8 = 3;
/// Oldest layout this program reads. v2 and v3 share one layout at n = 16;
/// the n = 24 build has no v2 predecessor.
#[cfg(not(feature = "n24"))]
pub const MIN_VERSION: u8 = 2;
#[cfg(feature = "n24")]
pub const MIN_VERSION: u8 = 3;

pub const OFF_DISC: usize = 0;
pub const OFF_VERSION: usize = 1;
pub const OFF_STATE_BUMP: usize = 2;
pub const OFF_WALLET_BUMP: usize = 3;
pub const OFF_EPOCH: usize = 4;
pub const OFF_SPENT: usize = 8;
pub const OFF_ACTIONS: usize = 16;
pub const OFF_VAULT_ID: usize = 24;
pub const OFF_ROOT: usize = OFF_VAULT_ID + VAULT_ID_BYTES;
pub const OFF_PUB_SEED: usize = OFF_ROOT + N;
pub const OFF_GUARDIAN: usize = OFF_PUB_SEED + N;
pub const OFF_ESCAPE: usize = OFF_GUARDIAN + 32;
pub const STATE_LEN: usize = OFF_ESCAPE + 8;

const _: () = {
    #[cfg(not(feature = "n24"))]
    assert!(STATE_LEN == 128, "n = 16 state must keep the 128-byte v2 layout");
};

pub const PENDING_DISCRIMINATOR: u8 = 0x52;
pub const PENDING_VERSION: u8 = 1;
pub const PENDING_OFF_BUMP: usize = 2;
pub const PENDING_OFF_EPOCH: usize = 4;
pub const PENDING_OFF_ROOT: usize = 8;
pub const PENDING_OFF_PUB_SEED: usize = PENDING_OFF_ROOT + N;
pub const PENDING_LEN: usize = PENDING_OFF_PUB_SEED + N;

/// Guardian value meaning "no classical co-signer".
pub const NO_GUARDIAN: [u8; 32] = [0u8; 32];

/// Zero-copy view over the raw state bytes.
pub struct VaultState<'a>(pub &'a mut [u8]);

#[inline(always)]
fn read_u64(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().unwrap())
}

impl VaultState<'_> {
    #[inline(always)]
    pub fn wallet_bump(&self) -> u8 {
        self.0[OFF_WALLET_BUMP]
    }
    #[inline(always)]
    pub fn version(&self) -> u8 {
        self.0[OFF_VERSION]
    }
    #[inline(always)]
    pub fn set_version(&mut self, v: u8) {
        self.0[OFF_VERSION] = v;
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
        read_u64(self.0, OFF_SPENT)
    }
    #[inline(always)]
    pub fn set_spent(&mut self, v: u64) {
        self.0[OFF_SPENT..OFF_SPENT + 8].copy_from_slice(&v.to_le_bytes());
    }
    #[inline(always)]
    pub fn actions(&self) -> u64 {
        read_u64(self.0, OFF_ACTIONS)
    }
    #[inline(always)]
    pub fn set_actions(&mut self, v: u64) {
        self.0[OFF_ACTIONS..OFF_ACTIONS + 8].copy_from_slice(&v.to_le_bytes());
    }
    #[inline(always)]
    pub fn vault_id(&self) -> [u8; VAULT_ID_BYTES] {
        self.0[OFF_VAULT_ID..OFF_VAULT_ID + VAULT_ID_BYTES].try_into().unwrap()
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
    #[inline(always)]
    pub fn escape_after(&self) -> u64 {
        read_u64(self.0, OFF_ESCAPE)
    }
    #[inline(always)]
    pub fn set_escape_after(&mut self, slot: u64) {
        self.0[OFF_ESCAPE..OFF_ESCAPE + 8].copy_from_slice(&slot.to_le_bytes());
    }
}

/// Decoded pending rotation.
pub struct Pending {
    pub bump: u8,
    pub next_epoch: u32,
    pub root: Hash,
    pub pub_seed: Hash,
}

impl Pending {
    pub fn read(data: &[u8]) -> Option<Self> {
        if data.len() != PENDING_LEN || data[0] != PENDING_DISCRIMINATOR || data[1] != PENDING_VERSION {
            return None;
        }
        Some(Self {
            bump: data[PENDING_OFF_BUMP],
            next_epoch: u32::from_le_bytes(data[PENDING_OFF_EPOCH..PENDING_OFF_EPOCH + 4].try_into().unwrap()),
            root: data[PENDING_OFF_ROOT..PENDING_OFF_ROOT + N].try_into().unwrap(),
            pub_seed: data[PENDING_OFF_PUB_SEED..PENDING_OFF_PUB_SEED + N].try_into().unwrap(),
        })
    }

    pub fn write(&self, data: &mut [u8]) {
        data[0] = PENDING_DISCRIMINATOR;
        data[1] = PENDING_VERSION;
        data[PENDING_OFF_BUMP] = self.bump;
        data[3] = 0;
        data[PENDING_OFF_EPOCH..PENDING_OFF_EPOCH + 4].copy_from_slice(&self.next_epoch.to_le_bytes());
        data[PENDING_OFF_ROOT..PENDING_OFF_ROOT + N].copy_from_slice(&self.root);
        data[PENDING_OFF_PUB_SEED..PENDING_OFF_PUB_SEED + N].copy_from_slice(&self.pub_seed);
    }
}

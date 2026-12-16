//! State account of the HSS/LMS build (128 bytes, little-endian):
//!
//! | Offset | Size | Field                                     |
//! |--------|------|-------------------------------------------|
//! | 0      | 1    | discriminator `0x4C` ('L')                |
//! | 1      | 1    | version `1`                               |
//! | 2      | 1    | state bump                                |
//! | 3      | 1    | wallet bump                               |
//! | 4      | 4    | key epoch (+1 on every `ReplaceKey`)      |
//! | 8      | 8    | next_index: lowest leaf index accepted    |
//! | 16     | 8    | actions                                   |
//! | 24     | 32   | wallet id (PDA seed)                      |
//! | 56     | 1    | public key length                         |
//! | 57     | 60   | HSS public key (zero-padded)              |
//! | 117    | 11   | reserved, zero                            |

use crate::LmsWalletError;
use pinocchio::{AccountView, Address};

pub const DISCRIMINATOR: u8 = 0x4C;
pub const VERSION: u8 = 1;
/// `u32str(L) || type || otstype || I (16) || T (32)`: the M32 maximum.
pub const MAX_PUBLIC_KEY: usize = 4 + 4 + 4 + 16 + 32;
pub const STATE_LEN: usize = 128;
const OFF_EPOCH: usize = 4;
const OFF_NEXT: usize = 8;
const OFF_ACTIONS: usize = 16;
const OFF_ID: usize = 24;
const OFF_PK_LEN: usize = 56;
const OFF_PK: usize = 57;

pub struct LmsState<'a>(&'a mut [u8]);

impl<'a> LmsState<'a> {
    /// Check owner, writability, size, discriminator and version.
    pub fn load(program_id: &Address, acc: &AccountView, data: &'a mut [u8]) -> Result<Self, LmsWalletError> {
        if !acc.owned_by(program_id) || !acc.is_writable() || data.len() != STATE_LEN || data[0] != DISCRIMINATOR || data[1] != VERSION {
            return Err(LmsWalletError::InvalidStateAccount);
        }
        Ok(Self(data))
    }

    pub fn init(data: &mut [u8], state_bump: u8, wallet_bump: u8, id: &[u8; 32], pk: &[u8]) {
        data.fill(0);
        data[0] = DISCRIMINATOR;
        data[1] = VERSION;
        data[2] = state_bump;
        data[3] = wallet_bump;
        data[OFF_ID..OFF_ID + 32].copy_from_slice(id);
        data[OFF_PK_LEN] = pk.len() as u8;
        data[OFF_PK..OFF_PK + pk.len()].copy_from_slice(pk);
    }

    pub fn wallet_bump(&self) -> u8 {
        self.0[3]
    }
    pub fn key_epoch(&self) -> u32 {
        u32::from_le_bytes(self.0[OFF_EPOCH..OFF_EPOCH + 4].try_into().unwrap())
    }
    pub fn next_index(&self) -> u64 {
        u64::from_le_bytes(self.0[OFF_NEXT..OFF_NEXT + 8].try_into().unwrap())
    }
    pub fn set_next_index(&mut self, v: u64) {
        self.0[OFF_NEXT..OFF_NEXT + 8].copy_from_slice(&v.to_le_bytes());
    }
    pub fn actions(&self) -> u64 {
        u64::from_le_bytes(self.0[OFF_ACTIONS..OFF_ACTIONS + 8].try_into().unwrap())
    }
    pub fn set_actions(&mut self, v: u64) {
        self.0[OFF_ACTIONS..OFF_ACTIONS + 8].copy_from_slice(&v.to_le_bytes());
    }
    pub fn id(&self) -> [u8; 32] {
        self.0[OFF_ID..OFF_ID + 32].try_into().unwrap()
    }
    pub fn public_key(&self) -> &[u8] {
        let n = (self.0[OFF_PK_LEN] as usize).min(MAX_PUBLIC_KEY);
        &self.0[OFF_PK..OFF_PK + n]
    }
    /// Install a new key (after its proof of possession) and its index floor.
    pub fn replace_key(&mut self, pk: &[u8], epoch: u32, next_index: u64) {
        self.0[OFF_PK..OFF_PK + MAX_PUBLIC_KEY].fill(0);
        self.0[OFF_PK_LEN] = pk.len() as u8;
        self.0[OFF_PK..OFF_PK + pk.len()].copy_from_slice(pk);
        self.0[OFF_EPOCH..OFF_EPOCH + 4].copy_from_slice(&epoch.to_le_bytes());
        self.set_next_index(next_index);
    }
}

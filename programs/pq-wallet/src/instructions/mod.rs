//! Instruction handlers plus the shared post-quantum authorization step.
//!
//! Every PQ-authorized instruction starts with the same 684-byte header:
//!
//! | Offset | Size | Field        |
//! |--------|------|--------------|
//! | 0      | 4    | leaf (u32)   |
//! | 4      | 8    | expiry_slot (u64, 0 = never expires) |
//! | 12     | 16   | message randomizer R                 |
//! | 28     | 560  | WOTS+ signature (35 x 16 bytes)      |
//! | 588    | 96   | Merkle authentication path (6 x 16)  |
//!
//! followed by action-specific arguments.

pub mod execute;
pub mod initialize;
pub mod rotate_root;
pub mod set_guardian;
pub mod transfer_sol;
pub mod transfer_token;

use crate::{
    error::VaultError,
    state::{VaultState, DISCRIMINATOR, NO_GUARDIAN, OFF_DISC, OFF_VERSION, STATE_LEN, VERSION},
    tag, WALLET_SEED,
};
use pinocchio::{
    error::ProgramError,
    sysvars::{clock::Clock, Sysvar},
    AccountView, Address,
};
use pq_xmss::{
    genesis_pub_seed, message_digest, verify, Hash, TreeCtx, AUTH_PATH_BYTES, LEAVES, RANDOMIZER_BYTES, SIG_BYTES,
};

pub const AUTH_HEADER_LEN: usize = 4 + 8 + RANDOMIZER_BYTES + SIG_BYTES + AUTH_PATH_BYTES;

pub struct AuthHeader<'a> {
    pub leaf: u32,
    pub expiry_slot: u64,
    pub randomizer: &'a Hash,
    pub sig: &'a [u8; SIG_BYTES],
    pub auth_path: &'a [u8; AUTH_PATH_BYTES],
}

/// Split instruction data into the PQ authorization header and the
/// remaining action arguments.
#[inline(always)]
pub fn split_auth(data: &[u8]) -> Result<(AuthHeader<'_>, &[u8]), ProgramError> {
    if data.len() < AUTH_HEADER_LEN {
        return Err(VaultError::InvalidInstruction.into());
    }
    let (head, args) = data.split_at(AUTH_HEADER_LEN);
    let leaf = u32::from_le_bytes(head[0..4].try_into().unwrap());
    let expiry_slot = u64::from_le_bytes(head[4..12].try_into().unwrap());
    const SIG_AT: usize = 12 + RANDOMIZER_BYTES;
    let randomizer: &Hash = head[12..SIG_AT].try_into().unwrap();
    let sig: &[u8; SIG_BYTES] = head[SIG_AT..SIG_AT + SIG_BYTES].try_into().unwrap();
    let auth_path: &[u8; AUTH_PATH_BYTES] = head[SIG_AT + SIG_BYTES..].try_into().unwrap();
    Ok((AuthHeader { leaf, expiry_slot, randomizer, sig, auth_path }, args))
}

/// Result of a successful authorization: what is needed to sign as the wallet.
pub struct Authorized {
    pub vault_id: [u8; 32],
    pub wallet_bump: u8,
    /// The wallet PDA, derived from the state (and bound into the digest).
    pub wallet: Address,
}

/// True when some account of the instruction is `key` and signed. A guardian
/// adds no instruction data: it is identified by address and must appear as
/// a signer anywhere in the instruction's account list (as the fee payer it
/// costs one account-index byte, otherwise one key and one signature).
#[inline(always)]
pub fn has_signer(accounts: &[AccountView], key: &[u8; 32]) -> bool {
    accounts.iter().any(|a| a.is_signer() && a.address().as_array() == key)
}

/// Verify a Merkle-Winternitz signature over the action, enforce the
/// optional Ed25519 guardian, and burn the leaf.
///
/// Checks, in order: state account ownership and layout, leaf range, the
/// rotation-reserved leaf, expiry, the spent-leaf bitmask (replay
/// protection), the guardian co-signature (hybrid mode), and finally the
/// signature itself. The leaf is marked spent before any CPI runs
/// (checks-effects-interactions).
pub fn authorize(
    program_id: &Address,
    accounts: &[AccountView],
    state: &AccountView,
    action_tag: u8,
    auth: &AuthHeader,
    body: &[&[u8]],
) -> Result<Authorized, ProgramError> {
    if !state.owned_by(program_id) || !state.is_writable() {
        return Err(VaultError::InvalidStateAccount.into());
    }
    let leaf = auth.leaf;
    if leaf as usize >= LEAVES {
        return Err(VaultError::InvalidLeafIndex.into());
    }
    if leaf as usize == LEAVES - 1 && action_tag != tag::ROTATE_ROOT {
        return Err(VaultError::ReservedLeaf.into());
    }
    if auth.expiry_slot != 0 && Clock::get()?.slot > auth.expiry_slot {
        return Err(VaultError::SignatureExpired.into());
    }

    let state_key = *state.address();
    let mut state_view = *state;
    let mut data = state_view.try_borrow_mut()?;
    if data.len() != STATE_LEN || data[OFF_DISC] != DISCRIMINATOR || data[OFF_VERSION] != VERSION {
        return Err(VaultError::InvalidStateAccount.into());
    }
    let mut st = VaultState(&mut data);

    let bit = 1u64 << leaf;
    let spent = st.spent();
    if spent & bit != 0 {
        return Err(VaultError::LeafAlreadySpent.into());
    }

    let guardian = st.guardian();
    if guardian != NO_GUARDIAN && !has_signer(accounts, &guardian) {
        return Err(VaultError::GuardianSignatureMissing.into());
    }

    let vault_id = st.vault_id();
    let wallet_bump = st.wallet_bump();
    let wallet = Address::derive_address(&[WALLET_SEED, &vault_id], Some(wallet_bump), program_id);
    let epoch = st.epoch();

    let digest = message_digest(
        auth.randomizer,
        program_id.as_array(),
        state_key.as_array(),
        wallet.as_array(),
        epoch,
        leaf,
        auth.expiry_slot,
        action_tag,
        body,
    )
    .ok_or(VaultError::InvalidInstruction)?;

    let pub_seed = st.pub_seed();
    let ctx = TreeCtx::new(program_id.as_array(), &genesis_pub_seed(&vault_id), &pub_seed, epoch);
    if !verify(&st.root(), &ctx, leaf, &digest, auth.sig, auth.auth_path) {
        return Err(VaultError::InvalidSignature.into());
    }

    st.set_spent(spent | bit);
    st.set_actions(st.actions().saturating_add(1));
    Ok(Authorized { vault_id, wallet_bump, wallet })
}

/// Check that `wallet` is the wallet PDA derived during authorization (the
/// bump was validated as canonical at initialization).
#[inline(always)]
pub fn check_wallet(wallet: &AccountView, auth: &Authorized) -> Result<(), ProgramError> {
    if wallet.address() != &auth.wallet {
        return Err(VaultError::InvalidWalletAccount.into());
    }
    Ok(())
}

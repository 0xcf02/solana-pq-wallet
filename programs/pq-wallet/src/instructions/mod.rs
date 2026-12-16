//! Instruction handlers plus the shared post-quantum authorization step.
//!
//! Every PQ-authorized instruction starts with the same header
//! (`AUTH_HEADER_LEN`: 684 bytes at n = 16, 1,404 bytes at n = 24):
//!
//! | Offset | Size   | Field                                     |
//! |--------|--------|-------------------------------------------|
//! | 0      | 4      | leaf (u32)                                |
//! | 4      | 8      | expiry_slot (u64; 0 only for ConfirmRotation and RevokeLeaves) |
//! | 12     | n      | message randomizer R                      |
//! | 12+n   | 35n/51n| WOTS+ signature                           |
//! | ...    | 6n     | Merkle authentication path                |
//!
//! followed by action-specific arguments.

pub mod confirm_rotation;
pub mod execute;
pub mod guardian_escape;
pub mod initialize;
pub mod revoke_leaves;
pub mod rotate_root;
pub mod set_escape_delay;
pub mod set_guardian;
pub mod transfer_sol;
pub mod transfer_token;

use crate::{
    error::VaultError,
    pda_seeds, policy,
    state::{
        VaultState, DISCRIMINATOR, MIN_VERSION, NO_GUARDIAN, OFF_DISC, OFF_VERSION, STATE_LEN, VERSION,
    },
    signer_seeds, tag, WALLET_SEED,
};
use pinocchio::{
    cpi::Signer,
    error::ProgramError,
    sysvars::{clock::Clock, rent::Rent, Sysvar},
    AccountView, Address, ProgramResult,
};
use pinocchio_system::instructions::{Allocate, Assign, CreateAccount, Transfer};
use pq_xmss::{
    genesis_pub_seed, message_digest, verify, Hash, TreeCtx, AUTH_PATH_BYTES, RANDOMIZER_BYTES, SIG_BYTES,
    VAULT_ID_BYTES,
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
pub fn split_auth(data: &[u8]) -> Result<(AuthHeader<'_>, &[u8]), VaultError> {
    if data.len() < AUTH_HEADER_LEN {
        return Err(VaultError::InvalidInstruction);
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

/// Which tree a signature is checked against.
pub enum Tree {
    /// The installed tree: the bitmask is checked and the leaf is burned.
    Current,
    /// A staged tree (`ConfirmRotation`): fresh, so no bitmask applies; the
    /// caller installs it and burns the leaf in the new bitmask.
    Pending { root: Hash, pub_seed: Hash, epoch: u32 },
}

/// Result of a successful authorization: what is needed to sign as the wallet.
pub struct Authorized {
    pub vault_id: [u8; VAULT_ID_BYTES],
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

/// Check the state account and return its version. Rejects foreign owners,
/// read-only accounts, wrong sizes and discriminators, and versions this
/// program cannot read (`UnsupportedStateVersion`, e.g. protocol v1 state,
/// whose tree hashes are incompatible).
#[inline(always)]
pub fn check_state(program_id: &Address, state: &AccountView, data: &[u8]) -> Result<(), VaultError> {
    if !state.owned_by(program_id) || !state.is_writable() {
        return Err(VaultError::InvalidStateAccount);
    }
    if data.len() != STATE_LEN || data[OFF_DISC] != DISCRIMINATOR {
        return Err(VaultError::InvalidStateAccount);
    }
    if data[OFF_VERSION] < MIN_VERSION || data[OFF_VERSION] > VERSION {
        return Err(VaultError::UnsupportedStateVersion);
    }
    Ok(())
}

/// Derive the wallet PDA from a vault id and its stored canonical bump.
#[inline(always)]
pub fn wallet_address(program_id: &Address, vault_id: &[u8; VAULT_ID_BYTES], bump: u8) -> Address {
    Address::derive_address(&pda_seeds(WALLET_SEED, vault_id), Some(bump), program_id)
}

/// Verify a Merkle-Winternitz signature over the action, enforce the
/// optional Ed25519 guardian, and burn the leaf.
///
/// Checks, in order: leaf range and the rotation-reserved leaf, expiry,
/// state account ownership, layout and version, the spent-leaf bitmask
/// (replay protection, current tree only), the guardian co-signature
/// (hybrid mode; `GuardianEscape` is exempt), and finally the signature
/// itself. For the current tree the leaf is marked spent before any CPI runs
/// (checks-effects-interactions). A v2 state is relabeled v3 on its first
/// authorized action (lazy migration, same layout). A guardian co-signature
/// cancels a pending guardian escape (in any version).
#[allow(clippy::too_many_arguments)]
pub fn authorize(
    program_id: &Address,
    accounts: &[AccountView],
    state: &AccountView,
    action_tag: u8,
    auth: &AuthHeader,
    body: &[&[u8]],
    tree: Tree,
) -> Result<Authorized, ProgramError> {
    let leaf = auth.leaf;
    policy::check_leaf(action_tag, leaf)?;
    let now = if auth.expiry_slot != 0 { Clock::get()?.slot } else { 0 };
    policy::check_expiry(action_tag, leaf, auth.expiry_slot, || now)?;

    let state_key = *state.address();
    let mut state_view = *state;
    let mut data = state_view.try_borrow_mut()?;
    check_state(program_id, state, &data)?;
    let mut st = VaultState(&mut data);

    let spent = st.spent();
    if let Tree::Current = tree {
        policy::check_unspent(spent, leaf)?;
    }

    let guardian = st.guardian();
    if guardian != NO_GUARDIAN && action_tag != tag::GUARDIAN_ESCAPE {
        if !has_signer(accounts, &guardian) {
            return Err(VaultError::GuardianSignatureMissing.into());
        }
        if st.escape_after() != 0 {
            st.set_escape_after(0);
        }
    }

    let vault_id = st.vault_id();
    let wallet_bump = st.wallet_bump();
    let wallet = wallet_address(program_id, &vault_id, wallet_bump);
    let (root, pub_seed, epoch) = match tree {
        Tree::Current => (st.root(), st.pub_seed(), st.epoch()),
        Tree::Pending { root, pub_seed, epoch } => (root, pub_seed, epoch),
    };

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

    let ctx = TreeCtx::new(program_id.as_array(), &genesis_pub_seed(&vault_id), &pub_seed, epoch);
    if !verify(&root, &ctx, leaf, &digest, auth.sig, auth.auth_path) {
        return Err(VaultError::InvalidSignature.into());
    }

    if let Tree::Current = tree {
        st.set_spent(policy::spend(spent, leaf));
    }
    st.set_actions(st.actions().saturating_add(1));
    if st.version() < VERSION {
        st.set_version(VERSION);
    }
    Ok(Authorized { vault_id, wallet_bump, wallet })
}

/// Create the program-owned PDA `[prefix, vault id]` with `space` bytes,
/// funded by the wallet PDA (used for the pending rotation and the escape
/// policy). A pre-funded address (anyone can send lamports to it) is topped
/// up, allocated and assigned instead of failing, so a griefer cannot block
/// the instruction.
pub fn create_owned_pda(
    program_id: &Address,
    account: &AccountView,
    wallet: &AccountView,
    ok: &Authorized,
    prefix: &[u8],
    bump: u8,
    space: usize,
) -> ProgramResult {
    let rent = Rent::get()?.try_minimum_balance(space)?;
    let wallet_bump = [ok.wallet_bump];
    let wallet_seeds = signer_seeds(WALLET_SEED, &ok.vault_id, &wallet_bump);
    let pda_bump = [bump];
    let pda_seeds = signer_seeds(prefix, &ok.vault_id, &pda_bump);
    let pda_signer = Signer::from(&pda_seeds);
    if account.lamports() == 0 {
        CreateAccount { from: wallet, to: account, lamports: rent, space: space as u64, owner: program_id }
            .invoke_signed(&[Signer::from(&wallet_seeds), pda_signer])
    } else {
        let top_up = rent.saturating_sub(account.lamports());
        if top_up > 0 {
            Transfer { from: wallet, to: account, lamports: top_up }.invoke_signed(&[Signer::from(&wallet_seeds)])?;
        }
        Allocate { account, space: space as u64 }.invoke_signed(&[pda_signer.clone()])?;
        Assign { account, owner: program_id }.invoke_signed(&[pda_signer])
    }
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

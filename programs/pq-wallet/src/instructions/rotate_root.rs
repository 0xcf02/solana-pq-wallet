//! `RotateRoot { auth, new_root: [u8; n], new_pub_seed: [u8; n] }`: stage
//! the next tree (protocol v3, step 1 of 2).
//!
//! Accounts:
//! 0. `[writable]` state PDA
//! 1. `[writable]` pending PDA(["pq-pending", vault_id])
//! 2. `[writable]` wallet PDA (pays the pending account's rent, refunded on
//!    confirmation)
//! 3. `[]`         system program
//! *. optional trailing accounts: the guardian as signer (hybrid mode)
//!
//! Signed body: `new_root || new_pub_seed` (unchanged from v2).
//!
//! The signature comes from the current tree, usually its reserved leaf 63.
//! The new tree is only *staged*: the current tree stays installed and keeps
//! signing until `ConfirmRotation` proves, with a signature from the staged
//! tree, that the owner can sign under it (SR-11). A wrong root therefore
//! never locks the wallet: the owner restages from a spare leaf (the SDK
//! keeps leaves 61 and 62 for this), which overwrites the pending tree.
//!
//! Leaf 63 of every tree can only be spent by `RotateRoot`, so a tree can
//! never be exhausted without a successor.

use super::{authorize, check_state, check_wallet, split_auth, Authorized, Tree};
use crate::{
    emit,
    error::VaultError,
    pda_seeds, signer_seeds,
    state::{Pending, VaultState, PENDING_LEN},
    tag, PENDING_SEED, WALLET_SEED,
};
use pinocchio::{
    cpi::Signer,
    error::ProgramError,
    sysvars::{rent::Rent, Sysvar},
    AccountView, Address, ProgramResult,
};
use pinocchio_system::instructions::{Allocate, Assign, CreateAccount, Transfer};
use pq_xmss::{Hash, N};

pub fn process(program_id: &Address, accounts: &[AccountView], data: &[u8]) -> ProgramResult {
    let [state, pending, wallet, system_program, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    let (auth, args) = split_auth(data)?;
    if args.len() != 2 * N {
        return Err(VaultError::InvalidInstruction.into());
    }
    if system_program.address() != &pinocchio_system::ID {
        return Err(VaultError::InvalidProgram.into());
    }
    let new_root: Hash = args[..N].try_into().unwrap();
    let new_pub_seed: Hash = args[N..].try_into().unwrap();
    if new_root == [0u8; N] {
        return Err(VaultError::InvalidRotation.into());
    }

    let body: [&[u8]; 1] = [args];
    let ok = authorize(program_id, accounts, state, tag::ROTATE_ROOT, &auth, &body, Tree::Current)?;
    check_wallet(wallet, &ok)?;

    let next_epoch = {
        let mut state_view = *state;
        let mut data = state_view.try_borrow_mut()?;
        check_state(program_id, state, &data)?;
        let st = VaultState(&mut data);
        if st.root() == new_root && st.pub_seed() == new_pub_seed {
            return Err(VaultError::InvalidRotation.into());
        }
        st.epoch().checked_add(1).ok_or(ProgramError::ArithmeticOverflow)?
    };

    let (pending_pda, bump) = Address::find_program_address(&pda_seeds(PENDING_SEED, &ok.vault_id), program_id);
    if pending.address() != &pending_pda || !pending.is_writable() {
        return Err(VaultError::InvalidPendingRotation.into());
    }
    if !pending.owned_by(program_id) {
        create_pending(program_id, pending, wallet, &ok, bump)?;
    } else if pending.data_len() != PENDING_LEN {
        return Err(VaultError::InvalidPendingRotation.into());
    }

    let mut pending_view = *pending;
    let mut pdata = pending_view.try_borrow_mut()?;
    Pending { bump, next_epoch, root: new_root, pub_seed: new_pub_seed }.write(&mut pdata);
    emit(&[b"pq:rotation-staged", &next_epoch.to_le_bytes(), &new_root]);
    Ok(())
}

/// Create the pending PDA, funded by the wallet PDA. A pre-funded address
/// (anyone can send lamports to it) is topped up, allocated and assigned
/// instead of failing, so a griefer cannot block rotation.
fn create_pending(
    program_id: &Address,
    pending: &AccountView,
    wallet: &AccountView,
    ok: &Authorized,
    bump: u8,
) -> ProgramResult {
    let rent = Rent::get()?.try_minimum_balance(PENDING_LEN)?;
    let wallet_bump = [ok.wallet_bump];
    let wallet_seeds = signer_seeds(WALLET_SEED, &ok.vault_id, &wallet_bump);
    let pending_bump = [bump];
    let pending_seeds = signer_seeds(PENDING_SEED, &ok.vault_id, &pending_bump);
    let pending_signer = Signer::from(&pending_seeds);
    if pending.lamports() == 0 {
        CreateAccount { from: wallet, to: pending, lamports: rent, space: PENDING_LEN as u64, owner: program_id }
            .invoke_signed(&[Signer::from(&wallet_seeds), pending_signer])
    } else {
        let top_up = rent.saturating_sub(pending.lamports());
        if top_up > 0 {
            Transfer { from: wallet, to: pending, lamports: top_up }.invoke_signed(&[Signer::from(&wallet_seeds)])?;
        }
        Allocate { account: pending, space: PENDING_LEN as u64 }.invoke_signed(&[pending_signer.clone()])?;
        Assign { account: pending, owner: program_id }.invoke_signed(&[pending_signer])
    }
}

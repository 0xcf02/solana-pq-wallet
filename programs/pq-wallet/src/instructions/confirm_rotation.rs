//! `ConfirmRotation { auth }`: install the staged tree (protocol v3, step 2
//! of 2). Closes SR-11.
//!
//! Accounts:
//! 0. `[writable]` state PDA
//! 1. `[writable]` pending PDA (closed; its rent returns to the wallet)
//! 2. `[writable]` wallet PDA
//! *. optional trailing accounts: the guardian as signer (hybrid mode)
//!
//! The signature comes from a leaf of the **staged** tree, under its epoch
//! (`epoch + 1`), so it is a proof of possession: only an owner who can sign
//! under the new tree can install it. The signed body binds the tree being
//! replaced: `current_root || current_pub_seed`.
//!
//! Effects: `epoch += 1`, the staged root and public seed become current,
//! the new bitmask has exactly the confirming leaf set (the SDK uses leaf 0),
//! and the pending account is closed. Expiry 0 is allowed, so a retry
//! re-sends byte-identical bytes.

use super::{authorize, check_state, check_wallet, split_auth, Tree};
use crate::{
    emit,
    error::VaultError,
    pda_seeds, policy,
    state::{Pending, VaultState},
    tag, ID_SEEDS, PENDING_SEED,
};
use pinocchio::{error::ProgramError, AccountView, Address, ProgramResult};
use pq_xmss::{Hash, VAULT_ID_BYTES};

pub fn process(program_id: &Address, accounts: &[AccountView], data: &[u8]) -> ProgramResult {
    let [state, pending, wallet, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    let (auth, args) = split_auth(data)?;
    if !args.is_empty() {
        return Err(VaultError::InvalidInstruction.into());
    }

    let (vault_id, epoch, root, pub_seed): ([u8; VAULT_ID_BYTES], u32, Hash, Hash) = {
        let mut state_view = *state;
        let mut data = state_view.try_borrow_mut()?;
        check_state(program_id, state, &data)?;
        let st = VaultState(&mut data);
        (st.vault_id(), st.epoch(), st.root(), st.pub_seed())
    };

    if !pending.owned_by(program_id) || !pending.is_writable() {
        return Err(VaultError::InvalidPendingRotation.into());
    }
    let staged = Pending::read(&pending.try_borrow()?).ok_or(VaultError::InvalidPendingRotation)?;
    let seeds = pda_seeds(PENDING_SEED, &vault_id);
    let expected = Address::create_program_address(&with_bump(&seeds, &[staged.bump]), program_id)
        .map_err(|_| VaultError::InvalidPendingRotation)?;
    if pending.address() != &expected || Some(staged.next_epoch) != epoch.checked_add(1) {
        return Err(VaultError::InvalidPendingRotation.into());
    }

    let body: [&[u8]; 2] = [&root, &pub_seed];
    let tree = Tree::Pending { root: staged.root, pub_seed: staged.pub_seed, epoch: staged.next_epoch };
    let ok = authorize(program_id, accounts, state, tag::CONFIRM_ROTATION, &auth, &body, tree)?;
    check_wallet(wallet, &ok)?;

    {
        let mut state_view = *state;
        let mut data = state_view.try_borrow_mut()?;
        let mut st = VaultState(&mut data);
        st.set_epoch(staged.next_epoch);
        st.set_tree(&staged.root, &staged.pub_seed);
        st.set_spent(policy::confirmed_bitmask(auth.leaf));
    }

    // Close the pending account: its rent goes back to the wallet that paid it.
    let mut pending_view = *pending;
    let mut wallet_view = *wallet;
    let refund = pending_view.lamports();
    wallet_view.set_lamports(wallet_view.lamports().checked_add(refund).ok_or(ProgramError::ArithmeticOverflow)?);
    pending_view.set_lamports(0);
    pending_view.close()?;

    emit(&[b"pq:rotation-confirmed", &staged.next_epoch.to_le_bytes(), &staged.root]);
    Ok(())
}

/// `seeds || [bump]` as one fixed-size seed list.
#[inline(always)]
fn with_bump<'a>(seeds: &[&'a [u8]; 1 + ID_SEEDS], bump: &'a [u8; 1]) -> [&'a [u8]; 2 + ID_SEEDS] {
    let mut out: [&[u8]; 2 + ID_SEEDS] = [&[]; 2 + ID_SEEDS];
    out[..1 + ID_SEEDS].copy_from_slice(seeds);
    out[1 + ID_SEEDS] = bump;
    out
}

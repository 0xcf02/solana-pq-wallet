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
//! Stale stages (protocol v4). A stage signature that never landed stays
//! landable until its expiry. In protocol v3 the last stage to land replaced
//! the pending one, and a stage on leaf 63 (which cannot be revoked) had no
//! expiry, so a leaked, unlanded leaf-63 stage could replace a rotation the
//! owner had staged at any later time in that epoch. In v4:
//! * a leaf-63 stage keeps expiry 0, so it is the same bytes on every device
//!   and every retry (one message per one-time key), but it may only create
//!   a pending rotation, never replace one, unless leaf 63 is the last
//!   unspent leaf (`policy::may_replace_pending`, invariant I7);
//! * a stage on any other leaf needs an expiry and may replace a pending
//!   rotation (that is how a wrong stage is corrected); a leaked one can be
//!   revoked, and expires.
//! Staging never installs anything: only `ConfirmRotation`, signed by the
//! staged tree, does. Every confirmed rotation moves the epoch, which
//! invalidates every stage signature of the previous tree.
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

use super::{authorize, check_state, check_wallet, create_owned_pda, split_auth, Tree};
use crate::{
    emit,
    error::VaultError,
    pda_seeds, policy,
    state::{Pending, VaultState, PENDING_LEN},
    tag, PENDING_SEED,
};
use pinocchio::{error::ProgramError, AccountView, Address, ProgramResult};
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

    let (next_epoch, spent_after) = {
        let mut state_view = *state;
        let mut data = state_view.try_borrow_mut()?;
        check_state(program_id, state, &data)?;
        let st = VaultState(&mut data);
        if st.root() == new_root && st.pub_seed() == new_pub_seed {
            return Err(VaultError::InvalidRotation.into());
        }
        (st.epoch().checked_add(1).ok_or(ProgramError::ArithmeticOverflow)?, st.spent())
    };

    let (pending_pda, bump) = Address::find_program_address(&pda_seeds(PENDING_SEED, &ok.vault_id), program_id);
    if pending.address() != &pending_pda || !pending.is_writable() {
        return Err(VaultError::InvalidPendingRotation.into());
    }
    if !pending.owned_by(program_id) {
        create_owned_pda(program_id, pending, wallet, &ok, PENDING_SEED, bump, PENDING_LEN)?;
    } else if pending.data_len() != PENDING_LEN {
        return Err(VaultError::InvalidPendingRotation.into());
    } else if !policy::may_replace_pending(auth.leaf, spent_after) {
        return Err(VaultError::RotationAlreadyPending.into());
    }

    let mut pending_view = *pending;
    let mut pdata = pending_view.try_borrow_mut()?;
    Pending { bump, next_epoch, root: new_root, pub_seed: new_pub_seed }.write(&mut pdata);
    emit(&[b"pq:rotation-staged", &next_epoch.to_le_bytes(), &new_root]);
    Ok(())
}


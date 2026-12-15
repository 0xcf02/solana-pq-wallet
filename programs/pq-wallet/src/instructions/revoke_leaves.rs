//! `RevokeLeaves { auth, mask: u64 }`: burn one-time keys whose signatures
//! became public without landing (protocol v3, gap 9).
//!
//! Accounts:
//! 0. `[writable]` state PDA
//! *. optional trailing accounts: the guardian as signer (hybrid mode)
//!
//! Signed body: `mask (u64 le)`.
//!
//! A transaction that fails on chain rolls back its spent bit, but its PQ
//! signature stays public. Until v3 only the client could stop that leaf
//! from being reused or the leaked intent from landing later. `RevokeLeaves`
//! sets every bit of `mask` (and the signing leaf's bit) in the current
//! tree, so a leaked signature can never land and the leaf can never be
//! signed again, on any device. The rotation leaf cannot be revoked
//! (`InvalidRevocation`), so every tree keeps a path to a successor.
//! Expiry 0 is allowed: a revocation only removes capability.

use super::{authorize, split_auth, Tree};
use crate::{emit, error::VaultError, policy, state::VaultState, tag};
use pinocchio::{error::ProgramError, AccountView, Address, ProgramResult};

pub fn process(program_id: &Address, accounts: &[AccountView], data: &[u8]) -> ProgramResult {
    let [state, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    let (auth, args) = split_auth(data)?;
    if args.len() != 8 {
        return Err(VaultError::InvalidInstruction.into());
    }
    let mask = u64::from_le_bytes(args.try_into().unwrap());
    policy::check_revocation(mask)?;

    let body: [&[u8]; 1] = [args];
    authorize(program_id, accounts, state, tag::REVOKE_LEAVES, &auth, &body, Tree::Current)?;

    let mut state_view = *state;
    let mut data = state_view.try_borrow_mut()?;
    let mut st = VaultState(&mut data);
    let spent = st.spent();
    st.set_spent(policy::revoke(spent, auth.leaf, mask));
    emit(&[b"pq:leaves-revoked", &mask.to_le_bytes()]);
    Ok(())
}

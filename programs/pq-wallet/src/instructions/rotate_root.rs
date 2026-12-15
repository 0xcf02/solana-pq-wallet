//! `RotateRoot { auth, new_root: [u8; 16], new_pub_seed: [u8; 16] }`
//!
//! Accounts:
//! 0. `[writable]` state PDA
//! 1.. optional: the guardian as signer (hybrid mode)
//!
//! Signed body: `new_root || new_pub_seed`.
//!
//! Moves the vault to a fresh 64-leaf tree. The wallet address (derived from
//! the original vault id) does not change, so funds, token accounts and any
//! authority the wallet holds stay where they are. Leaf 63 of every tree can
//! only be spent by `RotateRoot`, so a tree can never be exhausted without a
//! successor.

use super::{authorize, split_auth};
use crate::{error::VaultError, state::VaultState, tag};
use pinocchio::{error::ProgramError, AccountView, Address, ProgramResult};
use pq_xmss::{Hash, N};

pub fn process(program_id: &Address, accounts: &[AccountView], data: &[u8]) -> ProgramResult {
    let [state, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    let (auth, args) = split_auth(data)?;
    if args.len() != 2 * N {
        return Err(VaultError::InvalidInstruction.into());
    }
    let body: [&[u8]; 1] = [args];
    authorize(program_id, accounts, state, tag::ROTATE_ROOT, &auth, &body)?;

    let new_root: Hash = args[..N].try_into().unwrap();
    let new_pub_seed: Hash = args[N..].try_into().unwrap();
    let mut state_view = *state;
    let mut data = state_view.try_borrow_mut()?;
    let mut st = VaultState(&mut data);
    let epoch = st.epoch().checked_add(1).ok_or(ProgramError::ArithmeticOverflow)?;
    st.set_epoch(epoch);
    st.set_spent(0);
    st.set_tree(&new_root, &new_pub_seed);
    Ok(())
}

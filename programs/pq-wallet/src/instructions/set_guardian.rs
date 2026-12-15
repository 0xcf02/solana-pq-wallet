//! `SetGuardian { auth, new_guardian: [u8; 32] }`
//!
//! Accounts:
//! 0. `[writable]` state PDA
//! 1.. signers: the current guardian (if hybrid mode is on) and the new
//!     guardian (if `new_guardian` is not all-zero), in any order
//!
//! Signed body: `new_guardian`.
//!
//! Enables, changes or disables (`new_guardian` = 32 zero bytes) hybrid
//! mode, in which every PQ-authorized instruction must also be co-signed by
//! a classical Ed25519 guardian. Changing the guardian needs the PQ
//! signature, the current guardian (enforced by `authorize`) and the new
//! guardian (proof of possession, so a typo cannot freeze the wallet).
//!
//! The guardian may be any account that can sign: an institution's Ed25519
//! key, a hardware-backed key, or a multisig PDA that invokes this program
//! through CPI with `invoke_signed` (for example a Squads v4 vault, tested in
//! `tests/integration/tests/squads.rs`). Any successful `SetGuardian` clears
//! a pending `GuardianEscape` timer.

use super::{authorize, has_signer, split_auth, Tree};
use crate::{
    emit,
    error::VaultError,
    state::{VaultState, NO_GUARDIAN},
    tag,
};
use pinocchio::{error::ProgramError, AccountView, Address, ProgramResult};

pub fn process(program_id: &Address, accounts: &[AccountView], data: &[u8]) -> ProgramResult {
    let [state, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    let (auth, args) = split_auth(data)?;
    if args.len() != 32 {
        return Err(VaultError::InvalidInstruction.into());
    }
    let new_guardian: [u8; 32] = args.try_into().unwrap();
    let body: [&[u8]; 1] = [args];
    let ok = authorize(program_id, accounts, state, tag::SET_GUARDIAN, &auth, &body, Tree::Current)?;

    if new_guardian != NO_GUARDIAN {
        // The wallet PDA can only sign through this program (and self-CPI is
        // forbidden), the state PDA never signs, and a program id has no key:
        // any of them as guardian would freeze the wallet forever.
        if &new_guardian == ok.wallet.as_array()
            || &new_guardian == state.address().as_array()
            || &new_guardian == program_id.as_array()
        {
            return Err(VaultError::InvalidGuardian.into());
        }
        if !has_signer(accounts, &new_guardian) {
            return Err(VaultError::GuardianSignatureMissing.into());
        }
    }

    let mut state_view = *state;
    let mut data = state_view.try_borrow_mut()?;
    let mut st = VaultState(&mut data);
    st.set_guardian(&new_guardian);
    // A guardian change (or removal) by owner and guardian together ends any
    // pending escape.
    st.set_escape_after(0);
    emit(&[b"pq:guardian-set", &new_guardian]);
    Ok(())
}

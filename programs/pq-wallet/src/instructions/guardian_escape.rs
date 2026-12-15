//! `GuardianEscape { auth }`: timelocked removal of a lost guardian
//! (protocol v3, gap 10).
//!
//! Accounts:
//! 0. `[writable]` state PDA
//!
//! Signed body: `current_guardian (32)`.
//!
//! Hybrid mode requires the guardian on every action, so a lost guardian key
//! used to freeze the wallet. `GuardianEscape` needs only the PQ signature:
//! * the first call starts a timer (`escape_after = slot + ESCAPE_DELAY_SLOTS`,
//!   about 7 days);
//! * a second call, with another leaf, after the timer has run out removes the
//!   guardian.
//!
//! Any action co-signed by the guardian in between (including `SetGuardian`)
//! cancels the timer, so an attacker who forges the PQ signature alone cannot
//! drop the guardian while the guardian is reachable. An attacker who holds
//! only the guardian key cannot start or cancel an escape. Every transition
//! is emitted with `sol_log_data` for monitoring.

use super::{authorize, check_state, split_auth, Tree};
use crate::{
    emit,
    error::VaultError,
    policy::{self, EscapeStep},
    state::{VaultState, NO_GUARDIAN},
    tag,
};
use pinocchio::{
    error::ProgramError,
    sysvars::{clock::Clock, Sysvar},
    AccountView, Address, ProgramResult,
};

pub fn process(program_id: &Address, accounts: &[AccountView], data: &[u8]) -> ProgramResult {
    let [state, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    let (auth, args) = split_auth(data)?;
    if !args.is_empty() {
        return Err(VaultError::InvalidInstruction.into());
    }

    let (guardian, escape_after) = {
        let mut state_view = *state;
        let mut data = state_view.try_borrow_mut()?;
        check_state(program_id, state, &data)?;
        let st = VaultState(&mut data);
        (st.guardian(), st.escape_after())
    };
    let now = Clock::get()?.slot;
    // Checked before the signature, so a premature call costs no leaf.
    let step = policy::escape_step(guardian != NO_GUARDIAN, escape_after, now)?;

    let body: [&[u8]; 1] = [&guardian];
    authorize(program_id, accounts, state, tag::GUARDIAN_ESCAPE, &auth, &body, Tree::Current)?;

    let mut state_view = *state;
    let mut data = state_view.try_borrow_mut()?;
    let mut st = VaultState(&mut data);
    match step {
        EscapeStep::Start { ready_at } => {
            st.set_escape_after(ready_at);
            emit(&[b"pq:guardian-escape-started", &ready_at.to_le_bytes(), &guardian]);
        }
        EscapeStep::Complete => {
            st.set_guardian(&NO_GUARDIAN);
            st.set_escape_after(0);
            emit(&[b"pq:guardian-escaped", &guardian]);
        }
    }
    Ok(())
}

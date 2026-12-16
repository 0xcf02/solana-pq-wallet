//! `GuardianEscape { auth }`: timelocked removal of a lost guardian
//! (protocol v3, gap 10; opt-in since protocol v4).
//!
//! Accounts:
//! 0. `[writable]` state PDA
//! 1. `[]`         escape-policy PDA(["pq-escape", vault_id])
//!
//! Signed body: `current_guardian (32)`.
//!
//! Hybrid mode requires the guardian on every action, so a lost guardian key
//! freezes the wallet. `GuardianEscape` needs only the PQ signature:
//! * the first call starts a timer: `escape_after = now + delay`, where `now`
//!   is the cluster's unix timestamp and `delay` the wallet's opted-in delay;
//! * a second call, with another leaf, after the timer has run out removes the
//!   guardian.
//!
//! Since v4 the escape exists only if the owner and the current guardian
//! opted in together with `SetEscapeDelay` (`EscapeDisabled` otherwise). With
//! the escape on, the PQ seed alone plus `delay` seconds without a guardian
//! co-signed action is enough to remove the guardian; with it off, the PQ
//! seed alone can never remove it, and a lost guardian freezes the wallet.
//!
//! Any action co-signed by the guardian in between (including `SetGuardian`
//! and `SetEscapeDelay`) cancels the timer. An attacker who holds only the
//! guardian key cannot start or cancel an escape. Every transition is emitted
//! with `sol_log_data` so a watcher can alert the guardian
//! (`packages/sdk/scripts/escape-watch.ts`).

use super::{authorize, check_state, split_auth, Tree};
use crate::{
    emit,
    error::VaultError,
    pda_seeds,
    policy::{self, EscapeStep},
    state::{EscapePolicy, VaultState, NO_GUARDIAN},
    tag, ESCAPE_SEED,
};
use pinocchio::{
    error::ProgramError,
    sysvars::{clock::Clock, Sysvar},
    AccountView, Address, ProgramResult,
};

pub fn process(program_id: &Address, accounts: &[AccountView], data: &[u8]) -> ProgramResult {
    let [state, escape, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    let (auth, args) = split_auth(data)?;
    if !args.is_empty() {
        return Err(VaultError::InvalidInstruction.into());
    }

    let (guardian, escape_after, vault_id) = {
        let mut state_view = *state;
        let mut data = state_view.try_borrow_mut()?;
        check_state(program_id, state, &data)?;
        let st = VaultState(&mut data);
        (st.guardian(), st.escape_ready_at(), st.vault_id())
    };
    let delay = opted_in_delay(program_id, escape, &vault_id, &guardian)?;
    let now = Clock::get()?.unix_timestamp;
    // Checked before the signature, so a premature or disabled call costs no leaf.
    let step = policy::escape_step(guardian != NO_GUARDIAN, delay, escape_after, now)?;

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

/// The escape delay the owner and `guardian` opted into, or `None` if the
/// policy account does not exist or was made with another guardian. A
/// program-owned account at another address is refused outright.
fn opted_in_delay(
    program_id: &Address,
    escape: &AccountView,
    vault_id: &[u8; pq_xmss::VAULT_ID_BYTES],
    guardian: &[u8; 32],
) -> Result<Option<u64>, ProgramError> {
    if !escape.owned_by(program_id) {
        return Ok(None);
    }
    let policy = EscapePolicy::read(&escape.try_borrow()?).ok_or(VaultError::InvalidEscapePolicy)?;
    let seeds = pda_seeds(ESCAPE_SEED, vault_id);
    let bump = [policy.bump];
    let expected = derive_with_bump(&seeds, &bump, program_id)?;
    if escape.address() != &expected {
        return Err(VaultError::InvalidEscapePolicy.into());
    }
    Ok((&policy.guardian == guardian).then_some(policy.delay_secs))
}

#[inline(always)]
fn derive_with_bump(
    seeds: &[&[u8]; 1 + crate::ID_SEEDS],
    bump: &[u8; 1],
    program_id: &Address,
) -> Result<Address, ProgramError> {
    let mut all: [&[u8]; 2 + crate::ID_SEEDS] = [&[]; 2 + crate::ID_SEEDS];
    all[..1 + crate::ID_SEEDS].copy_from_slice(seeds);
    all[1 + crate::ID_SEEDS] = bump;
    Address::create_program_address(&all, program_id).map_err(|_| VaultError::InvalidEscapePolicy.into())
}

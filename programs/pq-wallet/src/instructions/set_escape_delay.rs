//! `SetEscapeDelay { auth, delay_secs: u64 }`: opt into the guardian escape
//! with a per-wallet delay, change the delay, or turn the escape off
//! (protocol v4, closes the "PQ seed plus 7 unnoticed days" gap of v3).
//!
//! Accounts:
//! 0. `[writable]` state PDA
//! 1. `[writable]` escape-policy PDA(["pq-escape", vault_id])
//! 2. `[writable]` wallet PDA (pays the policy account's rent; receives it
//!    back when the escape is turned off)
//! 3. `[]`         system program
//! *. the guardian as signer (required: `authorize` enforces it)
//!
//! Signed body: `delay_secs (u64 le)`.
//!
//! In protocol v3 every hybrid wallet could drop its guardian with the PQ key
//! alone after 7 days. In v4 the escape exists only if the owner and the
//! guardian chose it together: this instruction needs the PQ signature and
//! the guardian's co-signature, and it records the guardian it was made with,
//! so a later `SetGuardian` to another guardian leaves the escape off until
//! the new guardian opts in. `delay_secs` is 0 (off: the policy account is
//! closed) or between 1 day and 365 days. Any running escape timer is
//! cancelled, because the guardian co-signs.

use super::{authorize, check_state, check_wallet, create_owned_pda, split_auth, Tree};
use crate::{
    emit,
    error::VaultError,
    pda_seeds, policy,
    state::{EscapePolicy, ESCAPE_POLICY_LEN, NO_GUARDIAN, OFF_GUARDIAN},
    tag, ESCAPE_SEED,
};
use pinocchio::{error::ProgramError, AccountView, Address, ProgramResult};

pub fn process(program_id: &Address, accounts: &[AccountView], data: &[u8]) -> ProgramResult {
    let [state, escape, wallet, system_program, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    let (auth, args) = split_auth(data)?;
    if args.len() != 8 {
        return Err(VaultError::InvalidInstruction.into());
    }
    let delay_secs = u64::from_le_bytes(args.try_into().unwrap());
    policy::check_escape_delay(delay_secs)?;
    if system_program.address() != &pinocchio_system::ID {
        return Err(VaultError::InvalidProgram.into());
    }

    let guardian = {
        let mut state_view = *state;
        let data = state_view.try_borrow_mut()?;
        check_state(program_id, state, &data)?;
        let mut copy = [0u8; 32];
        copy.copy_from_slice(&data[OFF_GUARDIAN..OFF_GUARDIAN + 32]);
        copy
    };
    if guardian == NO_GUARDIAN {
        return Err(VaultError::NoGuardian.into());
    }

    let body: [&[u8]; 1] = [args];
    let ok = authorize(program_id, accounts, state, tag::SET_ESCAPE_DELAY, &auth, &body, Tree::Current)?;
    check_wallet(wallet, &ok)?;

    let (escape_pda, bump) = Address::find_program_address(&pda_seeds(ESCAPE_SEED, &ok.vault_id), program_id);
    if escape.address() != &escape_pda || !escape.is_writable() {
        return Err(VaultError::InvalidEscapePolicy.into());
    }

    if delay_secs == 0 {
        if escape.owned_by(program_id) {
            let mut escape_view = *escape;
            let mut wallet_view = *wallet;
            let refund = escape_view.lamports();
            wallet_view
                .set_lamports(wallet_view.lamports().checked_add(refund).ok_or(ProgramError::ArithmeticOverflow)?);
            escape_view.set_lamports(0);
            escape_view.close()?;
        }
    } else {
        if !escape.owned_by(program_id) {
            create_owned_pda(program_id, escape, wallet, &ok, ESCAPE_SEED, bump, ESCAPE_POLICY_LEN)?;
        } else if escape.data_len() != ESCAPE_POLICY_LEN {
            return Err(VaultError::InvalidEscapePolicy.into());
        }
        let mut escape_view = *escape;
        let mut edata = escape_view.try_borrow_mut()?;
        EscapePolicy { bump, delay_secs, guardian }.write(&mut edata);
    }

    // A running escape timer was already cleared by `authorize`, because the
    // guardian co-signed this instruction.
    emit(&[b"pq:escape-delay-set", &delay_secs.to_le_bytes(), &guardian]);
    Ok(())
}

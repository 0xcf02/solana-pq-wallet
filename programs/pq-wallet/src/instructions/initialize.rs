//! `Initialize { root: [u8; 16], pub_seed: [u8; 16] }`
//!
//! Accounts:
//! 0. `[signer, writable]` payer (any account, pays rent only)
//! 1. `[writable]`         state PDA(["pq-state", root || pub_seed]) (two id
//!                         seeds in the n = 24 build)
//! 2. `[]`                 system program
//!
//! Initialization needs no PQ signature: the vault id *is* the first root,
//! so whoever initializes a given id can only ever bind it to that root.
//! Front-running an initialization therefore yields the identical state.
//!
//! A guardian (hybrid mode) cannot be set here: an unauthenticated
//! initializer could otherwise front-run the owner with a guardian of its own
//! and freeze the wallet. Hybrid mode is enabled afterwards with the
//! PQ-authorized `SetGuardian`.
//!
//! The state PDA may already hold lamports (anyone can send SOL to any
//! address). Instead of failing with `AccountAlreadyInUse`, which would let a
//! griefer block a vault forever, a pre-funded PDA is topped up, allocated
//! and assigned.

use crate::{
    error::VaultError,
    pda_seeds, signer_seeds,
    state::{self, VaultState, STATE_LEN},
    STATE_SEED, WALLET_SEED,
};
use pinocchio::{
    cpi::Signer,
    error::ProgramError,
    sysvars::{rent::Rent, Sysvar},
    AccountView, Address, ProgramResult,
};
use pinocchio_system::instructions::{Allocate, Assign, CreateAccount, Transfer};
use pq_xmss::{vault_id, Hash, N, VAULT_ID_BYTES};

pub fn process(program_id: &Address, accounts: &[AccountView], args: &[u8]) -> ProgramResult {
    let [payer, state_acc, system_program, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if args.len() != 2 * N {
        return Err(VaultError::InvalidInstruction.into());
    }
    if !payer.is_signer() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    if system_program.address() != &pinocchio_system::ID {
        return Err(VaultError::InvalidProgram.into());
    }
    let root: Hash = args[..N].try_into().unwrap();
    let pub_seed: Hash = args[N..].try_into().unwrap();
    let id = vault_id(&root, &pub_seed);

    if root == [0u8; N] {
        return Err(VaultError::InvalidRotation.into());
    }
    let (state_pda, state_bump) = Address::find_program_address(&pda_seeds(STATE_SEED, &id), program_id);
    if state_acc.address() != &state_pda {
        return Err(VaultError::InvalidPda.into());
    }
    let (_, wallet_bump) = Address::find_program_address(&pda_seeds(WALLET_SEED, &id), program_id);

    if state_acc.owned_by(program_id) {
        return Err(VaultError::AlreadyInitialized.into());
    }

    let bump = [state_bump];
    let seeds = signer_seeds(STATE_SEED, &id, &bump);
    let signer = Signer::from(&seeds);
    let rent = Rent::get()?.try_minimum_balance(STATE_LEN)?;

    if state_acc.lamports() == 0 {
        CreateAccount {
            from: payer,
            to: state_acc,
            lamports: rent,
            space: STATE_LEN as u64,
            owner: program_id,
        }
        .invoke_signed(&[signer])?;
    } else {
        let top_up = rent.saturating_sub(state_acc.lamports());
        if top_up > 0 {
            Transfer { from: payer, to: state_acc, lamports: top_up }.invoke()?;
        }
        Allocate { account: state_acc, space: STATE_LEN as u64 }.invoke_signed(&[signer.clone()])?;
        Assign { account: state_acc, owner: program_id }.invoke_signed(&[signer])?;
    }

    let mut state_view = *state_acc;
    let mut data = state_view.try_borrow_mut()?;
    data[state::OFF_DISC] = state::DISCRIMINATOR;
    data[state::OFF_VERSION] = state::VERSION;
    data[state::OFF_STATE_BUMP] = state_bump;
    data[state::OFF_WALLET_BUMP] = wallet_bump;
    data[state::OFF_VAULT_ID..state::OFF_VAULT_ID + VAULT_ID_BYTES].copy_from_slice(&id);
    let mut st = VaultState(&mut data);
    st.set_epoch(0);
    st.set_spent(0);
    st.set_actions(0);
    st.set_tree(&root, &pub_seed);
    st.set_guardian(&state::NO_GUARDIAN);
    st.set_escape_after(0);
    Ok(())
}

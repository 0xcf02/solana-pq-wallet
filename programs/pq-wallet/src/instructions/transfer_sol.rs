//! `TransferSol { auth, lamports: u64 }`
//!
//! Accounts:
//! 0. `[writable]` state PDA
//! 1. `[writable]` wallet PDA (source of funds)
//! 2. `[writable]` destination
//! 3. `[]`         system program
//! *. optional trailing accounts: the guardian as signer (hybrid mode)
//!
//! Signed body: `destination (32) || lamports (u64 le)`.

use super::{authorize, check_wallet, split_auth, Tree};
use crate::{error::VaultError, signer_seeds, tag, WALLET_SEED};
use pinocchio::{cpi::Signer, error::ProgramError, AccountView, Address, ProgramResult};
use pinocchio_system::instructions::Transfer;

pub fn process(program_id: &Address, accounts: &[AccountView], data: &[u8]) -> ProgramResult {
    let [state, wallet, destination, system_program, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    let (auth, args) = split_auth(data)?;
    if args.len() != 8 {
        return Err(VaultError::InvalidInstruction.into());
    }
    if system_program.address() != &pinocchio_system::ID {
        return Err(VaultError::InvalidProgram.into());
    }
    let lamports = u64::from_le_bytes(args.try_into().unwrap());

    let body: [&[u8]; 2] = [destination.address().as_array(), args];
    let ok = authorize(program_id, accounts, state, tag::TRANSFER_SOL, &auth, &body, Tree::Current)?;
    check_wallet(wallet, &ok)?;

    let bump = [ok.wallet_bump];
    let seeds = signer_seeds(WALLET_SEED, &ok.vault_id, &bump);
    Transfer { from: wallet, to: destination, lamports }.invoke_signed(&[Signer::from(&seeds)])
}

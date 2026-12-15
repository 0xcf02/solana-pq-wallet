//! `TransferToken { auth, amount: u64, decimals: u8 }`
//!
//! Accounts:
//! 0. `[writable]` state PDA
//! 1. `[]`         wallet PDA (token account authority)
//! 2. `[writable]` source token account (owned by the wallet PDA)
//! 3. `[]`         mint
//! 4. `[writable]` destination token account
//! 5. `[]`         token program (SPL Token or Token-2022)
//! *. optional trailing accounts: the guardian as signer (hybrid mode)
//!
//! Signed body:
//! `token_program || source || mint || destination || amount (u64 le) || decimals (u8)`.
//!
//! Uses `TransferChecked`, so the mint and its decimals are enforced by the
//! token program as well as by the signature.

use super::{authorize, check_wallet, split_auth};
use crate::{error::VaultError, tag, WALLET_SEED};
use pinocchio::{
    cpi::{Seed, Signer},
    error::ProgramError,
    AccountView, Address, ProgramResult,
};
use pinocchio_token::{instructions::TransferChecked, TokenInterface, TokenProgram};

pub fn process(program_id: &Address, accounts: &[AccountView], data: &[u8]) -> ProgramResult {
    let [state, wallet, source, mint, destination, token_program, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    let (auth, args) = split_auth(data)?;
    if args.len() != 9 {
        return Err(VaultError::InvalidInstruction.into());
    }
    TokenProgram::verify(token_program.address()).map_err(|_| VaultError::InvalidProgram)?;
    let amount = u64::from_le_bytes(args[..8].try_into().unwrap());
    let decimals = args[8];

    let body: [&[u8]; 5] = [
        token_program.address().as_array(),
        source.address().as_array(),
        mint.address().as_array(),
        destination.address().as_array(),
        args,
    ];
    let ok = authorize(program_id, accounts, state, tag::TRANSFER_TOKEN, &auth, &body)?;
    check_wallet(wallet, &ok)?;

    let bump = [ok.wallet_bump];
    let seeds = [Seed::from(WALLET_SEED), Seed::from(&ok.vault_id), Seed::from(&bump)];
    TransferChecked::<&AccountView>::new(
        source,
        mint,
        destination,
        wallet,
        amount,
        decimals,
    )
    .invoke_signed_with_program(&[Signer::from(&seeds)], token_program.address())
}

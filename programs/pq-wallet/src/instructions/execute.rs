//! `Execute { auth, n: u8, flags: [u8; n], data_len: u16, data: [u8; data_len] }`
//!
//! Arbitrary CPI signed by the wallet PDA, so the vault can act as a
//! post-quantum DeFi treasury, a program upgrade authority, a token mint
//! authority, a DAO executor, and so on.
//!
//! Accounts:
//! 0. `[writable]` state PDA
//! 1. `[]`         wallet PDA (mark writable if the CPI writes to it)
//! 2. `[]`         target program
//! 3.. `n` accounts, in the exact order of the inner instruction
//! *. optional trailing accounts: the guardian as signer (hybrid mode)
//!
//! `flags[i]`: bit 0 = writable, bit 1 = signer. Other bits must be zero.
//!
//! Signed body:
//! `target_program || n || (pubkey_i || flags_i) for each i || data_len (u16 le) || data`
//!
//! Every byte of the inner instruction (program, account list, privileges,
//! data) is covered by the signature, so a relayer cannot swap accounts or
//! escalate privileges.

use super::{authorize, check_wallet, split_auth};
use crate::{error::VaultError, tag, WALLET_SEED};
use core::{mem::MaybeUninit, slice::from_raw_parts};
use pinocchio::{
    cpi::{invoke_signed_with_bounds, Seed, Signer},
    error::ProgramError,
    instruction::{InstructionAccount, InstructionView},
    AccountView, Address, ProgramResult,
};

/// Maximum number of accounts of the inner instruction.
pub const MAX_EXEC_ACCOUNTS: usize = 16;

const FLAG_WRITABLE: u8 = 0b01;
const FLAG_SIGNER: u8 = 0b10;

pub fn process(program_id: &Address, accounts: &[AccountView], data: &[u8]) -> ProgramResult {
    let [state, wallet, target, metas @ ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    let (auth, args) = split_auth(data)?;

    // Parse `n || flags || data_len || data` and require an exact fit.
    let (&n, rest) = args.split_first().ok_or(VaultError::InvalidInstruction)?;
    let n = n as usize;
    if n > MAX_EXEC_ACCOUNTS {
        return Err(VaultError::TooManyAccounts.into());
    }
    if metas.len() < n || rest.len() < n + 2 {
        return Err(VaultError::InvalidInstruction.into());
    }
    let (flags, rest) = rest.split_at(n);
    let (len_bytes, cpi_data) = rest.split_at(2);
    if cpi_data.len() != u16::from_le_bytes([len_bytes[0], len_bytes[1]]) as usize {
        return Err(VaultError::InvalidInstruction.into());
    }
    if flags.iter().any(|f| f & !(FLAG_WRITABLE | FLAG_SIGNER) != 0) {
        return Err(VaultError::InvalidAccountFlags.into());
    }
    if target.address() == program_id {
        return Err(VaultError::SelfCpiForbidden.into());
    }
    let metas = &metas[..n];

    // Signed body.
    let mut body: [&[u8]; 4 + 2 * MAX_EXEC_ACCOUNTS] = [&[]; 4 + 2 * MAX_EXEC_ACCOUNTS];
    body[0] = target.address().as_array();
    body[1] = &args[..1];
    let mut k = 2;
    for i in 0..n {
        body[k] = metas[i].address().as_array();
        body[k + 1] = &flags[i..i + 1];
        k += 2;
    }
    body[k] = len_bytes;
    body[k + 1] = cpi_data;
    k += 2;

    let ok = authorize(program_id, accounts, state, tag::EXECUTE, &auth, &body[..k])?;
    check_wallet(wallet, &ok)?;

    let mut ix_accounts =
        [const { MaybeUninit::<InstructionAccount>::uninit() }; MAX_EXEC_ACCOUNTS];
    for i in 0..n {
        ix_accounts[i].write(InstructionAccount::new(
            metas[i].address(),
            flags[i] & FLAG_WRITABLE != 0,
            flags[i] & FLAG_SIGNER != 0,
        ));
    }
    let ix = InstructionView {
        program_id: target.address(),
        data: cpi_data,
        // SAFETY: the first `n` entries were initialized above.
        accounts: unsafe { from_raw_parts(ix_accounts.as_ptr() as *const InstructionAccount, n) },
    };

    let bump = [ok.wallet_bump];
    let seeds = [Seed::from(WALLET_SEED), Seed::from(&ok.vault_id), Seed::from(&bump)];
    invoke_signed_with_bounds::<MAX_EXEC_ACCOUNTS, AccountView>(&ix, metas, &[Signer::from(&seeds)])
}

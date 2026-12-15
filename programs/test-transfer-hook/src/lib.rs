//! # test-transfer-hook
//!
//! A test-only Token-2022 transfer hook (never deployed). Its `Execute`
//! handler requires one extra account, owned by this program and writable,
//! and increments the little-endian `u64` counter it holds. A transfer that
//! reaches the hook therefore proves that the PQ wallet's `TransferToken`
//! forwarded the hook accounts with the writability the owner signed.
//!
//! Accounts of `Execute` (transfer-hook interface): source, mint,
//! destination, owner, validation account, then the extra accounts the
//! validation account lists (here: the counter).

#![cfg_attr(target_os = "solana", no_std)]

use pinocchio::{error::ProgramError, AccountView, Address, ProgramResult};

#[cfg(not(feature = "no-entrypoint"))]
mod entrypoint {
    use pinocchio::{no_allocator, nostd_panic_handler, program_entrypoint};

    program_entrypoint!(crate::process_instruction);
    no_allocator!();
    nostd_panic_handler!();
}

/// `sha256("spl-transfer-hook-interface:execute")[..8]`.
pub const EXECUTE_DISCRIMINATOR: [u8; 8] = [105, 37, 101, 197, 75, 251, 102, 26];

pub fn process_instruction(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    if data.len() < 16 || data[..8] != EXECUTE_DISCRIMINATOR {
        return Err(ProgramError::InvalidInstructionData);
    }
    let [_source, _mint, _destination, _owner, _validation, counter, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if !counter.owned_by(program_id) || !counter.is_writable() {
        return Err(ProgramError::InvalidAccountData);
    }
    let mut d = counter.try_borrow_mut()?;
    if d.len() < 8 {
        return Err(ProgramError::InvalidAccountData);
    }
    let n = u64::from_le_bytes(d[..8].try_into().unwrap()).wrapping_add(1);
    d[..8].copy_from_slice(&n.to_le_bytes());
    Ok(())
}

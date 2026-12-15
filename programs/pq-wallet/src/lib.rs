//! # Solana PQ Wallet
//!
//! A persistent post-quantum smart wallet. Funds live in a system-owned
//! "wallet" PDA whose address never changes. Every outgoing action (SOL
//! transfer, SPL token transfer, arbitrary CPI, key rotation) must carry a
//! Merkle-Winternitz (WOTS+ / XMSS-style) signature that the program verifies
//! with the `sol_sha256` syscall. No Ed25519 key has any authority over the
//! vault: the transaction fee payer can be any account, including a relayer.
//!
//! Accounts:
//! * `state`  = PDA(["pq-state",  vault_id]), program-owned, 128 bytes.
//! * `wallet` = PDA(["pq-wallet", vault_id]), system-owned, holds SOL, owns
//!   token accounts and signs every CPI.
//!
//! `vault_id = root_0 || pub_seed_0` (the first tree). After a rotation the
//! tree changes but `vault_id`, and therefore both addresses, stay the same.
//!
//! Instruction tags:
//! * `0` Initialize      (no PQ signature: binds the vault to its first root)
//! * `1` TransferSol     (PQ-authorized)
//! * `2` TransferToken   (PQ-authorized, SPL Token and Token-2022)
//! * `3` Execute         (PQ-authorized arbitrary CPI signed by the wallet)
//! * `4` RotateRoot      (PQ-authorized move to a fresh 64-leaf tree)
//! * `5` SetGuardian     (PQ-authorized enable / change / disable hybrid mode)

#![no_std]

pub mod error;
pub mod instructions;
pub mod state;

use pinocchio::{error::ProgramError, AccountView, Address, ProgramResult};

#[cfg(not(feature = "no-entrypoint"))]
mod entrypoint {
    use pinocchio::{no_allocator, nostd_panic_handler, program_entrypoint};

    program_entrypoint!(crate::process_instruction);
    no_allocator!();
    nostd_panic_handler!();
}

/// Seed prefix of the program-owned state PDA.
pub const STATE_SEED: &[u8] = b"pq-state";
/// Seed prefix of the system-owned wallet PDA (the persistent address).
pub const WALLET_SEED: &[u8] = b"pq-wallet";

pub mod tag {
    pub const INITIALIZE: u8 = 0;
    pub const TRANSFER_SOL: u8 = 1;
    pub const TRANSFER_TOKEN: u8 = 2;
    pub const EXECUTE: u8 = 3;
    pub const ROTATE_ROOT: u8 = 4;
    pub const SET_GUARDIAN: u8 = 5;
}

#[inline(never)]
pub fn process_instruction(
    program_id: &Address,
    accounts: &mut [AccountView],
    data: &[u8],
) -> ProgramResult {
    let accounts: &[AccountView] = accounts;
    let (tag, rest) = data.split_first().ok_or(ProgramError::InvalidInstructionData)?;
    match *tag {
        tag::INITIALIZE => instructions::initialize::process(program_id, accounts, rest),
        tag::TRANSFER_SOL => instructions::transfer_sol::process(program_id, accounts, rest),
        tag::TRANSFER_TOKEN => instructions::transfer_token::process(program_id, accounts, rest),
        tag::EXECUTE => instructions::execute::process(program_id, accounts, rest),
        tag::ROTATE_ROOT => instructions::rotate_root::process(program_id, accounts, rest),
        tag::SET_GUARDIAN => instructions::set_guardian::process(program_id, accounts, rest),
        _ => Err(ProgramError::InvalidInstructionData),
    }
}

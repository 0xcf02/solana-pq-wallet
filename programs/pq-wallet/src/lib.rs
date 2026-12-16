//! # Solana PQ Wallet (protocol v4)
//!
//! A persistent post-quantum smart wallet. Funds live in a system-owned
//! "wallet" PDA whose address never changes. Every outgoing action (SOL
//! transfer, SPL token transfer, arbitrary CPI, key management) must carry a
//! Merkle-Winternitz (WOTS+ / XMSS-style) signature that the program verifies
//! with the `sol_sha256` syscall. No Ed25519 key has any authority over the
//! vault: the transaction fee payer can be any account, including a relayer.
//!
//! Accounts:
//! * `state`   = PDA(["pq-state",   vault_id]), program-owned (128 B at n = 16).
//! * `wallet`  = PDA(["pq-wallet",  vault_id]), system-owned, holds SOL, owns
//!   token accounts and signs every CPI.
//! * `pending` = PDA(["pq-pending", vault_id]), program-owned, exists only
//!   between `RotateRoot` and `ConfirmRotation`.
//! * `escape`  = PDA(["pq-escape",  vault_id]), program-owned, exists only
//!   while the owner and the guardian have opted into `GuardianEscape`.
//!
//! `vault_id = root_0 || pub_seed_0` (the first tree). After a rotation the
//! tree changes but `vault_id`, and therefore every address, stays the same.
//! With n = 24 the 48-byte id is passed as two 24-byte seeds, because a PDA
//! seed is at most 32 bytes.
//!
//! Instruction tags:
//! * `0` Initialize       (no PQ signature: binds the vault to its first root)
//! * `1` TransferSol      (PQ-authorized)
//! * `2` TransferToken    (PQ-authorized, SPL Token and Token-2022, transfer hooks)
//! * `3` Execute          (PQ-authorized arbitrary CPI signed by the wallet)
//! * `4` RotateRoot       (PQ-authorized: stage the next tree)
//! * `5` SetGuardian      (PQ-authorized enable / change / disable hybrid mode)
//! * `6` RevokeLeaves     (PQ-authorized: burn leaves whose signatures leaked)
//! * `7` ConfirmRotation  (signed by a leaf of the staged tree: proof of possession)
//! * `8` GuardianEscape   (PQ-only, timelocked removal of a lost guardian;
//!                         opt-in since v4)
//! * `9` SetEscapeDelay   (PQ-authorized and guardian co-signed: opt into the
//!                         escape with a per-wallet delay, change it, or turn
//!                         it off; protocol v4)

// `no_std` on chain. Host builds (property tests, fuzzing) use std so the
// crate links without a panic handler; use them with `--features no-entrypoint`.
#![cfg_attr(target_os = "solana", no_std)]
// Style-only lints. Rewriting the flagged doc lists or `&[signer.clone()]`
// would not change behavior but would change the audited ELF hash.
#![allow(clippy::doc_lazy_continuation, clippy::doc_overindented_list_items, clippy::cloned_ref_to_slice_refs)]

pub mod error;
pub mod instructions;
pub mod policy;
pub mod state;

use pinocchio::{cpi::Seed, error::ProgramError, AccountView, Address, ProgramResult};
use pq_xmss::VAULT_ID_BYTES;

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
/// Seed prefix of the program-owned pending-rotation PDA.
pub const PENDING_SEED: &[u8] = b"pq-pending";
/// Seed prefix of the program-owned escape-policy PDA (protocol v4).
pub const ESCAPE_SEED: &[u8] = b"pq-escape";

pub mod tag {
    pub const INITIALIZE: u8 = 0;
    pub const TRANSFER_SOL: u8 = 1;
    pub const TRANSFER_TOKEN: u8 = 2;
    pub const EXECUTE: u8 = 3;
    pub const ROTATE_ROOT: u8 = 4;
    pub const SET_GUARDIAN: u8 = 5;
    pub const REVOKE_LEAVES: u8 = 6;
    pub const CONFIRM_ROTATION: u8 = 7;
    pub const GUARDIAN_ESCAPE: u8 = 8;
    pub const SET_ESCAPE_DELAY: u8 = 9;
}

/// Number of PDA seeds a vault id occupies.
#[cfg(not(feature = "n24"))]
pub const ID_SEEDS: usize = 1;
#[cfg(feature = "n24")]
pub const ID_SEEDS: usize = 2;

/// The vault id as PDA seeds (one 32-byte seed, or two 24-byte seeds).
#[inline(always)]
pub fn id_seeds(id: &[u8; VAULT_ID_BYTES]) -> [&[u8]; ID_SEEDS] {
    #[cfg(not(feature = "n24"))]
    {
        [id.as_slice()]
    }
    #[cfg(feature = "n24")]
    {
        let (a, b) = id.split_at(pq_xmss::N);
        [a, b]
    }
}

/// `[prefix, id seeds..., bump]` for `invoke_signed`.
#[inline(always)]
pub fn signer_seeds<'a>(prefix: &'a [u8], id: &'a [u8; VAULT_ID_BYTES], bump: &'a [u8; 1]) -> [Seed<'a>; 2 + ID_SEEDS] {
    let s = id_seeds(id);
    #[cfg(not(feature = "n24"))]
    {
        [Seed::from(prefix), Seed::from(s[0]), Seed::from(bump)]
    }
    #[cfg(feature = "n24")]
    {
        [Seed::from(prefix), Seed::from(s[0]), Seed::from(s[1]), Seed::from(bump)]
    }
}

/// `[prefix, id seeds...]` for address derivation.
#[inline(always)]
pub fn pda_seeds<'a>(prefix: &'a [u8], id: &'a [u8; VAULT_ID_BYTES]) -> [&'a [u8]; 1 + ID_SEEDS] {
    let s = id_seeds(id);
    #[cfg(not(feature = "n24"))]
    {
        [prefix, s[0]]
    }
    #[cfg(feature = "n24")]
    {
        [prefix, s[0], s[1]]
    }
}

/// Emit a structured event with `sol_log_data` (SR-47) so indexers and
/// monitors can follow key-management transitions.
#[inline(always)]
pub fn emit(fields: &[&[u8]]) {
    #[cfg(target_os = "solana")]
    // SAFETY: `&[&[u8]]` has the (ptr, len) slice layout the syscall reads.
    unsafe {
        solana_define_syscall::definitions::sol_log_data(fields.as_ptr() as *const u8, fields.len() as u64);
    }
    #[cfg(not(target_os = "solana"))]
    let _ = fields;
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
        tag::REVOKE_LEAVES => instructions::revoke_leaves::process(program_id, accounts, rest),
        tag::CONFIRM_ROTATION => instructions::confirm_rotation::process(program_id, accounts, rest),
        tag::GUARDIAN_ESCAPE => instructions::guardian_escape::process(program_id, accounts, rest),
        tag::SET_ESCAPE_DELAY => instructions::set_escape_delay::process(program_id, accounts, rest),
        _ => Err(ProgramError::InvalidInstructionData),
    }
}

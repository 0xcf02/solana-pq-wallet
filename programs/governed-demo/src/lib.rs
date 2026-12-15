//! # governed-demo
//!
//! A deliberately tiny program used to demonstrate post-quantum program
//! governance: its `BPFLoaderUpgradeable` upgrade authority is a Solana PQ
//! Wallet PDA, so it can only be upgraded (or have its authority moved) by
//! a Merkle-Winternitz signature verified on chain.
//!
//! Every invocation logs its release, so an upgrade is visible in the logs
//! of the very next call. Build v1 with `cargo build-sbf`, v2 with
//! `cargo build-sbf --features v2`.

#![no_std]

use pinocchio::{AccountView, Address, ProgramResult};

#[cfg(not(feature = "no-entrypoint"))]
mod entrypoint {
    use pinocchio::{no_allocator, nostd_panic_handler, program_entrypoint};

    program_entrypoint!(crate::process_instruction);
    no_allocator!();
    nostd_panic_handler!();
}

#[cfg(not(feature = "v2"))]
pub const RELEASE: &str = "governed-demo v1: upgrade authority is a post-quantum wallet";
#[cfg(feature = "v2")]
pub const RELEASE: &str = "governed-demo v2: upgraded by a Merkle-Winternitz signature";

#[inline(always)]
fn log(msg: &str) {
    #[cfg(target_os = "solana")]
    // SAFETY: pointer and length describe a valid UTF-8 string.
    unsafe {
        solana_define_syscall::definitions::sol_log_(msg.as_ptr(), msg.len() as u64);
    }
    #[cfg(not(target_os = "solana"))]
    let _ = msg;
}

pub fn process_instruction(_program_id: &Address, _accounts: &mut [AccountView], _data: &[u8]) -> ProgramResult {
    log(RELEASE);
    Ok(())
}

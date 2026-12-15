//! # lms-bench
//!
//! Benchmark-only program for the HSM feasibility study
//! (`docs/LMS_HSS_FEASIBILITY.md`). Never deployed.
//!
//! Instruction data: `u16le(pk_len) || hss_public_key || u16le(msg_len) ||
//! message || hss_signature`. Succeeds iff the signature verifies; error 1
//! = malformed, 2 = unsupported parameter set, 3 = invalid signature.

#![cfg_attr(target_os = "solana", no_std)]

use lms_verify::{hss_verify, LmsError};
use pinocchio::{error::ProgramError, AccountView, Address, ProgramResult};

#[cfg(not(feature = "no-entrypoint"))]
mod entrypoint {
    use pinocchio::{no_allocator, nostd_panic_handler, program_entrypoint};

    program_entrypoint!(crate::process_instruction);
    no_allocator!();
    nostd_panic_handler!();
}

fn take(data: &[u8]) -> Result<(&[u8], &[u8]), ProgramError> {
    if data.len() < 2 {
        return Err(ProgramError::InvalidInstructionData);
    }
    let len = u16::from_le_bytes([data[0], data[1]]) as usize;
    let rest = &data[2..];
    if rest.len() < len {
        return Err(ProgramError::InvalidInstructionData);
    }
    Ok(rest.split_at(len))
}

pub fn process_instruction(_program_id: &Address, _accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    let (pk, rest) = take(data)?;
    let (msg, sig) = take(rest)?;
    hss_verify(pk, msg, sig).map_err(|e| {
        ProgramError::Custom(match e {
            LmsError::Malformed => 1,
            LmsError::Unsupported => 2,
            LmsError::Invalid => 3,
        })
    })
}

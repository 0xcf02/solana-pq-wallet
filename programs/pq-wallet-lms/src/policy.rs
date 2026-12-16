//! Pure rules of the HSS/LMS build, with no account access, so property tests
//! exercise exactly what runs on chain.
//!
//! * L1. An index is accepted only if `index >= next_index`; afterwards
//!   `next_index = index + 1`. So `next_index` only grows, an accepted index
//!   is never accepted again, and accepting `k` refuses every index below `k`.
//! * L2. Every action carries a nonzero expiry at most
//!   `MAX_EXPIRY_HORIZON_SLOTS` ahead of the slot it lands in.
//! * L3. Only HSS public keys of 1 to 8 levels whose top level is a supported
//!   LMS type, with the exact length of that type, are stored.

use crate::LmsWalletError;
/// Longest validity window, in slots: the main program's value.
pub const MAX_EXPIRY_HORIZON_SLOTS: u64 = 1_512_000;

/// L1: the next `next_index` after accepting `index`.
#[inline(always)]
pub fn advance(next_index: u64, index: u64) -> Result<u64, LmsWalletError> {
    if index < next_index {
        return Err(LmsWalletError::IndexReused);
    }
    index.checked_add(1).ok_or(LmsWalletError::IndexExhausted)
}

/// L2.
#[inline(always)]
pub fn check_expiry(expiry: u64, now: u64) -> Result<(), LmsWalletError> {
    if expiry == 0 {
        return Err(LmsWalletError::ExpiryRequired);
    }
    if now > expiry {
        return Err(LmsWalletError::SignatureExpired);
    }
    if expiry - now > MAX_EXPIRY_HORIZON_SLOTS {
        return Err(LmsWalletError::ExpiryTooFar);
    }
    Ok(())
}

/// L3: `u32str(L) || type || otstype || I || T`.
pub fn check_public_key(pk: &[u8]) -> Result<(), LmsWalletError> {
    if pk.len() < 12 || pk.len() > crate::state::MAX_PUBLIC_KEY {
        return Err(LmsWalletError::InvalidPublicKey);
    }
    let levels = u32::from_be_bytes(pk[0..4].try_into().unwrap());
    if levels == 0 || levels > lms_verify::MAX_LEVELS {
        return Err(LmsWalletError::InvalidPublicKey);
    }
    let lms = lms_verify::LmsParams::from_id(u32::from_be_bytes(pk[4..8].try_into().unwrap()))
        .ok_or(LmsWalletError::InvalidPublicKey)?;
    let ots = lms_verify::OtsParams::from_id(u32::from_be_bytes(pk[8..12].try_into().unwrap()))
        .ok_or(LmsWalletError::InvalidPublicKey)?;
    if ots.n != lms.m || pk.len() != 4 + lms.pub_len() {
        return Err(LmsWalletError::InvalidPublicKey);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn index_rules() {
        assert_eq!(advance(0, 0), Ok(1));
        assert_eq!(advance(5, 4), Err(LmsWalletError::IndexReused));
        assert_eq!(advance(5, 9), Ok(10));
        assert_eq!(advance(0, u64::MAX), Err(LmsWalletError::IndexExhausted));
    }
}

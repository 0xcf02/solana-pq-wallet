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

    /// Exact boundaries, which random property tests almost never hit
    /// (cargo-mutants found > / >= swaps surviving).
    #[test]
    fn expiry_boundaries() {
        assert_eq!(check_expiry(100, 100), Ok(()), "the expiry slot itself is valid");
        assert_eq!(check_expiry(100, 101), Err(LmsWalletError::SignatureExpired));
        assert_eq!(check_expiry(100 + MAX_EXPIRY_HORIZON_SLOTS, 100), Ok(()), "exactly at the horizon");
        assert_eq!(check_expiry(101 + MAX_EXPIRY_HORIZON_SLOTS, 100), Err(LmsWalletError::ExpiryTooFar));
        assert_eq!(check_expiry(0, 0), Err(LmsWalletError::ExpiryRequired));
    }

    fn key(levels: u32, lms: u32, ots: u32, len: usize) -> Vec<u8> {
        let mut k = vec![0u8; len.max(12)];
        k[0..4].copy_from_slice(&levels.to_be_bytes());
        k[4..8].copy_from_slice(&lms.to_be_bytes());
        k[8..12].copy_from_slice(&ots.to_be_bytes());
        k.truncate(len);
        k
    }

    #[test]
    fn public_key_boundaries() {
        // M24 (LMS 0x0B, OTS 7): 4 + 48 bytes. M32 (LMS 5, OTS 3): 4 + 56 = 60, the maximum.
        assert_eq!(check_public_key(&key(1, 0x0b, 7, 52)), Ok(()));
        assert_eq!(check_public_key(&key(1, 5, 3, 60)), Ok(()));
        assert_eq!(check_public_key(&key(8, 0x0b, 7, 52)), Ok(()), "eight levels");
        for (k, why) in [
            (key(1, 0x0b, 7, 51), "one byte short"),
            (key(1, 0x0b, 7, 53), "one byte long"),
            (key(1, 5, 3, 61), "above the maximum"),
            (key(1, 0x0b, 7, 11), "shorter than the type codes"),
            (key(0, 0x0b, 7, 52), "zero levels"),
            (key(9, 0x0b, 7, 52), "nine levels"),
            (key(1, 0x0b, 3, 52), "M24 tree with an N32 one-time key"),
            (key(1, 5, 7, 60), "M32 tree with an N24 one-time key"),
            (key(1, 1, 7, 52), "unknown LMS type"),
            (key(1, 0x0b, 1, 52), "unknown OTS type"),
        ] {
            assert_eq!(check_public_key(&k), Err(LmsWalletError::InvalidPublicKey), "{why}");
        }
        assert_eq!(check_public_key(&key(1, 0x0b, 7, 12)), Err(LmsWalletError::InvalidPublicKey), "12 bytes");
    }
}

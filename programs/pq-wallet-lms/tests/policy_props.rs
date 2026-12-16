//! Property tests of the HSS/LMS build's pure rules (`src/policy.rs`):
//! cargo test -p pq-wallet-lms --features no-entrypoint --release

use pq_wallet_lms::{
    policy::{self, MAX_EXPIRY_HORIZON_SLOTS},
    LmsWalletError,
};
use proptest::prelude::*;

proptest! {
    #![proptest_config(ProptestConfig::with_cases(4096))]

    /// L1: over any sequence of submitted indices, `next_index` only grows,
    /// an index is accepted at most once, and every accepted index is larger
    /// than every index accepted before it.
    #[test]
    fn accepted_indices_strictly_increase(indices in proptest::collection::vec(0u64..64, 1..200)) {
        let mut next = 0u64;
        let mut accepted: Vec<u64> = Vec::new();
        for idx in indices {
            match policy::advance(next, idx) {
                Ok(n) => {
                    prop_assert!(n > next && n == idx + 1);
                    prop_assert!(accepted.iter().all(|&a| a < idx), "an index at or below an accepted one was accepted");
                    accepted.push(idx);
                    next = n;
                }
                Err(e) => {
                    prop_assert_eq!(e, LmsWalletError::IndexReused);
                    prop_assert!(idx < next);
                }
            }
        }
    }

    /// L2: expiry is mandatory and bounded by the horizon.
    #[test]
    fn expiry_rules(expiry in any::<u64>(), now in 0u64..u64::MAX / 2) {
        let res = policy::check_expiry(expiry, now);
        if expiry == 0 {
            prop_assert_eq!(res, Err(LmsWalletError::ExpiryRequired));
        } else if now > expiry {
            prop_assert_eq!(res, Err(LmsWalletError::SignatureExpired));
        } else if expiry - now > MAX_EXPIRY_HORIZON_SLOTS {
            prop_assert_eq!(res, Err(LmsWalletError::ExpiryTooFar));
        } else {
            prop_assert_eq!(res, Ok(()));
        }
    }

    /// L3: arbitrary bytes never pass as a public key unless they have the
    /// exact HSS layout of a supported parameter set.
    #[test]
    fn public_key_check_is_total(pk in proptest::collection::vec(any::<u8>(), 0..80)) {
        if policy::check_public_key(&pk).is_ok() {
            let levels = u32::from_be_bytes(pk[0..4].try_into().unwrap());
            prop_assert!((1..=8).contains(&levels));
            let lms = lms_verify::LmsParams::from_id(u32::from_be_bytes(pk[4..8].try_into().unwrap())).unwrap();
            prop_assert_eq!(pk.len(), 4 + lms.pub_len());
        }
    }
}

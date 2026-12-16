//! Untrusted instruction data through every pure parser and policy rule the
//! program runs before touching accounts. Must never panic; accepted inputs
//! must satisfy the exact-fit and invariant checks below.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pq_wallet::{
    instructions::{execute, split_auth, transfer_token, AUTH_HEADER_LEN},
    policy,
};

fuzz_target!(|data: &[u8]| {
    let Some((&selector, rest)) = data.split_first() else { return };

    match split_auth(rest) {
        Ok((h, args)) => {
            assert!(rest.len() >= AUTH_HEADER_LEN);
            assert_eq!(args.len(), rest.len() - AUTH_HEADER_LEN);
            let _ = h.leaf;
        }
        Err(_) => assert!(rest.len() < AUTH_HEADER_LEN),
    }
    if let Ok(a) = execute::parse_args(rest) {
        assert!(a.flags.len() <= execute::MAX_EXEC_ACCOUNTS);
        assert_eq!(1 + a.flags.len() + 2 + a.cpi_data.len(), rest.len());
    }
    if let Ok(a) = transfer_token::parse_args(rest) {
        assert!(a.hook_flags.len() <= transfer_token::MAX_HOOK_ACCOUNTS);
    }

    if rest.len() >= 44 {
        let tag = selector % 10;
        let leaf = u32::from_le_bytes(rest[0..4].try_into().unwrap());
        let expiry = u64::from_le_bytes(rest[4..12].try_into().unwrap());
        let now = u64::from_le_bytes(rest[12..20].try_into().unwrap());
        let spent = u64::from_le_bytes(rest[20..28].try_into().unwrap());
        let mask = u64::from_le_bytes(rest[28..36].try_into().unwrap());
        let _ = policy::check_expiry(tag, leaf, expiry, || now);
        if policy::check_leaf(tag, leaf).is_ok() && policy::check_unspent(spent, leaf).is_ok() {
            let after = policy::spend(spent, leaf);
            assert_eq!(after & spent, spent);
            assert!(policy::check_unspent(after, leaf).is_err());
        }
        if policy::check_revocation(mask).is_ok() && leaf < 63 {
            assert_eq!(policy::revoke(spent, leaf, mask) & policy::ROTATION_BIT, spent & policy::ROTATION_BIT);
        }
        let delay = u64::from_le_bytes(rest[36..44].try_into().unwrap());
        let opted_in = (selector & 2 == 0).then_some(delay);
        let clock = now as i64;
        match policy::escape_step(selector & 1 == 0, opted_in, expiry, clock) {
            // I6: no escape without a guardian and a valid opt-in.
            Ok(policy::EscapeStep::Start { ready_at }) => {
                assert!(policy::check_escape_delay(delay).is_ok() && delay != 0);
                assert_eq!(ready_at, clock as u64 + delay);
            }
            Ok(policy::EscapeStep::Complete) => {
                assert!(opted_in.is_some() && clock >= 0 && clock as u64 >= expiry && expiry != 0);
            }
            Err(_) => {}
        }
        // I5: only ConfirmRotation, RevokeLeaves and a leaf-63 RotateRoot omit
        // the expiry; I7: a leaf-63 stage replaces a pending rotation only last.
        if policy::check_expiry(tag, leaf, 0, || now).is_ok() {
            assert!(
                tag == pq_wallet::tag::CONFIRM_ROTATION
                    || tag == pq_wallet::tag::REVOKE_LEAVES
                    || (tag == pq_wallet::tag::ROTATE_ROOT && leaf == policy::ROTATION_LEAF)
            );
        }
        if leaf == policy::ROTATION_LEAF && policy::may_replace_pending(leaf, policy::spend(spent, leaf)) {
            assert_eq!(policy::spend(spent, leaf), u64::MAX);
        }
    }
});

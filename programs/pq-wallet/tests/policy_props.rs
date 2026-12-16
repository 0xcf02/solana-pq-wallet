//! Property tests of the on-chain authorization policy and the untrusted
//! parsers (SR-24). They run the exact functions the program calls
//! (`pq_wallet::policy`, `split_auth`, the `Execute` and `TransferToken`
//! argument parsers) on the host:
//!
//! cargo test -p pq-wallet --features no-entrypoint --release
//!
//! Invariants I1-I6 are stated in `programs/pq-wallet/src/policy.rs`.

use pq_wallet::{
    error::VaultError,
    instructions::{execute, split_auth, transfer_token, AUTH_HEADER_LEN},
    policy::{
        self, EscapeStep, MAX_ESCAPE_DELAY_SECS, MAX_EXPIRY_HORIZON_SLOTS, MIN_ESCAPE_DELAY_SECS, ROTATION_BIT,
        ROTATION_LEAF,
    },
    tag,
};
use proptest::prelude::*;

const TAGS: [u8; 9] = [
    tag::TRANSFER_SOL,
    tag::TRANSFER_TOKEN,
    tag::EXECUTE,
    tag::ROTATE_ROOT,
    tag::SET_GUARDIAN,
    tag::REVOKE_LEAVES,
    tag::CONFIRM_ROTATION,
    tag::GUARDIAN_ESCAPE,
    tag::SET_ESCAPE_DELAY,
];

/// One step of the bitmask model: what the program does to `spent` when an
/// action with `tag` signed by `leaf` lands, or `None` if it is rejected.
fn step(spent: u64, action_tag: u8, leaf: u32, mask: u64) -> Option<u64> {
    policy::check_leaf(action_tag, leaf).ok()?;
    if action_tag == tag::CONFIRM_ROTATION {
        // Checked against the fresh staged tree, not `spent`.
        return Some(policy::confirmed_bitmask(leaf));
    }
    policy::check_unspent(spent, leaf).ok()?;
    if action_tag == tag::REVOKE_LEAVES {
        policy::check_revocation(mask).ok()?;
        return Some(policy::revoke(spent, leaf, mask));
    }
    Some(policy::spend(spent, leaf))
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(4096))]

    /// I1 and I2 within one tree: bits only go 0 -> 1, a landed leaf is set,
    /// and a set leaf never authorizes again.
    #[test]
    fn bits_are_monotone_and_never_reused(
        actions in proptest::collection::vec((0usize..TAGS.len(), 0u32..70, any::<u64>()), 1..200),
    ) {
        let mut spent = 0u64;
        for (t, leaf, mask) in actions {
            let action_tag = TAGS[t];
            if action_tag == tag::CONFIRM_ROTATION {
                continue; // a rotation starts a new tree: covered below
            }
            let before = spent;
            if let Some(after) = step(spent, action_tag, leaf, mask) {
                prop_assert_eq!(after & before, before, "I1: a bit was cleared");
                prop_assert!(after & (1u64 << leaf) != 0, "landed leaf not burned");
                prop_assert!(before & (1u64 << leaf) == 0, "I2: spent leaf authorized");
                spent = after;
            } else {
                prop_assert_eq!(spent, before);
            }
            // I2: every set bit is now refused for every tag that checks it.
            for l in 0..64u32 {
                if spent & (1u64 << l) != 0 {
                    prop_assert_eq!(policy::check_unspent(spent, l), Err(VaultError::LeafAlreadySpent));
                }
            }
        }
    }

    /// I3: leaf 63 is spent only by RotateRoot, revocation never sets it, so
    /// some path to a successor tree always remains until RotateRoot runs.
    #[test]
    fn rotation_leaf_is_always_reachable(
        actions in proptest::collection::vec((0usize..TAGS.len(), 0u32..64, any::<u64>()), 1..300),
    ) {
        let mut spent = 0u64;
        for (t, leaf, mask) in actions {
            let action_tag = TAGS[t];
            if action_tag == tag::CONFIRM_ROTATION || action_tag == tag::ROTATE_ROOT {
                continue;
            }
            if let Some(after) = step(spent, action_tag, leaf, mask) {
                spent = after;
            }
            prop_assert_eq!(spent & ROTATION_BIT, 0, "I3: only RotateRoot may spend leaf 63");
            prop_assert!(step(spent, tag::ROTATE_ROOT, ROTATION_LEAF, 0).is_some(), "rotation unreachable");
        }
        for t in TAGS {
            if t != tag::ROTATE_ROOT {
                prop_assert_eq!(policy::check_leaf(t, ROTATION_LEAF), Err(VaultError::ReservedLeaf));
            }
        }
    }

    /// I4: ConfirmRotation is the only reset; the new bitmask holds exactly
    /// the confirming leaf, which can never be leaf 63.
    #[test]
    fn rotation_is_the_only_reset(spent in any::<u64>(), leaf in 0u32..64) {
        for t in TAGS {
            if t == tag::CONFIRM_ROTATION {
                continue;
            }
            if let Some(after) = step(spent, t, leaf, 1) {
                prop_assert_eq!(after & spent, spent, "only ConfirmRotation clears bits");
            }
        }
        match step(spent, tag::CONFIRM_ROTATION, leaf, 0) {
            Some(after) => {
                prop_assert!(leaf != ROTATION_LEAF);
                prop_assert_eq!(after, 1u64 << leaf);
            }
            None => prop_assert_eq!(leaf, ROTATION_LEAF),
        }
    }

    /// I5: expiry is mandatory except for ConfirmRotation, RevokeLeaves and a
    /// leaf-63 RotateRoot (any other RotateRoot needs one since v4), and
    /// bounded by the horizon.
    #[test]
    fn expiry_rules(t in 0usize..TAGS.len(), leaf in 0u32..64, expiry in any::<u64>(), now in 0u64..u64::MAX / 2) {
        let action_tag = TAGS[t];
        let res = policy::check_expiry(action_tag, leaf, expiry, || now);
        if expiry == 0 {
            prop_assert_eq!(res.is_ok(), policy::allows_no_expiry(action_tag, leaf));
            prop_assert_eq!(
                res.is_ok(),
                action_tag == tag::CONFIRM_ROTATION
                    || action_tag == tag::REVOKE_LEAVES
                    || (action_tag == tag::ROTATE_ROOT && leaf == ROTATION_LEAF),
                "only confirmation, revocation and a leaf-63 stage may omit the expiry"
            );
        } else if now > expiry {
            prop_assert_eq!(res, Err(VaultError::SignatureExpired));
        } else if expiry - now > MAX_EXPIRY_HORIZON_SLOTS {
            prop_assert_eq!(res, Err(VaultError::ExpiryTooFar));
        } else {
            prop_assert_eq!(res, Ok(()));
        }
    }

    /// I6: the escape completes only after the wallet's full opted-in delay
    /// from its start, and never without an opt-in.
    #[test]
    fn escape_needs_the_opt_in_and_the_full_delay(
        start in 0i64..i64::MAX / 4,
        delay in MIN_ESCAPE_DELAY_SECS..=MAX_ESCAPE_DELAY_SECS,
        wait in 0u64..3 * MAX_ESCAPE_DELAY_SECS,
        armed in any::<u64>(),
    ) {
        let ready = match policy::escape_step(true, Some(delay), 0, start).unwrap() {
            EscapeStep::Start { ready_at } => ready_at,
            EscapeStep::Complete => unreachable!(),
        };
        prop_assert_eq!(ready, start as u64 + delay);
        let now = start + wait as i64;
        let res = policy::escape_step(true, Some(delay), ready, now);
        if wait >= delay {
            prop_assert_eq!(res, Ok(EscapeStep::Complete));
        } else {
            prop_assert_eq!(res, Err(VaultError::EscapeNotReady));
        }
        prop_assert_eq!(policy::escape_step(false, Some(delay), ready, now), Err(VaultError::NoGuardian));
        // No opt-in (or an out-of-range delay): never, whatever the timer says.
        prop_assert_eq!(policy::escape_step(true, None, armed, now), Err(VaultError::EscapeDisabled));
        prop_assert_eq!(
            policy::escape_step(true, Some(delay % MIN_ESCAPE_DELAY_SECS), armed, now),
            Err(VaultError::EscapeDisabled)
        );
    }

    /// I7: a leaf-63 stage replaces a pending rotation only when every other
    /// leaf is spent; any other leaf may replace one.
    #[test]
    fn leaf_63_never_replaces_a_pending_rotation_early(leaf in 0u32..64, spent in any::<u64>()) {
        let after = policy::spend(spent, leaf);
        let ok = policy::may_replace_pending(leaf, after);
        if leaf == ROTATION_LEAF {
            prop_assert_eq!(ok, after == u64::MAX);
        } else {
            prop_assert!(ok);
        }
    }

    /// I6: `SetEscapeDelay` accepts exactly 0 or `[1 day, 365 days]`.
    #[test]
    fn escape_delay_bounds(delay in any::<u64>()) {
        let ok = delay == 0 || (MIN_ESCAPE_DELAY_SECS..=MAX_ESCAPE_DELAY_SECS).contains(&delay);
        prop_assert_eq!(policy::check_escape_delay(delay).is_ok(), ok);
    }

    /// Untrusted parsers never panic, and accept only exact fits.
    #[test]
    fn parsers_are_total_and_exact(data in proptest::collection::vec(any::<u8>(), 0..2048)) {
        if let Ok((h, args)) = split_auth(&data) {
            prop_assert!(data.len() >= AUTH_HEADER_LEN);
            prop_assert_eq!(args.len(), data.len() - AUTH_HEADER_LEN);
            prop_assert_eq!(h.leaf, u32::from_le_bytes(data[0..4].try_into().unwrap()));
        } else {
            prop_assert!(data.len() < AUTH_HEADER_LEN);
        }
        if let Ok(a) = execute::parse_args(&data) {
            prop_assert!(a.flags.len() <= execute::MAX_EXEC_ACCOUNTS);
            prop_assert_eq!(1 + a.flags.len() + 2 + a.cpi_data.len(), data.len());
            prop_assert!(a.flags.iter().all(|f| f & !0b11 == 0));
        }
        if let Ok(a) = transfer_token::parse_args(&data) {
            let n = a.hook_flags.len();
            prop_assert!(n <= transfer_token::MAX_HOOK_ACCOUNTS);
            prop_assert_eq!(data.len(), if n == 0 { 9 } else { 10 + n });
            prop_assert!(a.hook_flags.iter().all(|f| f & !1 == 0));
        }
    }
}

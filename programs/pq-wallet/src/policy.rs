//! Pure authorization policy: every rule about leaves, expiry, revocation,
//! rotation and the guardian escape hatch, with no account access.
//!
//! The instruction handlers call these functions and only then touch
//! accounts, so the property tests (`tests/policy_props.rs`) and the fuzz
//! targets (`fuzz/`) exercise exactly the logic that runs on chain.
//!
//! Invariants enforced here (checked by property tests):
//! * I1. Within one tree, a spent bit only ever goes from 0 to 1.
//! * I2. A leaf whose bit is set never authorizes again in the same tree.
//! * I3. Leaf 63 is spent only by `RotateRoot`, and revocation can never set
//!   it, so every tree keeps a path to a successor tree.
//! * I4. Rotation (`ConfirmRotation`) is the only reset of the bitmask, and
//!   the new bitmask has exactly the confirming leaf set.
//! * I5. Every action carries a nonzero expiry no further than
//!   `MAX_EXPIRY_HORIZON_SLOTS` ahead of the slot it lands in, except
//!   `ConfirmRotation`, `RevokeLeaves` and a `RotateRoot` signed by leaf 63
//!   (protocol v4: a `RotateRoot` on any other leaf needs one).
//! * I7. A `RotateRoot` signed by leaf 63 never replaces a pending rotation,
//!   unless leaf 63 is the last unspent leaf of the tree (so I3 still holds).
//!   A leaked leaf-63 stage, which cannot be revoked and has no expiry, can
//!   therefore never overwrite a rotation the owner staged.
//! * I6. A guardian escape is possible only on a wallet whose owner and
//!   guardian opted in with `SetEscapeDelay` for the current guardian, and it
//!   completes no earlier than that delay, in seconds of the cluster clock,
//!   after it started.

use crate::{error::VaultError, tag};
use pq_xmss::LEAVES;

/// The leaf only `RotateRoot` may spend.
pub const ROTATION_LEAF: u32 = (LEAVES - 1) as u32;
/// Bit of the rotation leaf in the spent bitmask.
pub const ROTATION_BIT: u64 = 1u64 << ROTATION_LEAF;

/// Longest validity window an intent may request, in slots
/// (7 days at 400 ms per slot). Bounds SR-10: an unlanded intent can no
/// longer stay valid forever.
pub const MAX_EXPIRY_HORIZON_SLOTS: u64 = 1_512_000;

/// Shortest guardian-escape delay a wallet may opt into, in seconds (1 day).
/// Shorter delays leave a guardian no realistic time to notice and cancel.
pub const MIN_ESCAPE_DELAY_SECS: u64 = 86_400;
/// Longest guardian-escape delay, in seconds (365 days).
pub const MAX_ESCAPE_DELAY_SECS: u64 = 31_536_000;

/// Actions that may be signed without an expiry (protocol v4).
///
/// * `RevokeLeaves` only removes capability: landing it late burns leaves.
/// * `ConfirmRotation` can only install the tree that is staged right now,
///   over the current root it names, under the next epoch. Once it or any
///   other confirmation lands, it can never verify again.
/// * `RotateRoot` on leaf 63: without an expiry its digest depends only on
///   the seed, the tree and the leaf, so every retry on every device signs
///   byte-identical bytes and leaf 63 never carries two messages. It cannot
///   replace a pending rotation (I7), so landing it late can at most stage
///   the tree it names when nothing is staged.
///
/// A `RotateRoot` on any other leaf needs an expiry since v4: it may replace
/// a pending rotation (that is how a wrong stage is corrected), so a leaked,
/// unlanded one must stop being landable; it can also be revoked.
#[inline(always)]
pub const fn allows_no_expiry(action_tag: u8, leaf: u32) -> bool {
    match action_tag {
        tag::CONFIRM_ROTATION | tag::REVOKE_LEAVES => true,
        tag::ROTATE_ROOT => leaf == ROTATION_LEAF,
        _ => false,
    }
}

/// I7: whether a `RotateRoot` signed by `leaf` may replace an existing
/// pending rotation. `spent_after` is the bitmask with `leaf` already burned.
#[inline(always)]
pub const fn may_replace_pending(leaf: u32, spent_after: u64) -> bool {
    leaf != ROTATION_LEAF || spent_after == u64::MAX
}

/// Leaf range and the rotation reserve (I3).
#[inline(always)]
pub fn check_leaf(action_tag: u8, leaf: u32) -> Result<(), VaultError> {
    if leaf as usize >= LEAVES {
        return Err(VaultError::InvalidLeafIndex);
    }
    if leaf == ROTATION_LEAF && action_tag != tag::ROTATE_ROOT {
        return Err(VaultError::ReservedLeaf);
    }
    Ok(())
}

/// Expiry rules (I5). `now` is only read when `expiry != 0`, so callers can
/// pass a lazily read clock.
#[inline(always)]
pub fn check_expiry(action_tag: u8, leaf: u32, expiry: u64, now: impl FnOnce() -> u64) -> Result<(), VaultError> {
    if expiry == 0 {
        return if allows_no_expiry(action_tag, leaf) { Ok(()) } else { Err(VaultError::ExpiryRequired) };
    }
    let now = now();
    if now > expiry {
        return Err(VaultError::SignatureExpired);
    }
    if expiry - now > MAX_EXPIRY_HORIZON_SLOTS {
        return Err(VaultError::ExpiryTooFar);
    }
    Ok(())
}

/// Replay check against the current tree's bitmask (I2).
#[inline(always)]
pub fn check_unspent(spent: u64, leaf: u32) -> Result<(), VaultError> {
    if spent & (1u64 << leaf) != 0 {
        return Err(VaultError::LeafAlreadySpent);
    }
    Ok(())
}

/// Bitmask after `leaf` signs an action in the current tree (I1).
#[inline(always)]
pub const fn spend(spent: u64, leaf: u32) -> u64 {
    spent | (1u64 << leaf)
}

/// Validate a revocation mask (I3): nonzero, and never the rotation leaf.
#[inline(always)]
pub fn check_revocation(mask: u64) -> Result<(), VaultError> {
    if mask == 0 || mask & ROTATION_BIT != 0 {
        return Err(VaultError::InvalidRevocation);
    }
    Ok(())
}

/// Bitmask after a revocation signed by `leaf` (I1, I3).
#[inline(always)]
pub const fn revoke(spent: u64, leaf: u32, mask: u64) -> u64 {
    spend(spent, leaf) | mask
}

/// Bitmask of a tree that was just confirmed by `leaf` (I4).
#[inline(always)]
pub const fn confirmed_bitmask(leaf: u32) -> u64 {
    1u64 << leaf
}

/// Validate an escape delay for `SetEscapeDelay` (I6): 0 turns the escape
/// off; anything else must lie in `[MIN_ESCAPE_DELAY_SECS, MAX_ESCAPE_DELAY_SECS]`.
#[inline(always)]
pub fn check_escape_delay(delay_secs: u64) -> Result<(), VaultError> {
    if delay_secs == 0 || (MIN_ESCAPE_DELAY_SECS..=MAX_ESCAPE_DELAY_SECS).contains(&delay_secs) {
        Ok(())
    } else {
        Err(VaultError::InvalidEscapeDelay)
    }
}

/// What a `GuardianEscape` instruction does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EscapeStep {
    /// Start the timer: the escape completes at this unix time or later.
    Start { ready_at: u64 },
    /// The delay has passed: remove the guardian.
    Complete,
}

/// Guardian escape hatch (I6). `delay_secs` is the wallet's opted-in delay
/// (`None`: no valid opt-in for the current guardian). A PQ-only signature
/// starts a timer, a second one after the delay removes the guardian. Any
/// action co-signed by the guardian in the meantime cancels the timer.
/// `now` is the cluster's unix timestamp in seconds; a negative clock is
/// refused rather than wrapped.
#[inline(always)]
pub fn escape_step(
    guardian_set: bool,
    delay_secs: Option<u64>,
    escape_after: u64,
    now: i64,
) -> Result<EscapeStep, VaultError> {
    if !guardian_set {
        return Err(VaultError::NoGuardian);
    }
    let delay = match delay_secs {
        Some(d) if (MIN_ESCAPE_DELAY_SECS..=MAX_ESCAPE_DELAY_SECS).contains(&d) => d,
        _ => return Err(VaultError::EscapeDisabled),
    };
    let now = u64::try_from(now).map_err(|_| VaultError::EscapeNotReady)?;
    if escape_after == 0 {
        let ready_at = now.checked_add(delay).ok_or(VaultError::InvalidInstruction)?;
        return Ok(EscapeStep::Start { ready_at });
    }
    if now >= escape_after {
        Ok(EscapeStep::Complete)
    } else {
        Err(VaultError::EscapeNotReady)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expiry_rules() {
        const L: u32 = 5;
        assert_eq!(check_expiry(tag::TRANSFER_SOL, L, 0, || 5), Err(VaultError::ExpiryRequired));
        assert_eq!(check_expiry(tag::ROTATE_ROOT, ROTATION_LEAF, 0, || unreachable!()), Ok(()));
        assert_eq!(check_expiry(tag::ROTATE_ROOT, 62, 0, || 5), Err(VaultError::ExpiryRequired));
        assert_eq!(check_expiry(tag::SET_ESCAPE_DELAY, L, 0, || 5), Err(VaultError::ExpiryRequired));
        assert_eq!(check_expiry(tag::CONFIRM_ROTATION, L, 0, || unreachable!()), Ok(()));
        assert_eq!(check_expiry(tag::REVOKE_LEAVES, L, 0, || unreachable!()), Ok(()));
        assert_eq!(check_expiry(tag::TRANSFER_SOL, L, 10, || 11), Err(VaultError::SignatureExpired));
        assert_eq!(check_expiry(tag::TRANSFER_SOL, L, 10, || 10), Ok(()));
        assert_eq!(check_expiry(tag::TRANSFER_SOL, L, u64::MAX, || 10), Err(VaultError::ExpiryTooFar));
        assert_eq!(check_expiry(tag::TRANSFER_SOL, L, 10 + MAX_EXPIRY_HORIZON_SLOTS, || 10), Ok(()));
        assert_eq!(
            check_expiry(tag::TRANSFER_SOL, L, 11 + MAX_EXPIRY_HORIZON_SLOTS, || 10),
            Err(VaultError::ExpiryTooFar)
        );
    }

    #[test]
    fn leaf_63_replaces_a_pending_rotation_only_as_the_last_leaf() {
        assert!(may_replace_pending(62, 1 << 62));
        assert!(!may_replace_pending(ROTATION_LEAF, ROTATION_BIT));
        assert!(!may_replace_pending(ROTATION_LEAF, u64::MAX ^ 1));
        assert!(may_replace_pending(ROTATION_LEAF, u64::MAX));
    }

    #[test]
    fn revocation_never_touches_the_rotation_leaf() {
        assert_eq!(check_revocation(0), Err(VaultError::InvalidRevocation));
        assert_eq!(check_revocation(ROTATION_BIT), Err(VaultError::InvalidRevocation));
        assert_eq!(check_revocation(ROTATION_BIT | 1), Err(VaultError::InvalidRevocation));
        assert_eq!(check_revocation(!ROTATION_BIT), Ok(()));
    }

    #[test]
    fn escape_timer() {
        const D: Option<u64> = Some(MIN_ESCAPE_DELAY_SECS);
        assert_eq!(escape_step(false, D, 0, 1), Err(VaultError::NoGuardian));
        assert_eq!(escape_step(true, None, 0, 1), Err(VaultError::EscapeDisabled));
        assert_eq!(escape_step(true, Some(60), 0, 1), Err(VaultError::EscapeDisabled));
        assert_eq!(escape_step(true, D, 0, 100), Ok(EscapeStep::Start { ready_at: 100 + MIN_ESCAPE_DELAY_SECS }));
        assert_eq!(escape_step(true, D, 500, 499), Err(VaultError::EscapeNotReady));
        assert_eq!(escape_step(true, D, 500, 500), Ok(EscapeStep::Complete));
        assert_eq!(escape_step(true, D, 0, -1), Err(VaultError::EscapeNotReady));
    }

    #[test]
    fn escape_delay_bounds() {
        assert_eq!(check_escape_delay(0), Ok(()));
        assert_eq!(check_escape_delay(MIN_ESCAPE_DELAY_SECS - 1), Err(VaultError::InvalidEscapeDelay));
        assert_eq!(check_escape_delay(MIN_ESCAPE_DELAY_SECS), Ok(()));
        assert_eq!(check_escape_delay(MAX_ESCAPE_DELAY_SECS), Ok(()));
        assert_eq!(check_escape_delay(MAX_ESCAPE_DELAY_SECS + 1), Err(VaultError::InvalidEscapeDelay));
    }
}

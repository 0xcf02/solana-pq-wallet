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
//! * I5. Every non-rotation action carries a nonzero expiry no further than
//!   `MAX_EXPIRY_HORIZON_SLOTS` ahead of the slot it lands in.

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

/// Delay between starting and completing a guardian escape, in slots
/// (7 days at 400 ms per slot).
pub const ESCAPE_DELAY_SLOTS: u64 = 1_512_000;

/// Actions that may be signed without an expiry. All three are
/// deterministic and safe to land late: a rotation stage or confirmation,
/// and a revocation, only ever reduce what the key material can do.
#[inline(always)]
pub const fn allows_no_expiry(action_tag: u8) -> bool {
    matches!(action_tag, tag::ROTATE_ROOT | tag::CONFIRM_ROTATION | tag::REVOKE_LEAVES)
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
pub fn check_expiry(action_tag: u8, expiry: u64, now: impl FnOnce() -> u64) -> Result<(), VaultError> {
    if expiry == 0 {
        return if allows_no_expiry(action_tag) { Ok(()) } else { Err(VaultError::ExpiryRequired) };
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

/// What a `GuardianEscape` instruction does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EscapeStep {
    /// Start the timer: the escape completes at this slot or later.
    Start { ready_at: u64 },
    /// The delay has passed: remove the guardian.
    Complete,
}

/// Guardian escape hatch: a PQ-only signature starts a timer, a second one
/// after `ESCAPE_DELAY_SLOTS` removes the guardian. Any action co-signed by
/// the guardian in the meantime cancels the timer.
#[inline(always)]
pub fn escape_step(guardian_set: bool, escape_after: u64, now: u64) -> Result<EscapeStep, VaultError> {
    if !guardian_set {
        return Err(VaultError::NoGuardian);
    }
    if escape_after == 0 {
        let ready_at = now.checked_add(ESCAPE_DELAY_SLOTS).ok_or(VaultError::InvalidInstruction)?;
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
        assert_eq!(check_expiry(tag::TRANSFER_SOL, 0, || 5), Err(VaultError::ExpiryRequired));
        assert_eq!(check_expiry(tag::ROTATE_ROOT, 0, || unreachable!()), Ok(()));
        assert_eq!(check_expiry(tag::CONFIRM_ROTATION, 0, || unreachable!()), Ok(()));
        assert_eq!(check_expiry(tag::REVOKE_LEAVES, 0, || unreachable!()), Ok(()));
        assert_eq!(check_expiry(tag::TRANSFER_SOL, 10, || 11), Err(VaultError::SignatureExpired));
        assert_eq!(check_expiry(tag::TRANSFER_SOL, 10, || 10), Ok(()));
        assert_eq!(check_expiry(tag::TRANSFER_SOL, u64::MAX, || 10), Err(VaultError::ExpiryTooFar));
        assert_eq!(check_expiry(tag::TRANSFER_SOL, 10 + MAX_EXPIRY_HORIZON_SLOTS, || 10), Ok(()));
        assert_eq!(
            check_expiry(tag::TRANSFER_SOL, 11 + MAX_EXPIRY_HORIZON_SLOTS, || 10),
            Err(VaultError::ExpiryTooFar)
        );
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
        assert_eq!(escape_step(false, 0, 1), Err(VaultError::NoGuardian));
        assert_eq!(escape_step(true, 0, 100), Ok(EscapeStep::Start { ready_at: 100 + ESCAPE_DELAY_SLOTS }));
        assert_eq!(escape_step(true, 500, 499), Err(VaultError::EscapeNotReady));
        assert_eq!(escape_step(true, 500, 500), Ok(EscapeStep::Complete));
    }
}

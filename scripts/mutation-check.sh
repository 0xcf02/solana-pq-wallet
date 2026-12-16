#!/usr/bin/env bash
# Mutation check: revert one protocol v3 or v4 protection at a time (or break
# the self-upgrade path, item 13), rebuild the
# program and check that the integration suite fails (the mutant is
# "killed"). Every mutant must be KILLED. Output: docs/assurance/mutants.txt.
set -u
TOOLCHAIN="${RUST_TEST_TOOLCHAIN:-1.97.1}"
cd "$(dirname "$0")/.."
BAK="$(mktemp)"
LOG="$(mktemp)"
P=programs/pq-wallet/src
# What `run` mutates, builds and tests (switched to the HSS/LMS build below).
MANIFEST=programs/pq-wallet/Cargo.toml
ELF=target/deploy/pq_wallet.so
SUITES="--test protocol_v3 --test transfer_hook --test vault --test hybrid_governance --test bitmask_model --test escape_model --test upgrade_rehearsal"
build() { cargo build-sbf --manifest-path "$MANIFEST" --tools-version v1.58 --arch v3 --sbf-out-dir target/deploy "$@"; }
build >/dev/null 2>&1
BASE="$(sha256sum "$ELF" | cut -d" " -f1)"
echo "baseline ELF $BASE"
run() {
  local name="$1" file="$2" from="$3" to="$4"
  cp "$file" "$BAK"
  python3 - "$file" "$from" "$to" <<'PY'
import sys
p, a, b = sys.argv[1:]
s = open(p).read()
assert s.count(a) == 1, f"pattern not unique in {p}: {a!r}"
open(p, "w").write(s.replace(a, b))
PY
  if [ $? -ne 0 ]; then echo "NOT-APPLIED $name"; cp "$BAK" "$file"; return; fi
  # A mutant counts only if it builds to a new ELF: a failed or stale build would
  # run the tests against another binary and report a kill it did not earn.
  rm -f "$ELF"
  if ! build >"$LOG" 2>&1 \
     || [ ! -f "$ELF" ] \
     || [ "$(sha256sum "$ELF" | cut -d" " -f1)" = "$BASE" ]; then
    echo "BUILD-FAILED $name (no new ELF; see $LOG)"; cp "$BAK" "$file"; return
  fi
  # shellcheck disable=SC2086
  if cargo +"$TOOLCHAIN" test -p pq-wallet-tests --release $SUITES >"$LOG" 2>&1; then
    echo "SURVIVED  $name"
  else
    failed="$(grep -E '^test .* FAILED$' "$LOG" | head -3 | sed 's/^test //; s/ \.\.\. FAILED//' | paste -sd, -)"
    # No named failing test means the suite did not build or run: not a kill.
    if [ -z "$failed" ]; then echo "TEST-BUILD-FAILED $name (see $LOG)"; else echo "KILLED    $name  ($failed)"; fi
  fi
  cp "$BAK" "$file"
}
run "SR-10 expiry 0 allowed for every action" $P/policy.rs \
  '        _ => false,
    }
}' '        _ => true,
    }
}'
run "v4 a spare-leaf RotateRoot may omit the expiry" $P/policy.rs \
  'tag::ROTATE_ROOT => leaf == ROTATION_LEAF,' 'tag::ROTATE_ROOT => true,'
run "v4 a leaf-63 stage may replace a pending rotation (v3 behavior)" $P/policy.rs \
  'leaf != ROTATION_LEAF || spent_after == u64::MAX' 'leaf != ROTATION_LEAF || spent_after != 0'
run "v4 leaf 63 never replaces a pending rotation, even as the last leaf (breaks I3)" $P/policy.rs \
  'leaf != ROTATION_LEAF || spent_after == u64::MAX' 'leaf != ROTATION_LEAF || spent_after == 0'
run "revocation may set the rotation leaf" $P/policy.rs \
  'if mask == 0 || mask & ROTATION_BIT != 0 {' 'if mask == 0 {'
run "SR-11 confirm authenticated by the current tree (no proof of possession)" $P/instructions/confirm_rotation.rs \
  'tag::CONFIRM_ROTATION, &auth, &body, tree)?;' 'tag::CONFIRM_ROTATION, &auth, &body, Tree::Current)?; let _ = tree;'
run "guardian co-signature does not cancel an escape" $P/instructions/mod.rs \
  '        if st.escape_after() != 0 {' '        if false {'
run "v4 escape without an opt-in (v3 behavior)" $P/instructions/guardian_escape.rs \
  '        return Ok(None);' '        return Ok(Some(86_400));'
run "v4 opt-in not bound to the guardian it was made with" $P/instructions/guardian_escape.rs \
  'Ok((&policy.guardian == guardian).then_some(policy.delay_secs))' 'Ok(Some(policy.delay_secs))'
run "v4 escape-policy address not checked" $P/instructions/guardian_escape.rs \
  '    if escape.address() != &expected {' '    if escape.address() != &expected && false {'
run "v4 escape delay bounds not checked" $P/instructions/set_escape_delay.rs \
  '    policy::check_escape_delay(delay_secs)?;' '    let _ = policy::check_escape_delay;'
run "v4 escape policy settable without a guardian" $P/instructions/set_escape_delay.rs \
  '    if guardian == NO_GUARDIAN {' '    if false {'
run "v4 escape timer counted in slots instead of seconds" $P/instructions/guardian_escape.rs \
  'let now = Clock::get()?.unix_timestamp;' 'let now = Clock::get()?.slot as i64;'
run "v4 a v3 slot timer is read as a timestamp" $P/state.rs \
  '        if self.version() < ESCAPE_TIMESTAMP_VERSION {' '        if false {'
run "SR-26 v2 state rejected (no version dispatch)" $P/state.rs \
  'pub const MIN_VERSION: u8 = 2;' 'pub const MIN_VERSION: u8 = 3;'
run "item 13: a build whose Execute cannot reach loader-v3 (would freeze self-governance)" $P/instructions/execute.rs \
  '    if target.address() == program_id {' '    if target.address() == program_id || target.address().as_array()[0] == 2 {'
run "transfer-hook accounts not signed" $P/instructions/transfer_token.rs \
  'body[5 + i] = h.address().as_array();' 'let _ = h;'
build >/dev/null 2>&1
sha256sum "$ELF"

# HSS/LMS build (second review, item 15): monotone index, expiry, proof of
# possession, and the composite index of multi-level keys in lms-verify.
MANIFEST=programs/pq-wallet-lms/Cargo.toml
ELF=target/deploy/pq_wallet_lms.so
SUITES="--test lms_wallet"
L=programs/pq-wallet-lms/src
build >/dev/null 2>&1
BASE="$(sha256sum "$ELF" | cut -d" " -f1)"
echo "baseline ELF $BASE (HSS/LMS build)"
run "LMS: a used or older leaf index is accepted again" $L/policy.rs \
  '    if index < next_index {' '    if index < next_index && false {'
run "LMS: next_index not advanced after an action" $L/lib.rs \
  '    st.set_next_index(next);' '    let _ = next;'
run "LMS: ReplaceKey without proof of possession by the new key" $L/lib.rs \
  '    let proof_index = hss_verify_indexed(new_pk, &msg, new_sig).map_err(sig_error)?;' '    let _ = (&msg, new_sig); let proof_index = 0u64;'
run "LMS: expiry 0 accepted" $L/policy.rs \
  '        return Err(LmsWalletError::ExpiryRequired);' '        return Ok(());'
run "LMS: composite index ignores the upper HSS levels" crates/lms-verify/src/lib.rs \
  '    Ok((shifted | be32(lms_sig) as u64, total))' '    let _ = shifted; Ok((be32(lms_sig) as u64, total))'
build >/dev/null 2>&1
sha256sum "$ELF"

#!/usr/bin/env bash
# Mutation check: revert one protocol v3 protection at a time, rebuild the
# program and check that the integration suite fails (the mutant is
# "killed"). Every mutant must be KILLED. Output: docs/assurance/mutants.txt.
set -u
TOOLCHAIN="${RUST_TEST_TOOLCHAIN:-1.97.1}"
cd "$(dirname "$0")/.."
BAK="$(mktemp)"
LOG="$(mktemp)"
P=programs/pq-wallet/src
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
  cargo build-sbf --manifest-path programs/pq-wallet/Cargo.toml --tools-version v1.58 --arch v3 --sbf-out-dir target/deploy >/dev/null 2>&1
  if cargo +"$TOOLCHAIN" test -p pq-wallet-tests --release --test protocol_v3 --test transfer_hook --test vault --test hybrid_governance >"$LOG" 2>&1; then
    echo "SURVIVED  $name"
  else
    echo "KILLED    $name  ($(grep -E '^test .* FAILED$' "$LOG" | head -3 | sed 's/^test //; s/ \.\.\. FAILED//' | paste -sd, -))"
  fi
  cp "$BAK" "$file"
}
run "SR-10 expiry 0 allowed for every action" $P/policy.rs \
  'matches!(action_tag, tag::ROTATE_ROOT | tag::CONFIRM_ROTATION | tag::REVOKE_LEAVES)' 'true'
run "revocation may set the rotation leaf" $P/policy.rs \
  'if mask == 0 || mask & ROTATION_BIT != 0 {' 'if mask == 0 {'
run "SR-11 confirm authenticated by the current tree (no proof of possession)" $P/instructions/confirm_rotation.rs \
  'tag::CONFIRM_ROTATION, &auth, &body, tree)?;' 'tag::CONFIRM_ROTATION, &auth, &body, Tree::Current)?; let _ = tree;'
run "guardian co-signature does not cancel an escape" $P/instructions/mod.rs \
  '            st.set_escape_after(0);' '            let _ = 0;'
run "SR-26 v2 state rejected (no version dispatch)" $P/state.rs \
  'pub const MIN_VERSION: u8 = 2;' 'pub const MIN_VERSION: u8 = 3;'
run "transfer-hook accounts not signed" $P/instructions/transfer_token.rs \
  'body[5 + i] = h.address().as_array();' 'let _ = h;'
cargo build-sbf --manifest-path programs/pq-wallet/Cargo.toml --tools-version v1.58 --arch v3 --sbf-out-dir target/deploy >/dev/null 2>&1
sha256sum target/deploy/pq_wallet.so

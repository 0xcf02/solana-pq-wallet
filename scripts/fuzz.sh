#!/usr/bin/env bash
# Run every cargo-fuzz target for SECS seconds (default 120). Needs nightly
# and `cargo install cargo-fuzz`. Any crash or failed assertion exits non-zero.
set -euo pipefail
cd "$(dirname "$0")/../fuzz"
SECS="${1:-120}"
for t in parse_instruction verify hss_verify; do
  echo "== $t (${SECS}s)"
  cargo +nightly fuzz run "$t" -- -max_total_time="$SECS" 2>&1 | grep -E "^Done|DONE|panicked|ERROR|deadly" | tail -3
  test "${PIPESTATUS[0]}" -eq 0
done

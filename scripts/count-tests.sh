#!/usr/bin/env bash
# Run every suite CI runs and record how many tests passed
# (docs/assurance/test-counts.json, read by the whitepaper). Fails if any
# suite fails. Rust runs in this shell; set NPM_RESULTS to a file holding the
# output of `npm test` from the repository root when Node runs elsewhere
# (for example Windows while Rust runs in WSL).
set -euo pipefail
cd "$(dirname "$0")/.."
TC="${RUST_TEST_TOOLCHAIN:-1.97.1}"
log=$(mktemp)
{
  cargo +"$TC" test -p pq-xmss --features signer --release
  cargo +"$TC" test -p pq-xmss --features signer,n24 --release
  cargo +"$TC" test -p lms-verify --features signer --release
  cargo +"$TC" test -p pq-wallet --features no-entrypoint --release
  cargo +"$TC" test -p pq-wallet-lms --features no-entrypoint --release
  cargo +"$TC" test -p pq-wallet-tests --release -- --test-threads=4
} >"$log" 2>&1 || { grep -E "FAILED|panicked" "$log" | head; exit 1; }
rust=$(grep -E "^test result: ok\." "$log" | sed -E 's/test result: ok\. ([0-9]+) passed.*/\1/' | paste -sd+ - | bc)
npm_out="${NPM_RESULTS:-}"
if [ -z "$npm_out" ]; then npm_out=$(mktemp); npm test >"$npm_out" 2>&1; fi
# `npm test` runs the SDK suite, then the web suite; each prints "# pass N".
mapfile -t passes < <(grep -E "^# pass [0-9]+" "$npm_out" | awk '{print $3}')
fails=$(grep -E "^# fail [0-9]+" "$npm_out" | awk '{s+=$3} END {print s+0}')
[ "${#passes[@]}" -eq 2 ] && [ "$fails" -eq 0 ]
cat > docs/assurance/test-counts.json <<JSON
{
  "generator": "scripts/count-tests.sh",
  "rust": $rust,
  "sdk": ${passes[0]},
  "web": ${passes[1]},
  "allPassed": true
}
JSON
cat docs/assurance/test-counts.json

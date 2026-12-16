#!/usr/bin/env bash
# Long run of the stateful model tests (second review, item 14): CASES random
# action sequences each against the real SBF program in LiteSVM. Writes
# docs/assurance/model-campaign.json. CI runs 256 sequences each.
set -euo pipefail
cd "$(dirname "$0")/.."
CASES="${1:-4096}"
TOOLCHAIN="${RUST_TEST_TOOLCHAIN:-1.97.1}"
start=$(date +%s)
out=$(PROPTEST_CASES="$CASES" cargo +"$TOOLCHAIN" test -p pq-wallet-tests --release --test bitmask_model --test escape_model 2>&1)
echo "$out" | grep -E "^test |test result"
passed=$(echo "$out" | grep -cE "^test program_matches_the_(bitmask|escape)_model \.\.\. ok$")
[ "$passed" -eq 2 ]
cat > docs/assurance/model-campaign.json <<JSON
{
  "generator": "scripts/model-campaign.sh",
  "cases": $CASES,
  "tests": ["bitmask_model::program_matches_the_bitmask_model", "escape_model::program_matches_the_escape_model"],
  "programSha256": "$(sha256sum target/deploy/pq_wallet.so | cut -d' ' -f1)",
  "result": "both passed",
  "seconds": $(( $(date +%s) - start ))
}
JSON
cat docs/assurance/model-campaign.json

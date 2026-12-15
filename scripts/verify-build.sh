#!/usr/bin/env bash
# Verifiable build (gap 4): rebuild the program from a clean `git archive` of
# REF with the pinned toolchain and compare its SHA-256 with an expected hash
# and, optionally, with the program deployed on a cluster.
#
#   scripts/verify-build.sh [REF] [EXPECTED_SHA256]
#   PROGRAM_ID=... RPC_URL=https://api.devnet.solana.com scripts/verify-build.sh v0.4.0-rc.1
#
# Pinned: cargo-build-sbf 3.1.12 (Agave CLI), platform-tools v1.58, --arch v3.
# The build does not embed the checkout path or the target directory: a copy
# built elsewhere gives the same bytes (checked on 2026-12-15, and on every CI
# run by .github/workflows/ci.yml).
set -euo pipefail
cd "$(dirname "$0")/.."
REF="${1:-HEAD}"
EXPECTED="${2:-}"
TOOLS_VERSION="${SBF_TOOLS_VERSION:-v1.58}"
want_cli="3.1.12"
have_cli="$(cargo-build-sbf --version 2>/dev/null | awk '{print $2}' | head -1 || true)"
[ "$have_cli" = "$want_cli" ] || echo "warning: cargo-build-sbf $have_cli, pinned $want_cli" >&2

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
git archive "$REF" | tar -x -C "$WORK"
( cd "$WORK" && CARGO_TARGET_DIR="$WORK/target" cargo build-sbf \
    --manifest-path programs/pq-wallet/Cargo.toml --tools-version "$TOOLS_VERSION" --arch v3 \
    --sbf-out-dir "$WORK/out" >/dev/null )
ELF="$WORK/out/pq_wallet.so"
BUILT="$(sha256sum "$ELF" | cut -d' ' -f1)"
echo "ref $(git rev-parse "$REF") -> pq_wallet.so $(stat -c %s "$ELF") B sha256 $BUILT"
status=0
if [ -n "$EXPECTED" ]; then
  if [ "$EXPECTED" = "$BUILT" ]; then echo "MATCH expected"; else echo "MISMATCH expected $EXPECTED"; status=1; fi
fi
if [ -n "${PROGRAM_ID:-}" ]; then
  NODE="${NODE:-node}"
  command -v "$NODE" >/dev/null || { echo "error: the on-chain comparison needs Node.js 20+ (set NODE=/path/to/node)" >&2; exit 2; }
  ONCHAIN="$("$NODE" scripts/onchain-program-hash.mjs "$PROGRAM_ID" "$(stat -c %s "$ELF")" "${RPC_URL:-https://api.devnet.solana.com}")"
  if [ "$ONCHAIN" = "$BUILT" ]; then echo "MATCH on-chain ProgramData of $PROGRAM_ID"; else echo "MISMATCH on-chain $ONCHAIN"; status=1; fi
fi
exit $status

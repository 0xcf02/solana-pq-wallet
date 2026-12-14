#!/usr/bin/env bash
# Build the SBF program and run every Rust test (crypto unit tests + LiteSVM
# integration tests + CU/byte benchmarks). Works on Linux, macOS and WSL.
#
# LiteSVM 0.18 needs rustc >= 1.97.1 on the host; the SBF build uses the
# Solana platform-tools toolchain shipped with `cargo build-sbf`.
set -euo pipefail
cd "$(dirname "$0")/.."

TOOLCHAIN="${RUST_TEST_TOOLCHAIN:-1.97.1}"
if ! rustup toolchain list | grep -q "^${TOOLCHAIN}"; then
  rustup toolchain install "${TOOLCHAIN}" --profile minimal
fi

cargo build-sbf --manifest-path programs/pq-vault/Cargo.toml --sbf-out-dir target/deploy
ls -l target/deploy/pq_vault.so

cargo +"${TOOLCHAIN}" test -p pq-xmss --features signer --release
cargo +"${TOOLCHAIN}" test -p pq-vault-tests --release -- --nocapture --test-threads=4 "$@"

#!/usr/bin/env bash
# Build the on-chain program as an SBPFv3 ELF.
#
# Solana Devnet (Agave 4.5, December 2026) only accepts SBPFv3 deployments:
# v0/v1/v2 ELFs fail with "Detected sbpf_version required by the executable
# which are not enabled". SBPFv3 needs platform-tools >= v1.53; v1.58 is used.
set -euo pipefail
cd "$(dirname "$0")/.."

TOOLS_VERSION="${SBF_TOOLS_VERSION:-v1.58}"
ARCH="${SBF_ARCH:-v3}"

cargo build-sbf \
  --manifest-path programs/pq-wallet/Cargo.toml \
  --tools-version "${TOOLS_VERSION}" \
  --arch "${ARCH}" \
  --sbf-out-dir target/deploy

ls -l target/deploy/pq_wallet.so
sha256sum target/deploy/pq_wallet.so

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

# Governance demo program: v1 and v2 of the same crate. The upgrade from v1
# to v2 is authorized by a PQ wallet acting as loader-v3 upgrade authority.
for release in v1 v2; do
  features=()
  [ "${release}" = v2 ] && features=(--features v2)
  cargo build-sbf \
    --manifest-path programs/governed-demo/Cargo.toml \
    --tools-version "${TOOLS_VERSION}" \
    --arch "${ARCH}" \
    --sbf-out-dir "target/deploy/governed-${release}" \
    "${features[@]}"
  cp "target/deploy/governed-${release}/governed_demo.so" "target/deploy/governed_demo_${release}.so"
done

# Test-only Token-2022 transfer hook (LiteSVM tests of TransferToken hooks).
cargo build-sbf \
  --manifest-path programs/test-transfer-hook/Cargo.toml \
  --tools-version "${TOOLS_VERSION}" \
  --arch "${ARCH}" \
  --sbf-out-dir target/deploy

# Benchmark-only HSS/LMS verifier (HSM feasibility study).
cargo build-sbf \
  --manifest-path programs/lms-bench/Cargo.toml \
  --tools-version "${TOOLS_VERSION}" \
  --arch "${ARCH}" \
  --sbf-out-dir target/deploy

# HSS/LMS build (HSM-held keys, on-chain monotone leaf index): a separate
# program with its own id. Not deployed.
cargo build-sbf \
  --manifest-path programs/pq-wallet-lms/Cargo.toml \
  --tools-version "${TOOLS_VERSION}" \
  --arch "${ARCH}" \
  --sbf-out-dir target/deploy

# NIST category 3 build (n = 24): a separate program with its own id.
cargo build-sbf \
  --manifest-path programs/pq-wallet/Cargo.toml \
  --tools-version "${TOOLS_VERSION}" \
  --arch "${ARCH}" \
  --sbf-out-dir target/deploy/n24 \
  --features n24
cp target/deploy/n24/pq_wallet.so target/deploy/pq_wallet_n24.so

ls -l target/deploy/*.so
sha256sum target/deploy/*.so

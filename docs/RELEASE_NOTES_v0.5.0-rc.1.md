# v0.5.0-rc.1: protocol v4, HSS/LMS build, rehearsed self-governance (release candidate)

Branch `release/v0.5.0`. A release candidate: **nothing in it is deployed**. Devnet still runs the v0.4.0 build
(protocol v3, `c6f4c2d5…`). This release answers a second external review of v0.4.0 and whitepaper 2.1, which found
claims that outran the evidence and code that outran review. Whitepaper 3.0 (`docs/WHITEPAPER.md`) is generated from
the committed artifacts and checked in CI; its Appendix B lists what changed and why.

## On chain (not deployed)

- **Protocol v4** (`programs/pq-wallet`, ELF `8b1666ce…`, 51,296 bytes):
  - a leaf-63 `RotateRoot` keeps expiry 0 (identical bytes on every retry and device) but cannot replace a pending
    rotation unless leaf 63 is the last leaf (invariant I7); a stage from any other leaf needs an expiry;
  - `GuardianEscape` is opt-in: `SetEscapeDelay` (tag 9), signed by the PQ key and the guardian, sets a per-wallet
    delay of 1 to 365 days, counted in cluster seconds and bound to that guardian;
  - state version 4, same 128-byte layout; v2 and v3 states are read; a v3 escape timer never completes under v4.
- **HSS/LMS build** (`programs/pq-wallet-lms`, separate program id): a wallet authorized by an HSS/LMS key (the
  SP 800-208 scheme HSMs implement) with an on-chain monotone leaf index. Not deployed; no HSM exercised.
- **n = 24** remains a benchmark build (no TypeScript signer, no deployment).

## SDK and tooling

- Protocol v4 client; escape watcher (`monitor.ts`, `scripts/escape-watch.ts`); `squadsGuardianExpiry`.
- Two fixes to the leaf-history scan found while reviewing the v3 delta (SR-59, SR-60 in `docs/SECURITY_REVIEW.md`).
- Governance: mandatory upgrade rehearsal (LiteSVM in CI, and `rehearse-upgrade` on Devnet); `upgrade` and
  `handoff-to-squads` refuse unless their preconditions hold.
- Assurance: long fuzz campaign, `cargo-mutants` across the programs (through SBF + LiteSVM) and the crypto crates,
  4,096-sequence model campaigns, a build-guarded hand-written mutation check, and `docs/review/` for an outside
  reviewer. See `docs/assurance/`.
- Versions: SDK, web and extension `0.5.0-rc.1`. The extension zip in `apps/web/public/downloads` was **not**
  rebuilt: it still targets the program Devnet runs (protocol v3).
- The SDK and clients use `@solana/web3.js` 1.x; moving to `@solana/kit` is on the roadmap (it also closes SR-20).

## Devnet commands that need the operator's approval

None of these was run. Each spends Devnet SOL; steps 2 and 4 change the live program or its authority. Run them in
this order, from `packages/sdk`, with the Rust build done (`bash scripts/build-program.sh`).

```bash
# 0. Read-only: fetch the live ELF and check it is still c6f4c2d5... (what the rehearsal starts from).
node ../../scripts/fetch-live-elf.mjs

# 1. Rehearsal on a throwaway copy of the live program: live ELF -> v4 -> v4 again, attacks refused,
#    authority returned, copy closed (its rent comes back; buffers and fees do not).
#    Writes a new seed file next to SEEDS_FILE and upgradeRehearsals[8b1666ce...] to docs/pq-governance-evidence.json.
PAYER_KEYPAIR=~/.config/solana/id.json SEEDS_FILE=~/keys/solana-pq-vault/pq-governance.json \
ELF_PATH=../../target/deploy/pq_wallet.so \
EXPECTED_SHA256=8b1666ceaf424f9aac7d1c9eb34ac99668a15de3c77fa27ed72ccdc222ae088d \
  npm run pq-governance:devnet -- rehearse-upgrade

# 2. Live upgrade of PqV5... to protocol v4 (PQ + guardian signed). Extends the ProgramData by 10,240 bytes first
#    (the loader's minimum; the v4 ELF needs 4,496 more than the live 46,800). Refused unless steps 1 and the CI
#    rehearsal (docs/assurance/upgrade-rehearsal.json) both cover c6f4c2d5 -> 8b1666ce.
PAYER_KEYPAIR=~/.config/solana/id.json SEEDS_FILE=~/keys/solana-pq-vault/pq-governance.json \
ELF_PATH=../../target/deploy/pq_wallet.so \
EXPECTED_SHA256=8b1666ceaf424f9aac7d1c9eb34ac99668a15de3c77fa27ed72ccdc222ae088d \
CONFIRM_UPGRADE=PqV5rUyp4YAwKAwkoezzbZJaM5N4kZ1AkKyB9pW9Hsp \
  npm run pq-governance:devnet -- upgrade

# 3. Devnet evidence of the v4 build (then update docs/deployment.json and regenerate the whitepaper).
npm run e2e:devnet

# 4. Stage 2: three PQ wallets and a 2-of-3 Squads multisig with a 24-hour time lock, then the PQ + guardian
#    hand-off of the upgrade authority to its vault. Note: Squads v4 on Devnet is upgradeable by an Ed25519 key.
PAYER_KEYPAIR=~/.config/solana/id.json SEEDS_FILE=~/keys/solana-pq-vault/self-governance.json \
TIME_LOCK_SECONDS=86400 npm run self-governance:devnet -- setup
PAYER_KEYPAIR=~/.config/solana/id.json SEEDS_FILE=~/keys/solana-pq-vault/pq-governance.json \
SQUADS_SEEDS_FILE=~/keys/solana-pq-vault/self-governance.json \
CONFIRM_SQUADS_HANDOFF=PqV5rUyp4YAwKAwkoezzbZJaM5N4kZ1AkKyB9pW9Hsp \
  npm run pq-governance:devnet -- handoff-to-squads
```

After step 4, upgrades go through `self-governance:devnet propose-upgrade` / `approve` / `execute` (24 hours), and
`propose-upgrade` refuses a build without a passing rehearsal.

## Not done, and why

See whitepaper Section 15.3 and the roadmap (Section 17.1): no Devnet deployment of v4 (needs approval), no HSM, no
independent review, no `@solana/kit` migration, no n = 24 TypeScript signer.

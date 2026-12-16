# v0.5.0: protocol v4, HSS/LMS build, rehearsed self-governance, 2-of-3 PQ Squads authority

On December 16, 2026, with the operator's approval, the Devnet program `PqV5…` was upgraded from the v0.4.0 build
(`c6f4c2d5…`) to this release's n = 16 build (`8b1666ce…`, protocol v4) by its own PQ + guardian upgrade authority,
after a rehearsal on a throwaway copy, and its upgrade authority was then handed to the vault of a 2-of-3 Squads v4
multisig of PQ wallets with a 24-hour time lock (see below). Nothing was deployed to mainnet; the HSS/LMS and n = 24
builds are not deployed. Released as `v0.5.0` after the release candidate `v0.5.0-rc.1` (never tagged). This release answers a second external review of v0.4.0 and whitepaper 2.1, which found
claims that outran the evidence and code that outran review. Whitepaper 3.0 (`docs/WHITEPAPER.md`) is generated from
the committed artifacts and checked in CI; its Appendix B lists what changed and why.

## On chain

- **Protocol v4** (`programs/pq-wallet`, ELF `8b1666ce…`, 51,296 bytes; on Devnet since December 16, 2026):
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
- Two fixes to the leaf-history scan found while reviewing the v3 delta (SR-59, SR-60 in `docs/SECURITY_REVIEW.md`),
  and one found by running the watcher on Devnet: the scan, the watcher and the web authority scanner could not read
  the SDK's own v1 transactions back from the RPC (SR-65); the watcher no longer exits on one failed pass (SR-66).
- `docs/deployment.json` is derived from the upgrade evidence and the chain (`pq-governance:devnet record-deployment`),
  and `docs/DEVNET.md` from the committed Devnet JSON (`npm run devnet:md`, checked in CI).
- Governance: mandatory upgrade rehearsal (LiteSVM in CI, and `rehearse-upgrade` on Devnet); `upgrade` and
  `handoff-to-squads` refuse unless their preconditions hold.
- Assurance: long fuzz campaign, `cargo-mutants` across the programs (through SBF + LiteSVM) and the crypto crates,
  4,096-sequence model campaigns, a build-guarded hand-written mutation check, and `docs/review/` for an outside
  reviewer. See `docs/assurance/`.
- Running stage 2 on Devnet found two more defects, fixed before the hand-off: the SDK's v1 default limit on loaded
  account data (256 KiB) could not load the Squads program (SR-67; now 4 MiB), and the operator scripts tracked
  leaves only in memory, so a leaf exposed in a failed preflight could have been signed again (SR-68; now a file-backed
  leaf store next to each seed file).
- Versions: SDK, web and extension `0.5.0`. The browser extension was rebuilt against the protocol v4 SDK
  (`apps/web/public/downloads/solana-pq-wallet-extension.zip`, SHA-256 in `SHA256SUMS.txt` next to it); it has no
  `SetEscapeDelay` screen, so its guardian escape stays off unless owner and guardian opt in with another v4 client.
- The production smoke test of the merged release found the enterprise scanner labelling PqV5's new authority (a
  Squads vault of PQ wallets) as a PQ wallet; fixed with a regression test (SR-69).
- README sections 6, 10 and 11 are generated from the committed artifacts (`scripts/render-readme.mjs`, checked in CI).
- The SDK and clients use `@solana/web3.js` 1.x; moving to `@solana/kit` is on the roadmap (it also closes SR-20).

## Devnet: what was run

Every step below was run on December 16, 2026 with the operator's approval, from `packages/sdk` (paths adapted to
where the keys live). Evidence: `docs/DEVNET.md`, `docs/pq-governance-evidence.json` (`upgradeRehearsals`,
`lastUpgrade`, `stage2`), `docs/self-governance-evidence.json`, `docs/deployment.json`.

| Step | Result |
|---|---|
| 0. Fetch the live ELF | `c6f4c2d5…`, 46,800 B, read-only |
| 1. `rehearse-upgrade` | passed on copy `C7qxB7ig…` (13 transactions, 2 attacks refused, copy closed). A first attempt (copy `CSEa5uwv…`) passed both upgrades, then failed a test transfer from an unfunded governance wallet; the script was fixed, the authority of that copy handed back with PQ + guardian and the copy closed |
| 2. `upgrade` | `ExtendProgram` +10,240 B: `48S3KV9d…`; PQ + guardian upgrade to `8b1666ce…`: `2o6oU7rtrv2e6mvK4MKAH73o2ek6rU8Z53jpT51Kz83YYja2a87w7fELfqKXwYPFbVLMB3SGGyGqcDsyviMW3142`; ProgramData read back to `8b1666ce…` |
| 3. `e2e:devnet` | 33 transactions against the v4 build, 6 attacks rejected with the named error, including the opt-in escape section; the relayer also refused a drain attempt off chain |
| 4. Stage 2 | Three PQ member wallets; governance multisig `95QqjuE9…` (2-of-3, time lock 86,400 s, vault `733bFXbP…`); a twin with time lock 0 (vault `9e95mgFb…`) that proposed, approved and executed a harmless SPL Memo signed by its vault; on the governance multisig the same proposal approved 2 of 2 and its execution refused on chain (`TimeLockNotReleased`); then the PQ + guardian hand-off `5fg1m4ACtqKCAis1Gj2RjoJdR24T1b7kj5qFV7qmLvuRhVBQFeWEaHugtNB1TotF5tY5WZgJQ6o4x4TooLhwub5W`. The operator chose to hand off on the twin's evidence instead of waiting 24 hours for the governance multisig's own execution. Proposal 1 of the governance multisig (the Memo) becomes executable 24 hours after its approval |

The commands, as written for the operator's machine:

```bash
# 0. Read-only: fetch the live ELF and check it against docs/deployment.json.
node ../../scripts/fetch-live-elf.mjs

# 1. Rehearsal on a throwaway copy of the live program (run).
PAYER_KEYPAIR=~/.config/solana/id.json SEEDS_FILE=~/keys/solana-pq-vault/pq-governance.json \
ELF_PATH=../../target/deploy/pq_wallet.so \
EXPECTED_SHA256=8b1666ceaf424f9aac7d1c9eb34ac99668a15de3c77fa27ed72ccdc222ae088d \
  npm run pq-governance:devnet -- rehearse-upgrade

# 2. Live upgrade of PqV5... (run); it also rewrites docs/deployment.json (record-deployment).
PAYER_KEYPAIR=~/.config/solana/id.json SEEDS_FILE=~/keys/solana-pq-vault/pq-governance.json \
ELF_PATH=../../target/deploy/pq_wallet.so \
EXPECTED_SHA256=8b1666ceaf424f9aac7d1c9eb34ac99668a15de3c77fa27ed72ccdc222ae088d \
CONFIRM_UPGRADE=PqV5rUyp4YAwKAwkoezzbZJaM5N4kZ1AkKyB9pW9Hsp \
  npm run pq-governance:devnet -- upgrade

# 3. Devnet evidence of the v4 build (run), with the local relay for the relayer section.
PAYER_KEYPAIR=~/.config/solana/id.json RELAY_URL=http://localhost:3000/api/relay npm run e2e:devnet

# 4. Stage 2 (run). Three PQ wallets and a 2-of-3 Squads multisig with a 24-hour time lock; a time-lock-0 twin that
#    executes a harmless proposal; the same proposal on the governance multisig, refused inside the time lock;
#    then the PQ + guardian hand-off of the upgrade authority to its vault.
#    Note: Squads v4 on Devnet is upgradeable by an Ed25519 key.
export SEEDS_FILE=~/keys/solana-pq-vault/self-governance.json PAYER_KEYPAIR=~/.config/solana/id.json
TIME_LOCK_SECONDS=86400 npm run self-governance:devnet -- setup
TWIN=1 npm run self-governance:devnet -- setup-twin
TWIN=1 npm run self-governance:devnet -- propose-memo
TWIN=1 npm run self-governance:devnet -- approve 1
TWIN=1 npm run self-governance:devnet -- execute 1
npm run self-governance:devnet -- propose-memo
npm run self-governance:devnet -- approve 1
npm run self-governance:devnet -- try-execute 1   # refused: TimeLockNotReleased
PAYER_KEYPAIR=~/.config/solana/id.json SEEDS_FILE=~/keys/solana-pq-vault/pq-governance.json \
SQUADS_SEEDS_FILE=~/keys/solana-pq-vault/self-governance.json \
CONFIRM_SQUADS_HANDOFF=PqV5rUyp4YAwKAwkoezzbZJaM5N4kZ1AkKyB9pW9Hsp \
  npm run pq-governance:devnet -- handoff-to-squads
```

From now on, upgrades go through `self-governance:devnet propose-upgrade` / `approve` / `execute` (24 hours), and
`propose-upgrade` refuses a build without a passing rehearsal. Then `pq-governance:devnet record-deployment` and
`npm run devnet:md` update the records.

## Not done, and why

See whitepaper Section 15.3 and the roadmap (Section 17.1): the three member seeds are held by one maintainer; no HSM, no
independent review, no `@solana/kit` migration, no n = 24 TypeScript signer.

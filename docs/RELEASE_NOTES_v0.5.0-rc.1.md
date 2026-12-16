# v0.5.0-rc.1: protocol v4, HSS/LMS build, rehearsed self-governance (release candidate)

Branch `release/v0.5.0`. A release candidate. On December 16, 2026, with the operator's approval, the Devnet program
`PqV5…` was upgraded from the v0.4.0 build (`c6f4c2d5…`) to this release's n = 16 build (`8b1666ce…`, protocol v4)
by its own PQ + guardian upgrade authority, after a rehearsal on a throwaway copy (see below). Nothing was deployed to
mainnet; the HSS/LMS and n = 24 builds are not deployed. This release answers a second external review of v0.4.0 and whitepaper 2.1, which found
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
- Versions: SDK, web and extension `0.5.0-rc.1`. The extension zip in `apps/web/public/downloads` was **not**
  rebuilt: it was built for protocol v3, and Devnet now runs v4 (the v4 program reads v3 states; the extension has no
  `SetEscapeDelay`, so its guardian escape is refused until the owner and guardian opt in with a v4 client).
- The SDK and clients use `@solana/web3.js` 1.x; moving to `@solana/kit` is on the roadmap (it also closes SR-20).

## Devnet: what was run, and what still needs the operator's approval

Steps 0 to 3 below were run on December 16, 2026 with the operator's approval, from `packages/sdk` (paths adapted to
where the keys live); step 4 was not run and still needs it. Evidence: `docs/DEVNET.md`,
`docs/pq-governance-evidence.json` (`upgradeRehearsals`, `lastUpgrade`), `docs/deployment.json`.

| Step | Result |
|---|---|
| 0. Fetch the live ELF | `c6f4c2d5…`, 46,800 B, read-only |
| 1. `rehearse-upgrade` | passed on copy `C7qxB7ig…` (13 transactions, 2 attacks refused, copy closed). A first attempt (copy `CSEa5uwv…`) passed both upgrades, then failed a test transfer from an unfunded governance wallet; the script was fixed, the authority of that copy handed back with PQ + guardian and the copy closed |
| 2. `upgrade` | `ExtendProgram` +10,240 B: `48S3KV9d…`; PQ + guardian upgrade to `8b1666ce…`: `2o6oU7rtrv2e6mvK4MKAH73o2ek6rU8Z53jpT51Kz83YYja2a87w7fELfqKXwYPFbVLMB3SGGyGqcDsyviMW3142`; ProgramData read back to `8b1666ce…` |
| 3. `e2e:devnet` | 33 transactions against the v4 build, 6 attacks rejected with the named error, including the opt-in escape section; the relayer also refused a drain attempt off chain |
| 4. Stage 2 | **not run; needs approval** |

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

# 4. NOT RUN, needs approval. Stage 2: three PQ wallets and a 2-of-3 Squads multisig with a 24-hour time lock,
#    then the PQ + guardian hand-off of the upgrade authority to its vault.
#    Note: Squads v4 on Devnet is upgradeable by an Ed25519 key.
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

See whitepaper Section 15.3 and the roadmap (Section 17.1): no stage-2 governance (needs approval), no HSM, no
independent review, no `@solana/kit` migration, no n = 24 TypeScript signer.

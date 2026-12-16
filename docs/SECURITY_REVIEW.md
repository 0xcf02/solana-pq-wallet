# Security Review: Solana PQ Wallet

> **What this document is.** A **Solana Audit Skill structured security review** produced with the
> `auditor-skill` methodology and checklists. It is **not** an audit by an independent third-party security firm,
> and it should not be read as one. Findings, severities and statuses below are the reviewers' own, recorded
> transparently so anyone can check them against the code.

| Field | Value |
|---|---|
| Review date | 2026-12-15 |
| Reviewed commit | `921c1ad2fdc193a0b4367b6294585d5ac79a679e` (`main`) |
| Program ID (Devnet) | `PqV5rUyp4YAwKAwkoezzbZJaM5N4kZ1AkKyB9pW9Hsp` |
| Methodology | Solana Audit Skill: [`solanabr/auditor-skill`](https://github.com/solanabr/auditor-skill) v7.6.1 (plugin commit `8eb73a2a041cb7ce4574676d50fd18a9e98b84b6`): scope-gated checklists, item-by-item verdicts, 1-10 severity scale, Rule 5b validation gate for every finding at severity 6 or above |
| Review type | Source-level review. Code was read-only during the pass, and nothing was built, deployed or executed against the target (see Coverage and limitations) |
| Third-party firm audit | **None.** This is not an independent third-party firm audit |
| Languages | Rust (Pinocchio 0.12, `no_std`, SBPFv3), TypeScript (SDK, Next.js 16 API routes, Manifest V3 extension) |
| Remediation | All five Medium findings (SR-01 to SR-05) **mitigated in release v0.3.1** (December 15, 2026), off-chain only: `programs/` and `crates/` unchanged, so the deployed program and the 36 Devnet transactions still apply. Each fix has regression tests that replay its exploit path (section 3, Appendix A) |
| Repository risk score | **4 / 10 (LOW)** after v0.3.1: no Critical, High or Medium finding is open; the highest open finding is severity 4. At the reviewed commit it was 6 / 10 (MEDIUM) |

## Contents

- [v0.5.0 addendum](#v050-addendum-2026-12-16-releasev050)
- [v0.4.0 addendum](#v040-addendum-2026-12-15-releasev040)
1. [Executive summary](#1-executive-summary)
2. [Scope](#2-scope)
3. [Findings: Medium](#3-findings-medium)
4. [Findings: Low](#4-findings-low)
5. [Findings: Informational](#5-findings-informational)
6. [Prior hardening log (v0.2.1, P1-P4)](#6-prior-hardening-log-v021-p1-p4)
7. [Known intentional design trade-offs](#7-known-intentional-design-trade-offs)
8. [Properties verified (no finding)](#8-properties-verified-no-finding)
9. [Maturity scorecard](#9-maturity-scorecard)
10. [Remediation roadmap](#10-remediation-roadmap)
11. [Coverage and limitations](#11-coverage-and-limitations)
12. [Appendix A: verification evidence](#appendix-a-verification-evidence)
13. [Appendix B: scope coverage](#appendix-b-scope-coverage)

---

## 1. Executive summary

**Verdict.** No Critical or High finding was found in any of the five layers. The on-chain program and the
cryptographic core have **no finding above severity 3**: account ownership, PDA derivation, signature domain
separation, replay protection and CPI authority all hold as designed. The five Medium findings are all
**off-chain**:

- Two in the SDK: leaf-history recovery, and trust in the relay's reply.
- One in the Devnet relayer: sponsored rent that the requester can recover.
- One in the browser extension: setup instructions can run with the fee payer's signer privilege.
- One in the governance helper: the PQ signature over an upgrade does not cover the buffer's contents.

None of them lets an outside attacker steal PQ-wallet funds without either a privileged position (relay or RPC
operator) or a user-side precondition. Each one is analysed in section 3.

**Remediation (v0.3.1).** All five Medium findings are **Mitigated** in release v0.3.1, with no on-chain change:

| ID | Fix | Regression tests |
|---|---|---|
| SR-01 | On-chain leaf-exposure scan before the first signature in a tree; deterministic (expiry 0) rotation intents; published rotations resumed from the chain | `packages/sdk/test/security-remediation.test.ts:45, 63, 80, 99, 114, 129, 140` |
| SR-02 | Relay replies verified against the submitted message and the relayer's signature; pending rotation cleared only once the epoch has advanced | `security-remediation.test.ts:164, 200` |
| SR-03 | Sponsored buffers and token accounts bound to a PQ wallet; created accounts must be initialized; rent budgets; cap on the relayer's simulated balance drop | `apps/web/test/relay-policy.test.ts:113, 126, 139, 148, 162` |
| SR-04 | Any dApp instruction listing the gas burner is refused; every setup instruction is reviewed and listed | `security-remediation.test.ts:237, 259` |
| SR-05 | Buffer authority must be the wallet PDA and its SHA-256 must match before an upgrade is signed; the hash is returned | `security-remediation.test.ts:291, 305` |

Each test was also run against the code with its fix removed, and failed (Appendix A).

**Safe to deploy?** The product is Devnet-only and experimental, which this review does not change.
**Before any mainnet use**, put the program's upgrade authority behind a threshold and a time lock, then freeze it
(SR-06: on Devnet it has been behind PQ + Guardian governance since v0.4.0), add CI (SR-21, done in v0.4.0) and
work through the Low findings of section 4 (the Medium findings SR-01 to SR-05 are mitigated in v0.3.1).

### Findings by severity and status

| Severity (scale) | Open | Mitigated | Acknowledged | Total |
|---|---|---|---|---|
| Critical (9-10) | 0 | 0 | 0 | **0** |
| High (7-8) | 0 | 0 | 0 | **0** |
| Medium (5-6) | 0 | 5 | 0 | **5** |
| Low (3-4) | 18 | 0 | 3 | **21** |
| Informational (1-2) | 28 | 0 | 1 | **29** |
| **Total (this review)** | **46** | **5** | **4** | **55** |
| Prior round: v0.2.1 P1-P4 (section 6) | 0 | 4 | 0 | 4 |

### Findings by layer

| Layer | Highest | Findings (M / L / I) |
|---|---|---|
| 1. On-chain program `programs/pq-wallet` | 3 | 0 / 2 / 3 |
| 2. Cryptographic core `crates/pq-xmss` | none | 0 / 0 / 0 (its signer's memory hygiene is folded into SR-33) |
| 3. TypeScript SDK `packages/sdk` | 6 | 3 / 5 / 6 |
| 4. Relayer and scanner API `apps/web` | 6 | 1 / 5 / 6 |
| 5. Browser extension `apps/extension` | 5 | 1 / 1 / 8 |
| Repository-wide (supply chain, CI, operations, deployment) | 4 | 0 / 8 / 6 |

Findings that touch two layers are counted once, under the layer they are filed against. The counts are the
findings of the review at `921c1ad`; the Medium findings of layers 3, 4 and 5 are mitigated in v0.3.1.

---

## v0.5.0 addendum (2026-12-16, `release/v0.5.0`)

**Self-assessed.** This addendum records what a second external review of v0.4.0 raised, what the project found while
answering it, and what changed. It is written by the project, rates with the same 1-10 scale, and is not a new
review; nothing after `v0.3.1` has been examined by anyone outside the project (`docs/review/README.md`).

| ID | Rating (self-assessed) | Area | Finding | Status in v0.5.0-rc.1 |
|---|---|---|---|---|
| SR-57 | 5 | Program (v3) | A `RotateRoot` signed by leaf 63 had no expiry and that leaf cannot be revoked, so a leaked, unlanded leaf-63 stage stayed landable for the whole epoch and replaced whatever rotation was pending. No takeover (installation needs a confirmation signed by the staged tree), but the owner's rotation could be undone once per leaked stage. | **Fixed (protocol v4, I7):** a leaf-63 stage can create but never replace a pending rotation unless 63 is the last leaf; other stages need an expiry. A first fix that required an expiry on every stage was reverted: it broke byte-identical retries and would let a restored device sign leaf 63 twice (whitepaper Section 5.4) |
| SR-58 | 6 | Program (v3) | `GuardianEscape` let the PQ seed alone remove any guardian after 7 days, on every hybrid wallet, with no monitoring: hybrid mode was not a second factor against a stolen PQ seed | **Fixed (protocol v4):** escape opt-in by owner and guardian (`SetEscapeDelay`), per-wallet delay of 1-365 days in cluster seconds, bound to the guardian; escape watcher in the SDK. A wallet that opts in still has a delay, not a second factor |
| SR-59 | 6 | SDK | The leaf-history scan ignored tags above `SetGuardian`: a leaf exposed by a failed `RevokeLeaves` or `GuardianEscape` on another device stayed invisible to a restored install, which could sign it again (WOTS reuse, forgery at about 2^29 median work) | **Fixed** with a regression test that fails on v0.4.0 |
| SR-60 | 5 | SDK | The scan stopped at the newest successful `RotateRoot`, which since protocol v3 only stages a tree; with a rotation pending, exposures of the current tree older than the stage were missed (same consequence as SR-59) | **Fixed** with a regression test that fails on v0.4.0 |
| SR-61 | 3 | Program (v3) | With a Squads vault as guardian the PQ signature is public in the Squads transaction account before execution, and a time lock longer than the expiry leaves an unspent leaf with a public signature | **Documented and tested**; `squadsGuardianExpiry` sizes the expiry; burning the leaf needs another Squads proposal |
| SR-62 | 4 | Governance | No rehearsal guarded the self-governed upgrade path: a build with a broken authorization path would have frozen the program and every wallet | **Fixed:** mandatory LiteSVM rehearsal against the live ELF in CI; Devnet `rehearse-upgrade`; `upgrade` refuses without both |
| SR-63 | 3 | Assurance tooling | `scripts/mutation-check.sh` did not check that a mutant built: one mutant crashed rustc and was credited as killed against a stale ELF | **Fixed:** build guard (new ELF required) and named-test guard; the mutant was rewritten and is killed |
| SR-64 | 3 | Crypto crate | `lms-verify` panicked (`split_at`, "mid > len") on a truncated multi-level HSS signature instead of returning `Malformed`; found by a test written to kill a cargo-mutants survivor. On chain a panic aborts the transaction, so no signature is accepted, but untrusted input must never panic. Present since the v0.4.0 prototype | **Fixed**, with truncation tests over every RFC vector and a new `hss_verify` fuzz target |
| SR-65 | 5 | SDK | The leaf-history scan, the escape watcher and the web authority scanner asked the RPC for transaction version 0 at most, but the SDK sends SIMD-0385 v1 transactions, which the RPC then refuses: a restored or new device could not sign for a wallet that had ever sent one (fail-closed, `HistoryScanError`), the watcher crashed before any alert (it is the mitigation for SR-58), and the scanner skipped v1 transactions without a trace. Found by running the watcher against the protocol v4 escape on Devnet | **Fixed**; the tests' fake RPC refuses versions above the stated one, and two regression tests fail on the old code |
| SR-66 | 2 | SDK tooling | The watcher exited on the first failed polling pass (for example an RPC rate limit), so a transient error stopped monitoring | **Fixed**: a failed pass is reported as a warning and retried with the cursor unchanged; `RPC_PACE_MS` paces reads |
| SR-67 | 4 | SDK | The v1 default loaded-accounts data limit (256 KiB) could not load the Squads v4 program (1,774,845 B of ProgramData on Devnet), so every PQ `Execute` into Squads failed on a real cluster; LiteSVM does not enforce the limit, so the composition tests passed. Found running stage 2 on Devnet | **Fixed**: default 4 MiB (the relayer's ceiling); the test fails on the old default |
| SR-68 | 4 | Operator scripts | The Devnet governance scripts tracked leaves in memory: a PQ signature that reached an RPC node in a failed preflight leaves no trace on chain, so the next run's history scan could not see it and would have signed that leaf again (one-time key reuse). Two such leaves occurred while running stage 2 | **Fixed** before any further signing: a file-backed leaf store next to each seed file (`scripts/file-store.ts`), and the exposed leaves recorded with `mark-exposed`; both messages were harmless, expired and single-use |
| SR-69 | 3 | Web (enterprise scanner) | The upgrade-authority scanner tried the "recent transactions call the PQ program" heuristic before the verified Squads derivation, so a Squads vault whose members are PQ wallets (PqV5's own authority since stage 2) was labelled "PQ Wallet PDA" with the wrong hand-off advice. Found in the production smoke test of v0.5.0 | **Fixed**: verified derivations first, heuristics last; derivations also read failed transactions and wrapper instructions (the vault's only transaction naming its multisig was the execution refused by the time lock), heuristics never do; a Squads v4 vault whose members all re-derive as PQ wallet PDAs is its own class (low exposure, nothing to migrate); two regression tests fail on the old code; checked against Devnet before deploying |
| SR-12 | 3 | Extension | unchanged: decrypted seed in session storage | **Open** |
| SR-20 | 3 | Supply chain | unchanged: advisories via `@solana/spl-token` 0.4 and `@solana/web3.js` 1.x | **Open**; the move to `@solana/kit` is on the roadmap |
| SR-06 | 6 → 4 on Devnet | Program ops | One maintainer held both governance factors, with no time lock | **Mitigated on Devnet (2026-12-16)**: the upgrade authority is a 2-of-3 Squads v4 multisig of PQ wallets with a 24 h time lock (stage 2). Residual: one maintainer holds all three member seeds; the members are wallets of the program they govern; Squads on Devnet is upgradeable by an Ed25519 key |

Errors in whitepaper 2.1 found by the same review (auth header size, Devnet counts, Table 13.1, Section 9.3's build,
Section 4's compatibility claim, the hook limit) are corrected in whitepaper 3.0, whose figures are now generated
from the artifacts and checked in CI.

## v0.4.0 addendum (2026-12-15, `release/v0.4.0`)

Protocol v3 changes the program, so the review's statement that the program had no finding above severity 3
is re-examined below. Ratings use the same 1-10 scale. This addendum is not a new review: it records the
status of the findings above, re-rates those whose impact was understated, and lists what the v0.4.0 work
found. Evidence is executable and runs in CI (`.github/workflows/ci.yml`).

| ID | Finding | v0.3.1 | Re-rated | v0.4.0 status | Evidence |
|---|---|---|---|---|---|
| SR-10 | `expiry_slot = 0` never expires | 3 | **5**: an unlanded intent could land at any later time | **Fixed on chain**: expiry mandatory except `RotateRoot` / `ConfirmRotation` / `RevokeLeaves`, at most 1,512,000 slots ahead | `protocol_v3.rs::expiry_is_mandatory_and_bounded_off_rotation`; mutant killed |
| SR-11 | `RotateRoot` without proof of possession | 3 | **6**: a client bug freezes the wallet for good | **Fixed on chain**: two-phase rotation, `ConfirmRotation` signed by the staged tree | `rotation_needs_proof_of_possession_of_the_new_tree`; mutant killed |
| SR-56 (new) | A failed transaction rolls back its spent bit while its PQ signature stays public; it can land later, and re-signing the leaf enables a forgery (median 2^29 hashes, `docs/assurance/forgery-after-reuse.json`) | - | **6** | **Fixed**: `RevokeLeaves` burns any leaf on chain from any device; bounded expiry | `revoked_leaf_kills_a_leaked_signature`; SDK `exposedLeaves()` / `revokeLeaves()` |
| SR-14 | Rotation retries: no lock, pending store optional | 3 | **5**: concurrent rotations can sign two digests on leaf 63 | **Fixed**: `rotateRoot` holds a lock and requires a pending store | `protocol-v3.test.ts` (SR-14) |
| SR-16 | Leaf reservation not atomic across hosts | 3 | **6**: two hosts can sign two digests on one leaf | **Fixed** for stores with `compareAndSet`; single-host stores documented; leaks bounded by `RevokeLeaves` | `protocol-v3.test.ts` (SR-16 shows the lost update without CAS) |
| SR-09 | Relayer counters per instance, check-then-charge | 4 | 4 | **Fixed**: atomic reserve / release, Redis REST store shared across instances, IPv6 /64 keys | `apps/web/test/rate-store.test.ts`; PoC mutant killed |
| SR-06 | Program upgrade authority is one Ed25519 key | 4 (ack.) | **6** on Devnet, Critical on mainnet | **Mitigated on Devnet**: the authority of `PqV5…` is the PQ + Guardian wallet `E4tpG1EZ…HQoj` of the program itself (hybrid: XMSS + Ed25519 guardian), hand-off tx `3tTUu9ft…`. An Ed25519-only upgrade and a PQ signature without the guardian were both refused on chain, and a PQ + guardian self-upgrade to the identical ELF landed, after a full rehearsal on a copy. Residual: no time lock, and one maintainer holds both factors. A threshold with a time lock (Squads of PQ wallets) and a freeze remain the mainnet gate | `docs/DEVNET.md` (Program self-governance); `docs/pq-governance-evidence.json`; `docs/GOVERNANCE.md` |
| SR-21 | No CI | 3 | 3 | **Fixed** | `.github/workflows/ci.yml` |
| SR-24 | No fuzz / property tests | 3 | 3 | **Fixed** | `policy_props.rs`, `bitmask_model.rs`, `fuzz/`, `docs/assurance/` |
| SR-26 | In-place upgrade strands state | 3 (ack.) | 3 | **Fixed for v2 → v3** (same layout, lazy relabel; v1 and unknown versions refused explicitly) | `v2_state_is_read_and_relabeled_v3` |
| SR-45 | `measure()` caps transaction version at 0 | 1 | 1 | **Fixed** (version 1 for v1) | `client.ts` |
| SR-47 | No events on key transitions | 2 | 2 | **Fixed**: `sol_log_data` on stage, confirm, revoke, guardian set, escape | `key_management_transitions_emit_events` |
| SR-50 | No verifiable build | 2 | 2 | **Fixed** (pinned rebuild from `git archive`, on-chain comparison; CI checks the hash on a clean runner) | `scripts/verify-build.sh` |
| SR-01..05 | Medium findings (fixed in v0.3.1) | 5-6 | unchanged | **Executable PoCs**: each fix reverted makes its exploit test fail | `scripts/poc-check.mjs`, `docs/assurance/pocs.txt` |

Found during the v0.4.0 work:

- **Benchmark nondeterminism (Info).** The v0.3.1 benchmark signed to random destinations, so its published means
  were one random draw (a rerun of the same ELF moved the SOL-transfer mean from 42,728 to 41,089 CU). Fixed:
  seeded keys, pinned clock, ELF hash recorded, CI regenerates and compares.
- **v1 defaults (design note).** SIMD-0385 defaults an unset v1 compute-unit limit to 0 and loaded-data limit to
  32 KiB; every v1 transaction must set both. The SDK and relayer do.
- **Program change surface.** New code paths (pending account creation from the wallet PDA, close and refund,
  hook forwarding, escape timer) have no finding in the mutation, property and fuzz checks, but have not been
  through an independent review; they are the first items of the audit scope in `docs/WHITEPAPER.md` §17.2.

Unchanged open items include SR-07, SR-08, SR-12, SR-13, SR-15, SR-17 to SR-20, SR-22, SR-23, SR-25 and the
Informational findings.

## 2. Scope

| # | Layer | Paths reviewed |
|---|---|---|
| 1 | On-chain Pinocchio SBPFv3 program | `programs/pq-wallet/src/**` (all 7 instruction files, `state.rs`, `error.rs`, `lib.rs`); `programs/governed-demo/src/lib.rs` |
| 2 | Cryptographic core | `crates/pq-xmss/src/lib.rs`, `crates/pq-xmss/src/signer.rs`, `crates/pq-xmss/examples/vectors.rs`, `packages/sdk/test/vectors.json` |
| 3 | TypeScript SDK | `packages/sdk/src/**` (19 files), tests for coverage reference |
| 4 | Paymaster / relayer and scanner API | `apps/web/src/app/api/relay/route.ts`, `apps/web/src/app/api/scan/route.ts`, `apps/web/src/lib/relay-policy.ts`, `relay-metering.ts`, `authority-scanner.ts`, `next.config.ts`, `vercel.json`; spot-check of `components/**` and `app/**` |
| 5 | Browser extension (MV3) | `apps/extension/src/**`, `static/manifest.json`, `static/popup.html`, `build.mjs` |
| - | Repository-wide | manifests and lockfiles, git history, `.gitignore`, deployment scripts, `docs/DEVNET.md` |

**Out of scope:** `apps/mobile` (only its lockfile was put through `npm audit`), the hosted Vercel and Devnet
runtime state (no RPC was queried), and third-party programs reached through `Execute`.

---

## 3. Findings: Medium

### SR-01: Leaf history is device-local; after a restore or storage loss the SDK re-signs a publicly failed leaf

| Field | Value |
|---|---|
| Severity | **6, Medium** (impact 9, full wallet takeover; rated 6 for likelihood, see Attacker model) |
| Layer / language | SDK / TypeScript |
| Location | `packages/sdk/src/leaf-tracker.ts:230-233`, `packages/sdk/src/client.ts:131`, `packages/sdk/src/client.ts:188-205`; guidance at `README.md:624-627` (line numbers at `921c1ad`) |
| Status | **Mitigated** in v0.3.1 (see Remediation below) |

**Description.** The program sets a leaf's spent bit only when the transaction succeeds
(`programs/pq-wallet/src/instructions/mod.rs:153`). When a PQ transaction lands but fails, its full WOTS+
signature is public and its leaf stays unspent. The only record of that leaf is the client's local `attempted`
set, which is lost in three cases:

- a seed restored or imported on a new install;
- cleared extension or app storage;
- a restart of any integration that uses the default `MemoryLeafTracker` (`client.ts:131`).

`pickNextLeaf` then returns the **lowest** leaf that is neither spent nor attempted (`leaf-tracker.ts:232`), which
is exactly the leaf the failed transaction left behind. Leaf reuse is therefore deterministic, not a matter of
chance.

The README already lists "restored without its history" as a limitation. Its advice, "after a restore, rotate
first", is unsafe in one case. If a `RotateRoot` intent for the current epoch was already published but did not
land, the restored device signs leaf 63 again with a different `expirySlot` (`client.ts:192, 204`). Two
leaf-63 signatures allow a forged `RotateRoot` to an attacker's root.

**Exploit path (structured narrative).**
1. Alice's `TransferSol` on leaf *L* passes simulation but fails on chain (for example, the balance changed
   between simulation and execution). Signature `S1` is public; bit *L* stays 0.
2. Alice restores her seed in a fresh extension and sends a new action. The SDK picks leaf *L* again and
   produces `S2` over a different digest.
3. An attacker holding `S1` and `S2` combines them: for each of the 35 chains, they can advance from the lower of
   the two revealed positions. A forged digest whose base-16 digits, checksum included, are all at or above
   those positions takes about 2^29.6 SHA-256 trials at the median (estimated by the reviewer), about one GPU-second.
4. The attacker lands a forged `TransferSol` (or `RotateRoot`) on leaf *L* **before** `S2` lands, or after `S2`
   also fails. Result: the wallet is drained or taken over.

**Reachability (Rule 5b).** Entry points are `transferSol` / `execute` / `transferToken` / `setGuardian` /
`rotateRoot` after a tracker reset. Guard analysis: `reserve` excludes only `state.spent` and the local set
(`client.ts:191`). Nothing consults chain history, and the on-chain `LeafAlreadySpent` check does not fire
because the bit is 0. Hybrid mode (`mod.rs:124-127`) blocks the forged transaction unless the guardian co-signs.
**Reachable.**

**Math / state bounds.** WOTS+ with w = 16 and len = 32 + 3 (`crates/pq-xmss/src/lib.rs:229-246`). Two
signatures on one leaf reveal, for every chain, the minimum of the two digit positions. A random 128-bit digest
dominates both with a probability of roughly 2^-29.6 at the median pair. One signature alone is safe: the
checksum forces any increase in a message digit to decrease a checksum digit.

**Attacker model.** All three preconditions are needed:

1. A failed-but-landed (or otherwise observed) PQ signature exists in the current tree. Both the relay
   (`route.ts:207-212`) and the SDK's own sends simulate first, so this needs a failure that only happens on chain.
2. The victim's local leaf state is lost.
3. The attacker either sees `S2` before it lands (the relay operator, the RPC node, or the current leader), or
   `S2` also fails on chain.

In practice that means a privileged interceptor or a double failure, plus a victim-side state loss, and no
guardian. That likelihood is why the rating is 6 rather than 9.

**Recommendation.**
- Rebuild the attempted set from chain history before the first signature on a device. `getSignaturesForAddress(state)`
  includes failed transactions, so parse their auth headers for (epoch, leaf). Refuse to sign while that scan is
  incomplete.
- Make rotation idempotent across devices: sign `RotateRoot` on leaf 63 with `expirySlot = 0` and the
  seed-derived next root. The guardian is not part of the digest, so every device produces byte-identical
  bytes, and landing it early can only move the owner to their own next tree.
- Remove the silent `MemoryLeafTracker` default, or make it opt-in with an explicit "ephemeral" flag.
- Update `README.md:624-627` so "rotate first" names the history scan as its prerequisite.

**Remediation (v0.3.1).**
- **History scan before signing.** `PqWalletClient.nextAuth` and `rotateRoot` call `syncLeafHistory`
  (`packages/sdk/src/client.ts:219`) before reserving a leaf in a tree they have not scanned. `scanLeafExposures`
  (`packages/sdk/src/history.ts:72`) walks `getSignaturesForAddress(state)` from newest to oldest, failed
  transactions included, back to the successful `RotateRoot` that installed the current tree, and parses every
  PQ instruction on the state PDA. A leaf counts as exposed only if its signature elements lie on this wallet's
  WOTS+ chains for that leaf (`XmssKeypair.revealedDigits`, `packages/sdk/src/xmss.ts:245`). Look-alike
  instructions that anyone can submit to fail are therefore ignored and cannot burn the wallet's leaves. Exposed
  leaves are marked as attempted, and completion is stored with the leaf record (`historySynced` /
  `markHistorySynced`, `packages/sdk/src/leaf-tracker.ts:62-63`). A restore or cleared storage therefore scans
  again, and so does a fresh `MemoryLeafTracker`, which makes the in-memory default safe. Any RPC failure throws
  `HistoryScanError` before anything is reserved or signed.
- **Deterministic rotation.** Rotations are signed with expiry 0 (`client.ts:274`). The digest then depends
  only on the seed, the tree and the leaf, so any device re-signs byte-identical bytes on leaf 63. A failed
  rotation found by the scan is stored as the pending intent and resent byte for byte. A leaf-63 signature over a
  different digest (a v0.3.0 intent that expired) is never re-signed: the rotation moves to fallback leaf 61. The
  guardian account is rebuilt on resend, because it is not part of the digest (`pendingToInstruction`,
  `client.ts:574`).
- **Guidance.** `README.md` section 16 ("Restoring a seed", "Rotation retries") describes the scan, its limit and
  the rotation behaviour.
- **Regression tests** (`packages/sdk/test/security-remediation.test.ts`):
  - `:45` a restored device skips the leaf exposed by a failed transaction (the exploit path above);
  - `:63` look-alike instructions from other keys are ignored;
  - `:80` a second device re-signs leaf 63 byte for byte;
  - `:99` a published, unlanded rotation is resumed from the chain;
  - `:114` an expired v0.3.0 leaf-63 rotation leads to fallback leaf 61;
  - `:129` an unreadable history aborts before anything is reserved;
  - `:140` the scan runs once per tree and is persisted.
- **Residual.** A signature that never reached the chain (dropped, or withheld by a relay) cannot be recovered
  after a restore. Two devices used at the same time still cannot see each other's attempts. Both are documented
  in the README. The scan costs one `getTransaction` per transaction on the state PDA in the current tree;
  someone sending failing transactions that name the state can make it slower, but cannot make it mark a leaf.
  The scan was exercised against an RPC fake that returns web3.js response shapes, not against live Devnet
  history.

---

### SR-02: The relay's reply is not authenticated; a fake confirmation can lock a wallet out of rotation

| Field | Value |
|---|---|
| Severity | **6, Medium** (permanent freeze; needs a malicious relay operator) |
| Layer / language | SDK / TypeScript |
| Location | `packages/sdk/src/relay.ts:153-167`, `packages/sdk/src/client.ts:381-391`, `packages/sdk/src/client.ts:292-294` (line numbers at `921c1ad`) |
| Status | **Mitigated** in v0.3.1 (see Remediation below) |

**Description.** `RelayFeePayer.submit` returns whatever `signature` and `transaction` the relay sends back,
without checking that the bytes carry the message the client submitted, or that the signature belongs to them.
`confirmWithRebroadcast` then polls the status of that signature. If the relay returns the signature of an
unrelated confirmed transaction, the client treats the rotation as landed and `rotateRoot` clears the pending
intent (`client.ts:294`).

**Exploit path.**
1. A wallet has used its regular leaves (0-60) and calls `rotateRoot` through a relay that is malicious or
   compromised.
2. The relay withholds the transaction and replies with an unrelated confirmed signature. The pending intent is
   cleared, and leaf 63 stays marked as attempted.
3. Each retry reserves a fresh leaf (61, then 62) and is withheld the same way.
4. The fourth attempt finds no unused leaf ("no unused one-time key can sign a rotation", `client.ts:196-202`).
   The withheld intents expire after `ROTATION_EXPIRY_SLOTS`. Recovery then needs manual tracker surgery.
   Without it, the wallet can no longer rotate or act.

**Reachability.** `submit` is used for every relayed send (`client.ts:381`). There is no comparison between the
returned `raw` and the submitted `wire`. **Reachable** for a relay operator, or for anyone who can tamper with
the relay's reply.

**Math / state bounds.** The rotation candidates are leaf 63 plus fallback leaves 61 and 62
(`constants.ts:29`, `client.ts:191-194`). Three fake confirmations exhaust them.

**Attacker model.** Requires the relay operator (a party trusted for availability, which the threat model
already allows to "censor or delay"). The impact goes beyond that model: it turns a delay into a permanent
freeze. No profit, griefing only. **Requires privilege**, rated 6.

**Recommendation.**
- In `submit`, deserialize `out.transaction` and require that its message equals the submitted message, that
  `out.signature` is its fee-payer signature, and that every local signature is unchanged.
- Clear a pending rotation only after `fetchState()` shows the epoch has advanced, never on a reported
  confirmation alone.

**Remediation (v0.3.1).**
- **Reply verification.** `RelayFeePayer.submit` passes every reply through `verifyRelayReply`
  (`packages/sdk/src/relay.ts:204`; called at `:171`). The returned transaction must deserialize, its message must
  be byte-identical to the submitted one, and its first signature must be the relayer's and verify. Every
  signature the client added must be unchanged, all signatures must verify, and the reported signature must be
  that fee-payer signature. Confirmation is then polled on the client's own RPC connection for that signature
  only.
- **Clearing a pending rotation.** `rotateRoot` clears its pending intent only in `confirmRotation`
  (`packages/sdk/src/client.ts:377`), after `fetchState()` shows the epoch has advanced. Otherwise it keeps the
  intent and throws. Because rotations are deterministic (SR-01), every retry resends the same leaf-63 bytes, and
  fallback leaves 61 and 62 are never consumed by withheld rotations.
- **Regression tests** (`packages/sdk/test/security-remediation.test.ts`):
  - `:164` replies are rejected for an unrelated signature, another transaction, a foreign fee payer or a forged
    signature, both directly and through `RelayFeePayer.submit`;
  - `:200` four rotations through a submitter that withholds every transaction and reports success, while the
    RPC reports "confirmed": all four resend the same leaf-63 bytes, the intent is kept, leaves 61 and 62 stay
    unused, and the rotation completes once the transaction really lands.
- **Residual.** A relay can still censor or delay a transaction, as the threat model already allows.

---

### SR-03: The Devnet relayer sponsors rent that the requester can recover, with no lamport budget

| Field | Value |
|---|---|
| Severity | **6, Medium** (Devnet: the relay's balance can be drained, which stops sponsorship for every user; the same policy signing on mainnet would rate **High (8)**) |
| Layer / language | Relayer / TypeScript |
| Location | `apps/web/src/lib/relay-policy.ts:130-149`, `apps/web/src/lib/relay-policy.ts:154`, `apps/web/src/app/api/relay/route.ts:191-218` (line numbers at `921c1ad`) |
| Status | **Mitigated** in v0.3.1 (see Remediation below; the fix is not yet deployed to the live relayer) |

**Description.** The policy sponsors a transaction with **no** PQ instruction as long as it contains any
loader-v3 instruction (`relay-policy.ts:154`). `InitializeBuffer` checks only that the relayer is not the buffer
or its authority (`:143-144`); it never requires the authority to be a PQ wallet. That contradicts the published
policy line "the PQ wallet becomes the buffer authority" (`:58`). Associated-token-account creation accepts any
owner (`:145-149`).

**Exploit path.**
1. Without an API key, an attacker submits one transaction with six instructions:
   - `CreateAccount` of a 64-byte loader-v3 buffer, funded by the relayer at the rent-exempt minimum;
   - `InitializeBuffer` naming the attacker as authority;
   - four ATA `Create` instructions for accounts the attacker owns, with the relayer as rent payer.
2. The transaction passes the policy and simulation, and the relayer signs it.
3. The attacker closes the buffer (loader-v3 `Close`) and the four token accounts, and keeps the rent.

**Reachability.** `POST /api/relay` with no PQ instruction. The per-wallet and `Initialize` budgets do not apply
(`route.ts:189-196`), so only the transaction-count limits remain. **Reachable, permissionless.**

**Math / state bounds.** The rent recovered per transaction is about 3.5 M lamports on Devnet (one 64-byte buffer
plus four 165-byte token accounts, using the live rates the code records: 659,200 lamports for 128 bytes and
754,475 for a token account). The limits count transactions, not lamports:

- 40 transactions per IP per 10 minutes, about 0.84 SOL per hour per IP;
- 600 transactions per hour per server instance, about 2.1 SOL per hour per instance.

**Attacker model.** No capital needed. On Devnet the gain has no value, so the effect is griefing: once the
relayer's balance is gone, sponsorship and drips stop for every evaluator. The same code on mainnet would be
direct, repeatable theft, which is why it must be fixed before any mainnet relay.

**Recommendation.**
- Require that every sponsored loader-v3 buffer is initialized in the same transaction with a PQ wallet PDA as
  its authority, and that ATA creation appears only next to a PQ `TransferToken` that uses that account.
- Add a lamport budget (per IP, per API key, global) over all rent the relayer pays.
- Reject any transaction whose simulated relayer balance drops by more than the fee plus the budgeted rent.

**Remediation (v0.3.1).**
- **Buffer binding.** `InitializeBuffer` is sponsored only if its authority is a PQ wallet PDA
  (`apps/web/src/lib/relay-policy.ts:215`). The proof is either a PQ-signed action of that wallet in the same
  transaction (`pqActors`, `:118`), or its state PDA listed as a third account, which the route reads on chain and
  re-derives the wallet PDA from (`bufferAuthorityStates`, `:138`; `apps/web/src/app/api/relay/route.ts:198`).
  The SDK's `initializeBufferIx(buffer, authority, state)` adds that account. The loader reads only its first two
  accounts: a read-only Devnet simulation of `CreateAccount` plus a three-account `InitializeBuffer` succeeded.
- **Initialization.** Every account the relayer funds must be initialized as a buffer in the same transaction
  (`relay-policy.ts:240`), because anyone can close an uninitialized loader-v3 account and take its rent.
- **Token accounts.** An associated-token-account creation is sponsored only for a PQ wallet acting in the
  transaction, or for the destination of its PQ-signed `TransferToken` (`relay-policy.ts:228`).
- **Rent budgets.** Sponsored rent (`sponsoredRentLamports`, `:251`) is charged to per-IP (0.02 SOL per hour) and
  global (0.25 SOL per hour) budgets, after simulation passes (`route.ts:235`).
- **Balance-drop cap.** The route reads the relayer's balance, simulates with the relayer's account in the
  post-state, and rejects any transaction that takes more than its fee plus the rent above, or 0.01 SOL in any case
  (`checkRelayerOutflow`, `relay-policy.ts:269`; `route.ts:251-258`). A read-only Devnet simulation confirmed the
  response shape: the simulated drop equals the rent plus the base fee exactly.
- **Regression tests** (`apps/web/test/relay-policy.test.ts`):
  - `:113` the exploit transaction above (attacker buffer authority plus four attacker ATAs) is refused, as is
    each half;
  - `:126` buffer authority must be proven by its own state or a PQ action;
  - `:139` uninitialized funded accounts are refused;
  - `:148` ATA owners and `TransferToken` destinations;
  - `:162` rent counting and the outflow cap.
- **Residual.** An attacker who controls a PQ wallet can still have the relayer fund that wallet's own state,
  buffers and token accounts, then recover the rent with PQ-signed `Execute` closes. Each close spends a one-time
  key, and the rent budgets above bound the total. The budgets are per server instance, in memory (SR-09). The live
  relayer runs the v0.3.0 policy until the next deployment.

---

### SR-04: Extension setup instructions can use the gas burner as a signer, and are never inspected

| Field | Value |
|---|---|
| Severity | **5, Medium** |
| Layer / language | Extension / TypeScript |
| Location | `apps/extension/src/background.ts:156-176`, `:234`, `:262`; `packages/sdk/src/client.ts:353-366` (line numbers at `921c1ad`) |
| Status | **Mitigated** in v0.3.1 (see Remediation below) |

**Description.** `planDappTransaction` keeps the instructions before the wallet instruction as "unsigned setup
instructions paid by the gas burner". It rejects extra signers only by the signer flag the **dApp** declared
(`background.ts:168-175`). A dApp can name the burner's address as a *non-signer* account. `buildTx` then makes
the burner the fee payer, and the fee payer is always a signer of the message, so the instruction runs with
signer privilege on the burner. The approval screen reviews only the wallet instruction.

**Exploit path.** A connected site requests `[System.Transfer(burner → attacker, all), Execute(...)]` or
`System.Assign(burner, X)`. The user sees "1 unsigned setup instruction" and approves the benign wallet
instruction. The burner is drained, or reassigned so that it can no longer pay fees, which breaks every later
extension action until the burner is replaced.

**Impact.** Only the burner's fee balance is at risk (Devnet, a few cents). The PQ wallet's funds cannot be
reached this way, because the wallet PDA signs only through a PQ `Execute`. Needs the user's approval of a
connected site's request.

**Recommendation.** Reject any setup instruction that references the burner (or the fee payer) in any position,
run `inspectWalletInstruction`-style grading on setup instructions too, and list them on the approval screen.

**Remediation (v0.3.1).**
- **SDK planner.** Planning moved into the SDK as `planDappTransaction(walletAddress, instructions, feePayer)`
  (`packages/sdk/src/dapp.ts:56`). It refuses any instruction, setup or wallet instruction, that lists the fee
  payer in any position, whatever signer flag the dApp declared. It also still refuses extra signers, missing or
  multiple wallet instructions, and trailing instructions. Compute Budget instructions are dropped.
- **Setup review.** Every setup instruction is graded with `inspectWalletInstruction`, and `describeSetup`
  (`:104`) lists one line per setup instruction.
- **Extension.** The extension plans with the burner's address (`apps/extension/src/background.ts:158`) and shows
  those lines on the approval screen (`:219`). The check runs again on the bytes being signed.
- **Regression tests** (`packages/sdk/test/security-remediation.test.ts`):
  - `:237` a non-signer `System.Transfer` from the burner, an `Assign` of the burner, and the burner inside the
    wallet instruction are all refused;
  - `:259` setup instructions are reviewed and listed, and extra signers and trailing instructions stay refused.
- **Residual.** Setup instructions still run without review gating when they do not touch the burner. They carry
  no signature of the user's, so they cannot move the PQ wallet's or the burner's funds.

---

### SR-05: A PQ-signed program upgrade covers the buffer's address, not its contents

| Field | Value |
|---|---|
| Severity | **5, Medium** |
| Layer / language | SDK (governance) / TypeScript |
| Location | `packages/sdk/src/governance.ts:218-220` (flow: `packages/sdk/scripts/governance-devnet.ts:112-121, 173-174`; line numbers at `921c1ad`) |
| Status | **Mitigated** in v0.3.1 (see Remediation below) |

**Description.** `PqUpgradeAuthority.upgrade(program, buffer, spill)` PQ-signs loader-v3 `Upgrade` over the
buffer's *address* only. The documented flow writes the ELF with an Ed25519 key, then hands the buffer authority
to the wallet PDA. Whoever controls that staging key can rewrite the buffer before the handoff. That is the very
class of key the product assumes can be broken. The SDK never reads the buffer before signing, so the
"PQ-governed" upgrade deploys whatever the staging key left there.

**Recommendation.** Add `expectedElfSha256` to `upgrade()`. Before reserving a leaf, fetch the buffer and require:

1. tag 1 (buffer) and `authority == wallet PDA`, so the contents are immutable from then on;
2. `sha256(data[37..37 + elfLen]) == expectedElfSha256`.

Show the hash on the approval screen.

**Remediation (v0.3.1).**
- **Checks before signing.** `PqUpgradeAuthority.upgrade(program, buffer, spill, { expectedSha256 })`
  (`packages/sdk/src/governance.ts:285`) calls `verifyBuffer` (`:261`) before any leaf is reserved. Through
  `inspectBuffer` (`:224`), the account must be owned by loader-v3 and decode as a buffer. Its authority must be
  the wallet PDA, so no Ed25519 key can still `Write` to it. Its SHA-256 (the bytes after the 37-byte header)
  must equal `expectedSha256` when one is given.
- **Returned hash.** The result carries `bufferSha256` and `bufferElfBytes`, so an operator can compare them
  with the audited ELF; `verifyBuffer` also previews them before signing.
- **Devnet script.** `packages/sdk/scripts/governance-devnet.ts` now passes the v2 ELF's hash.
- **Regression tests** (`packages/sdk/test/security-remediation.test.ts`):
  - `:291` a buffer still controlled by the staging key is refused, with no leaf reserved and nothing sent;
  - `:305` a hash mismatch is refused; the matching hash, in any case, is accepted and returned.
- **Residual.** The hash proves what is deployed, not that the ELF is safe: comparing it with an audited,
  reproducible build (SR-50) remains the operator's step.

---

## 4. Findings: Low

| ID | Sev | Layer | Location | Finding | Recommendation | Status |
|---|---|---|---|---|---|---|
| SR-06 | 4 | Program ops | `docs/deployment.json:5`; `packages/sdk/scripts/deploy-program.ts:170, 177, 215`; `README.md:636-638` | The Devnet program's own upgrade authority is a single Ed25519 key, which also pays deploy fees. Whoever holds it can replace the program and drain every vault (impact 8 on mainnet). | Before mainnet: hand the authority to a PQ wallet PDA in hybrid mode with a timelock (the `governed-demo` flow), then freeze. | **Mitigated** in v0.4.0 on Devnet: PQ + Guardian wallet of the program holds the authority (v0.4.0 addendum); time lock and freeze still open |
| SR-07 | 4 | SDK | `packages/sdk/src/swap-fee.ts:196-235` | `checkJupiterBuild` checks the program id, fee bps, route length, the fee account's presence and size, but not slippage, amount, mints, minimum output or destination against the quote; it does not pin the fee account's position. | Compare every decoded field with the quote and pin the fee-account index. | Open |
| SR-08 | 4 | Relayer | `apps/web/src/app/api/relay/route.ts:257-291` | The 0.02 SOL drip is limited per IP only (3 per hour), with a check-then-send race and no global or per-wallet budget. A wallet can move the drip out with a sponsored transfer and be dripped again until the 0.5 SOL floor. | A global drip budget; at most one drip per wallet per day; reserve before awaiting. | Open |
| SR-09 | 4 | Relayer | `route.ts:74`, `:113`, `:191-218` | The rate limits live in memory per serverless instance and are checked before the awaits but charged after, so concurrent requests overshoot. One transaction with 6 `Initialize` passes a cap of 3. IPv6 is not grouped by /64, and `x-forwarded-for` is trusted. The global caps let one client lock out everyone for an hour. | A shared atomic store (for example, KV); reserve before awaiting; compare `count + inits > max`; per-/64 keys. | Open |
| SR-10 | 3 | Program | `programs/pq-wallet/src/instructions/mod.rs:106`; `packages/sdk/src/wallet.ts:128` | `expiry_slot = 0` (and `u64::MAX`) never expires. A signed intent that never lands stays valid until its leaf is spent or the tree rotates. The client defaults to 300 slots, but the low-level `PqWallet` API defaults to 0. | Optionally enforce `0 < expiry <= slot + MAX_HORIZON` in a future program version; make `expirySlot` mandatory in the low-level API. Since v0.3.1 the client signs `RotateRoot` with expiry 0 on purpose (SR-01 remediation), so such a horizon must exempt `RotateRoot`. | Open |
| SR-11 | 3 | Program | `programs/pq-wallet/src/instructions/rotate_root.rs:31-39` | `RotateRoot` installs any signed new root without proof that the owner can sign with it, unlike `SetGuardian`, which requires proof of possession (`set_guardian.rs:50`). A client bug could rotate to an unusable tree and freeze the vault. | Require a signature from a leaf of the new tree over the transition, or keep it client-side with an SDK self-check before signing. | Open |
| SR-12 | 3 | Extension | `apps/extension/src/background.ts:302-315` | No idle auto-lock: the decrypted seed stays in session storage until the browser closes. | Auto-lock with `chrome.alarms` and `chrome.idle`, and clear the cache. | Open |
| SR-13 | 3 | SDK + extension | `packages/sdk/src/budget.ts:76-90`; `apps/extension/src/background.ts:261-262` | Hybrid mode is not handled on two paths. The byte-size estimate omits the guardian account, and web3.js throws "unknown signer". The extension's dApp path calls `execute` without the guardian, so a hybrid wallet burns a leaf on a transaction certain to fail. | Add the guardian to the Execute keys and signers, or refuse before reserving a leaf. | Open |
| SR-14 | 3 | SDK | `packages/sdk/src/client.ts:273-306` | Rotation retries waste leaves: a guardian change discards a still-valid intent, `rotateRoot` takes no lock, and custom trackers may lack the pending store. | Lock `rotateRoot`; keep the intent across guardian changes; require the pending store. | Open (v0.3.1 keeps the intent across guardian changes and makes rotation deterministic; the lock and the required pending store remain) |
| SR-15 | 3 | SDK | `packages/sdk/src/client.ts:340-344` | `sendAction` broadcasts hand-built actions on an already-attempted leaf (`markAttempted` is idempotent and does not compare digests). | Record the digest per leaf and refuse a different digest on the same leaf. | Open |
| SR-16 | 3 | SDK | `packages/sdk/src/leaf-tracker.ts:75-89, 206-213` | A `KeyValueStore` shared by several processes or hosts is not atomic. The lock covers one runtime (and Web Locks one origin). | Add compare-and-set to the store interface, or document "single host only". | Open |
| SR-17 | 3 | Relayer | `route.ts:99-107`, `:176-180` | An attacker-chosen account size triggers an RPC call and a never-expiring cache entry before the policy check runs. | Check the size before fetching rent; bound the cache. | Open |
| SR-18 | 3 | Web | `apps/web/next.config.ts:6-11` | No CSP, `frame-ancestors` / `X-Frame-Options`, `nosniff` or `Referrer-Policy`, so the Playground can be framed (clickjacking). | Add the headers. | Open |
| SR-19 | 3 | Web | `apps/web/src/components/Playground.tsx:242, 251, 271, 285` | The Playground keeps the PQ master seed, the guardian's Ed25519 secret key and the burner key in plaintext `localStorage` (no XSS sink found). | Keep as a disclosed Devnet demo; never reuse for real funds. | **Acknowledged** (Devnet demo) |
| SR-20 | 3 | Supply chain | `package-lock.json` | `npm audit`: 0 critical, 3 high, 6 moderate. The highs are `bigint-buffer` 1.1.5 (GHSA-3gc7-fjrx-p6mg) via `@solana/spl-token` 0.4.x, plus transitive web3.js 1.x dependencies. No exploit path found. Known-compromised releases (axios 1.14.1/0.30.4, `@solana/web3.js` 1.95.6/1.95.7) are absent from the manifests, lockfiles and history. | Move to `@solana/kit` / `@solana-program/token`, or override `bigint-buffer`. | Open |
| SR-21 | 3 | Process | repository root (no `.github/`) | No CI: tests, typecheck, `cargo clippy` and dependency audits never run automatically. | A workflow with SHA-pinned actions, plus a weekly audit. | Open |
| SR-22 | 3 | Deployment | `apps/web/vercel.json:4` | The Vercel build runs `npm install` with lifecycle scripts in an environment that also holds `RELAYER_SECRET_KEY` and the API keys. | `npm ci --ignore-scripts`; make those secrets runtime-only. | Open |
| SR-23 | 3 | Operations | repository root | No `SECURITY.md` or disclosure channel, no incident runbook, no key-rotation procedure, and no alerting on program upgrades, authority changes or the relayer's balance. | Add them. | Open |
| SR-24 | 3 | Testing | `crates/`, `tests/` | No fuzz or property tests for untrusted parsing (`split_auth`, `Execute` argument parsing). There are no tests for Execute with 16 accounts, Token-2022 transfers, or `expiry_slot = 0`. | Add `proptest` over the parsers and a stateful fuzz of the bitmask and rotation. | Open |
| SR-25 | 3 | Distribution | `apps/extension/build.mjs:173-180` | The extension zip and its unsigned `SHA256SUMS` are served from the same origin. | Signed releases (for example, a GitHub release plus a signature). | Open |
| SR-26 | 3 | Program ops | `programs/pq-wallet/src/instructions/mod.rs:113` | The protocol v1 to v2 upgrade at the same program id rejects v1 state, so funds in v1 Devnet wallet PDAs are unreachable. It shows that an in-place upgrade can strand funds. | Before mainnet: version dispatch or a `Migrate` instruction, and a test that loads v1 fixtures. | **Acknowledged** (Devnet, documented in `README.md`) |

---

## 5. Findings: Informational

| ID | Sev | Location | Observation |
|---|---|---|---|
| SR-27 | 2 | `apps/extension/src/background.ts:258-261` | A dApp request whose target is the wallet program reserves a leaf, then fails on chain (`SelfCpiForbidden`); reject it before asking. |
| SR-28 | 2 | `background.ts:103-111, 198-213`; `popup.ts:220` | A site can open unlimited approval windows, and Approve is clickable at once. Allow one open request per origin and delay the button. |
| SR-29 | 2 | `background.ts:375-376` | Sandboxed pages all share the origin `"null"` (medium confidence). Reject `null` and non-http(s) origins. |
| SR-30 | 2 | `packages/sdk/src/fee-payer.ts:17-19` via `background.ts:66` | The burner's secret key is stored unencrypted in `chrome.storage.local` (it holds fee money only). |
| SR-31 | 2 | `background.ts:298`; `crypto-store.ts:40` | 8-character minimum password; the stored KDF iteration count has no lower bound on decrypt. |
| SR-32 | 2 | `background.ts:330, 339-341`; `packages/sdk/src/bytes.ts:68-71` | SOL amounts use float math in the popup, and u64 encoders wrap modulo 2^64 without a range check (only the user's own input reaches it). |
| SR-33 | 1 | `background.ts:49, 59`; `crates/pq-xmss/src/signer.rs:31` | Seeds and derived keys are not zeroized (KV-112). |
| SR-34 | 1 | `apps/extension/static/manifest.json:22` | `inpage.js` is web-accessible without `use_dynamic_url`, so sites can fingerprint the extension. |
| SR-35 | 2 | `apps/web/src/lib/relay-policy.ts:27-33, 120-129` | The priority fee is documented as at most 400 lamports, but the compute-unit-limit instruction is optional, so the real bound is higher (still small). |
| SR-36 | 2 | `apps/web/src/app/api/scan/route.ts:37-46, 55, 86` | Each uncached scan makes 6-9 RPC calls, and rotating program ids bypasses the cache. Error text is echoed to the client; the cluster lookup accepts names like `toString`. No SSRF: endpoints come from the environment only. |
| SR-37 | 2 | `route.ts:118-119` | `GET` does not rate-limit invalid API keys (`POST` does). |
| SR-38 | 2 | `route.ts:54, 219-236` | The metering record is written before confirmation, and the cluster is hard-coded to `devnet` whatever `RELAY_RPC_URL` points to. |
| SR-39 | 2 | `route.ts:47, 51, 64-66, 263-264` | A non-numeric `RELAY_FLOOR_LAMPORTS` disables the floor silently; a malformed relayer key is reported as "not configured"; drip body fields are not type-checked. |
| SR-40 | 2 | `apps/web/src/app/api/relay/route.ts:146, 160, 203` | Policy rejections and rate-limit hits are not logged. |
| SR-41 | 2 | `packages/sdk/src/client.ts:97-103` | `decodeProgramError` maps any program's custom error code to PQ-wallet error names. |
| SR-42 | 2 | `packages/sdk/src/swap-fee.ts:58-62` | The fee-tier lookup uses inherited properties (`constructor`); use `Object.hasOwn`. |
| SR-43 | 2 | `packages/sdk/src/leaf-tracker.ts:219-222` | The pending-rotation record is parsed without validation, so a corrupted record blocks `rotateRoot`. |
| SR-44 | 2 | `packages/sdk/src/governance.ts:130-137, 223-225` | `setAuthority` uses the unchecked loader `SetAuthority` and does not validate `next` (prefer `SetAuthorityChecked` with the new authority signing). |
| SR-45 | 1 | `packages/sdk/src/client.ts:445-448` | `measure()` passes `maxSupportedTransactionVersion: 0`. |
| SR-46 | 2 | `programs/pq-wallet/src/instructions/execute.rs:100-102` | No optional signed cap on the lamports a CPI target can move out of the wallet (defense in depth for `Execute`). |
| SR-47 | 2 | `programs/pq-wallet/src/instructions/{rotate_root,set_guardian}.rs` | No log or event on root or guardian transitions; add `sol_log_data` for monitoring. |
| SR-48 | 1 | `programs/pq-wallet/src/` | There is no close instruction, so the state account's rent is locked for good (**Acknowledged**: the state must outlive every rotation). |
| SR-49 | 2 | `packages/sdk/src/constants.ts:30-31`; `client.ts:58` | Expiry windows are slot counts that assume 400 ms slots ("about 24 h", "about 2 min"). The wall-clock window scales with the real slot time; derive slot counts from seconds and the observed slot rate. |
| SR-50 | 2 | `scripts/build-program.sh` | No verifiable build (`solana-verify`). |
| SR-51 | 2 | workspace `package.json` files | Caret ranges on key-handling libraries, and `"*"` for the internal SDK; pin exact versions. |
| SR-52 | 2 | git history | A single author and no merges: no review gate or branch protection. |
| SR-53 | 2 | `.gitignore` | `id.json` and `*-delegate.json` are not ignored, and there is no secret-scanning hook. No secret was found in the tree or history. |
| SR-54 | 2 | `README.md` deployment section | No documented rollback or lost-key procedure. |
| SR-55 | 1 | `.gitignore:20` | `!.env.example` is whitelisted, but no `.env.example` exists. |

Acknowledged among the Informational findings: SR-48 (no close instruction, by design). All other Informational
findings are Open.

---

## 6. Prior hardening log (v0.2.1, P1-P4)

The v0.2.1 round followed an internal triage that ranked four client and relayer issues as priorities P1-P4. It
changed no on-chain code. All four are **Mitigated**. This review re-checked each fix at `921c1ad` and found it
in place; the residual gaps it uncovered are tracked above as new findings.

| ID | Issue | Fix | Commit | Tests | Re-check in this review |
|---|---|---|---|---|---|
| P1 | Two concurrent requests could pick the same WOTS+ leaf (the leaf was recorded only after signing), and `StorageLeafTracker` could lose concurrent updates | `nextAuth` chooses **and records** the leaf in one critical section (in-process FIFO lock plus `navigator.locks` across tabs and extension contexts); every leaf-state write is read back, and a failed write aborts before signing | `121ca25` | `packages/sdk/test/client-safety.test.ts:99, 112, 118, 129` (at v0.3.1: `:39, 52, 58, 69`) | Holds on one device (`leaf-tracker.ts:75-115, 206-213`). Cross-device and restore residuals: SR-01, SR-16 |
| P2 | A failed or dropped `RotateRoot` could make the client sign leaf 63 twice | Rotation intents are valid for `ROTATION_EXPIRY_SLOTS`, persisted before broadcast and resent byte for byte; regular actions keep leaves 61 and 62 as rotation fallbacks | `121ca25` | `client-safety.test.ts:141, 154, 172` (at v0.3.1: `:81, 94, 112`; `:112` now covers an expired v0.3.0 intent) | Holds against honest relays and RPCs. Residuals: SR-01 (restore), SR-02 (malicious relay), SR-14 |
| P3 | A sponsored transaction can pass simulation and revert on chain, burning no leaf, so it could be repeated at the relayer's expense | Priority fee capped at 1,000 micro-lamports per CU; per-wallet budget keyed on the state PDA and charged only after simulation; per-IP and global `Initialize` budgets; global hourly cap | `5d2ef25` | `apps/web/test/relay-policy.test.ts:22, 34, 48, 59, 79, 86, 94, 102` (at v0.3.1: `:39, 51, 65, 76, 89, 177, 185, 193`) | Holds for PQ-wallet transactions. Residuals: SR-03 (rent outside those budgets), SR-08, SR-09, SR-35 |
| P4 | One blind approval of System `Assign(wallet)` in the extension could hand the wallet's SOL to another program | `inspectWalletInstruction` grades the wallet PDA's instruction: `Assign` / `Allocate` (and the `WithSeed` variants) of the wallet are blocked; authority changes, closes, delegations, upgrades and unknown programs ("Unverified CPI (High Risk)") need an acknowledgment; the worker re-derives the review from the bytes it signs | `8715dff`, `3cee0b6` | `client-safety.test.ts:191, 199, 208` (at v0.3.1: `:134, 142, 151`) | Holds: no bypass found for the wallet instruction (lookup tables rejected, trailing instructions and extra signers refused, nested `Execute` forbidden on chain). Residual: SR-04 (setup instructions) |

Documentation of the round: `7b99888` (README threat model and limitations).

---

## 7. Known intentional design trade-offs

These are deliberate choices, recorded so they are not mistaken for oversights.

| Trade-off | Rationale | Where |
|---|---|---|
| **The Devnet program governs its own upgrades (since v0.4.0)** | The circular lock-out this trade-off used to avoid is bounded instead: the path was rehearsed on a copy of the same ELF before the hand-off, every upgrade proposal must pass the full suite first, and PQ + guardian can hand the authority back to an Ed25519 key (rehearsed). Until v0.4.0 a single Ed25519 key held the authority (SR-06). A threshold with a time lock, then a freeze, before mainnet. | `docs/deployment.json`, `docs/DEVNET.md`, `docs/GOVERNANCE.md` |
| **n = 16 (128-bit hashes), w = 16, h = 6** | NIST security category 1, as SLH-DSA-128: about 2^64 quantum (Grover) queries for a preimage. Fits one 1,232-byte transaction. Category 3/5 needs larger transactions (roadmap). | `crates/pq-xmss/src/lib.rs:37-45`, `README.md` section 4-5 |
| **64 one-time keys per tree, leaf 63 reserved for `RotateRoot`** | The spent bitmask fits a `u64`. Reserving leaf 63 for rotation (`mod.rs:103-105`) means a tree can never be exhausted without a successor. | `programs/pq-wallet/src/instructions/mod.rs` |
| **One active device per seed** | Leaf state is device-local until encrypted leaf-state sync ships. SR-01 refines the restore guidance. | `README.md:624-627` |
| **A lost guardian freezes a hybrid wallet** | Dual control: every PQ action, rotation and guardian change also needs the guardian. A timelocked PQ-only escape hatch is on the roadmap. | `set_guardian.rs`, `README.md` section 7 |
| **`Initialize` takes no PQ signature, and no guardian can be set there** | The wallet id is the first root, so front-running produces the identical state; a guardian at `Initialize` would let a front-runner freeze the wallet. | `initialize.rs:1-20` |
| **`Execute` is a fully general CPI** | It lets the wallet act as a treasury, upgrade authority or DAO executor. Hostile-instruction protection is client-side (P4); the program enforces only that every byte of the inner instruction is PQ-signed and that it is not a self-CPI. | `execute.rs` |
| **`TransferToken` passes no transfer-hook accounts** | Mints with a transfer hook fail closed; use `Execute` for them. | `transfer_token.rs` |
| **The Solana blockhash is not signed** | Intents can be produced offline and submitted by any relayer; the expiry slot bounds their lifetime (see SR-10 for `expiry = 0`). | `crates/pq-xmss/src/lib.rs:350-371` |
| **Jupiter swaps cannot fit one legacy `Execute`** | At most 6 inner accounts fit, and `route_v2` needs 10; the extension refuses oversized swaps before reserving a leaf. Waits for v0 transactions inside `Execute`. | `README.md` section 2 |

---

## 8. Properties verified (no finding)

**On-chain program (`programs/pq-wallet`).** Every item of checklists 01-06 has a verdict (0 failures at
severity 4 or above).

- **State account.** Ownership and writability are checked at `mod.rs:96`, and length, discriminator and version
  at `mod.rs:113`. Only `Initialize` writes the discriminator (`initialize.rs:88`), and only at the PDA it
  re-derives with the canonical bump (`initialize.rs:53-56`). The state and wallet keys are both bound into the
  signed digest (`mod.rs:134-145`).
- **Wallet PDA.** It is re-derived from the stored `vault_id` and bump (`mod.rs:131`) and compared on every
  action (`check_wallet`, `mod.rs:161-166`).
- **Leaf checks.** The leaf range is checked (`mod.rs:100`), leaf 63 is reserved (`:103`), expiry is enforced
  (`:106`), and the spent bit is tested before verification (`:118-122`) and set before any CPI (`:153`),
  following checks-effects-interactions. The state borrow is released before the CPI.
- **`Execute` parsing and CPI.** The parse requires an exact fit, `n <= 16`, and flags limited to bits 0-1
  (`execute.rs:46-61`). Self-CPI is refused (`:62`), and indirect re-entrancy is refused by the runtime. The
  whole inner instruction is signed (`:68-81`), and the CPI accounts are exactly `metas[..n]` (`:102`).
- **Token programs.** Only SPL Token and Token-2022 are accepted (`transfer_token.rs:35`), through
  `TransferChecked`.
- **`SetGuardian`.** It rejects the wallet PDA, the state PDA and the program id as guardian, and requires the
  new guardian's signature (`set_guardian.rs:40-53`).
- **Arithmetic.** The epoch uses `checked_add` (`rotate_root.rs:36`) and `actions` uses `saturating_add`; no
  other arithmetic touches attacker-controlled values.
- **`Initialize` griefing.** A pre-funded state PDA is handled (`initialize.rs:68-84`).
- **Supply chain.** No known-compromised package releases in the manifests, lockfiles or history.

**Cryptographic core (`crates/pq-xmss`).**

- **Tweakable hash.** Hashes take the form `Trunc16(SHA-256(seed || ADRS || M))`. The per-tree seed binds the
  program id, the genesis public seed, the current public seed and the epoch (`lib.rs:190-198`). The 16-byte
  ADRS separates the type, chain, step, height, epoch, leaf and node index (`lib.rs:135-140`), with distinct
  types for chain steps, leaf compression, tree nodes and the PRF.
- **Message digest.** It binds the domain, the randomizer `R`, the program, state, wallet, epoch, leaf, expiry,
  tag and body (`lib.rs:373-407`). Each action body has a fixed or length-prefixed layout, so the concatenation
  is unambiguous per tag.
- **WOTS+ checksum.** Checksum digits are correct (max 480 < 16^3, `lib.rs:229-246`). Merkle verification uses
  the leaf index for left/right order and in the ADRS. The root comparison is constant-time.
- **Key derivation.** It is epoch-separated (`signer.rs:40-46`), so trees never share chain secrets. The
  randomizer is deterministic per (leaf, message) and secret-dependent (`signer.rs:99-109`).
- **Rust / TypeScript parity.** Test vectors produced by `crates/pq-xmss/examples/vectors.rs` live in
  `packages/sdk/test/vectors.json` and are checked by the SDK suite. The SDK's `message.ts` and `budget.ts`
  encodings match the program's parser byte for byte.

**SDK, relayer and extension.**

- **SDK.** Leaf reservation on one device, and read-back verification. The loader-v3 encodings in
  `governance.ts` (tags, account order, header sizes 37/36/45) are correct.
- **Relayer.** API keys are compared in constant time, an unknown key returns 401, and only a 12-hex fingerprint
  is logged. v0/v1 transactions and durable nonces are refused. The relayer key is refused in every spendable
  position except rent payment, and the exact signed bytes are simulated with signature verification before
  broadcast. There is no SSRF: RPC endpoints come from the environment only. All `NEXT_PUBLIC_` values are
  non-secret.
- **Extension.**
  - The seed is encrypted with PBKDF2-SHA256 (600,000 iterations), then AES-256-GCM, with a fresh salt and IV
    on each write.
  - The origin comes from Chrome, not from the page, and popup and site messages use separate channels.
  - There is no `externally_connectable`.
  - The `Assign` / `Allocate` block is re-checked on the exact bytes being signed.
  - Oversized transactions are refused before a leaf is reserved (`background.ts:258-260`).

---

## 9. Maturity scorecard

Rated 0-4 (0 absent, 1 ad hoc, 2 partial, 3 good, 4 strong), per the auditor-skill Phase 4.5 categories.

| # | Category | Score | Basis |
|---|---|---|---|
| 1 | Access controls | 3 | Every action needs a PQ signature over every byte; optional guardian; no admin key in the program. Since v0.4.0 the Devnet upgrade authority is a PQ + Guardian wallet, no longer a single Ed25519 key (SR-06) |
| 2 | Arithmetic | 3 | Minimal arithmetic; `checked_add` / `saturating_add` where it matters; client-side u64 range checks missing (SR-32) |
| 3 | Account and type safety | 3 | Owner, length, discriminator and version checks; canonical bumps; digest binds state and wallet |
| 4 | Input validation | 3 | Exact-fit parsers, flag masks, account cap; relayer policy gaps (SR-03, mitigated in v0.3.1) |
| 5 | Testing | 2 | At review: 34 Rust, 39 SDK and 23 web tests plus parity vectors. v0.3.1 adds 18 regression tests (52 SDK, 28 web). No CI (SR-21); edge cases missing (SR-24) |
| 6 | Fuzzing and property tests | 1 | Invariants documented, but no fuzz or property tests |
| 7 | Error handling and DoS resilience | 3 | No `unwrap` on attacker input in the program; relayer rate limits are per instance (SR-09) |
| 8 | Upgradeability and governance | 2 | v0.4.0: Devnet upgrade authority is a PQ + Guardian wallet of the program (SR-06 mitigated, self-upgrade proven on chain); no time lock or threshold yet; was 1 with a single Ed25519 key |
| 9 | Monitoring and incident response | 1 | No events, alerts, `SECURITY.md` or runbooks (SR-23, SR-47) |

Categories scoring 1 or lower (6, 8 and 9) are prioritised in the roadmap below regardless of individual finding
severity.

---

## 10. Remediation roadmap

| Priority | Items | When |
|---|---|---|
| 1. Medium, client key safety | SR-01 (history scan before first signature; idempotent leaf-63 rotation; no silent memory tracker), SR-02 (verify relay replies; clear pending rotation only after the epoch advances) | **Done in v0.3.1** |
| 2. Medium, relayer and governance | SR-03 (bind buffer authority to a PQ wallet; lamport budget; balance-delta check), SR-05 (ELF hash in `upgrade()`), SR-04 (refuse setup instructions that touch the burner) | **Done in v0.3.1** (the relayer change takes effect at its next deployment) |
| 3. Maturity gaps | CI with tests, clippy and audits (SR-21); fuzz/property tests (SR-24); `SECURITY.md`, runbooks, alerts and on-chain logs (SR-23, SR-47) | Within two weeks |
| 4. Mainnet gate | Add a threshold and a time lock to the PQ governance that holds the upgrade authority since v0.4.0, then freeze (SR-06); verifiable build (SR-50); signed extension releases (SR-25); migration path (SR-26) | Before mainnet |
| 5. Low and Informational | Remaining items in sections 4 and 5 | Next sprints / backlog |

---

## 11. Coverage and limitations

- **Source-level review.** Code was read-only during this pass, as the owner requested. Nothing was redeployed
  on Devnet or Vercel, and no test suite, build, fuzzer or PoC harness was run against the target. Test counts
  in Appendix A were checked in the source at `921c1ad`; they record the project's most recent runs and were
  not re-executed in this review.
- **Tooling.** The bundled Trail of Bits tooling is installed but was not run, because it builds or executes
  target code. Coverage comes from the auditor-skill grep scanners plus a full manual read of every in-scope
  file. One reviewer ran their own scratch script outside the repository to estimate the forgery cost in SR-01.
- **Outside services contacted (Rule 11b).** `npm audit` (4 runs on copies of the lockfiles) sent package names
  and versions to the npm registry's advisory endpoint. No RPC, git remote or LLM service received project
  material.
- **Not checked.**
  - `cargo audit` (not installed).
  - The live on-chain state, such as the current upgrade authority (no RPC queried).
  - Compute-unit and stack bounds on SBPFv3, which need a build.
  - `apps/mobile` source.
  - Third-party programs reachable through `Execute`.
- **Medium findings are not PoC-reproduced.** All five carry structured attacker narratives (`[PoC-PROSE]`). No
  executable harness was built, because building would execute target code during a read-only pass.
- **Remediation verification (v0.3.1).** Unlike the review pass, the remediation was built and tested:
  - The SDK (52 tests) and web (28 tests) suites pass, as do every workspace typecheck including `apps/mobile`,
    `next build`, and the extension build. Two consecutive extension builds produced the same zip.
  - Each new regression test was run against the code with its fix removed, and failed.
  - Two read-only Devnet simulations were run (nothing was broadcast): a three-account `InitializeBuffer`, and the
    relayer balance reported in a simulated post-state.
  - Not done: Rust tests were not re-run, because `programs/` and `crates/` are unchanged. Nothing was redeployed,
    so the live relayer still runs the v0.3.0 policy, and the history scan has not run against live Devnet history.
- **Independence.** The review was produced with an automated methodology (Solana Audit Skill) and is not an
  independent third-party firm audit.

---

## Appendix A: verification evidence

| Evidence | Count | Source |
|---|---|---|
| Rust tests | **34**: 12 crypto unit tests in `crates/pq-xmss` (lib and signer) + 22 in `tests/integration` (15 vault, 6 hybrid / governance, 1 benchmark run) | `#[test]` count at `921c1ad`; LiteSVM against the SBPFv3 build |
| SDK tests | **39**: `sdk.test.ts` 10, `client-safety.test.ts` 10, `commercial.test.ts` 12, `jupiter.test.ts` 7 | `npm test -w packages/sdk`; includes Rust / TypeScript parity vectors (`packages/sdk/test/vectors.json`) |
| Web tests | **23**: `relay-policy.test.ts` 8, `relay-metering.test.ts` 7, `authority-scanner.test.ts` 8 | `npm test -w apps/web` |
| v0.3.1 remediation tests | **SDK 52** (39 + 13 in `packages/sdk/test/security-remediation.test.ts`), **web 28** (23 + 5 SR-03 tests in `apps/web/test/relay-policy.test.ts`); Rust 34 unchanged (not re-run: no change under `programs/` or `crates/`) | `npm test -w packages/sdk`, `npm test -w apps/web`; each new test also fails with its fix reverted |
| Extension v0.3.1 package | `solana-pq-wallet-extension.zip`, SHA-256 `30c1ab148186ddf1816142205cea28b8f43f9068f5c6c797849cdd6cd01dd1a3` (identical on two consecutive builds) | `npm run build -w apps/extension`; `apps/web/public/downloads/SHA256SUMS.txt` |
| Live Devnet transactions | **36** | [`docs/DEVNET.md`](DEVNET.md), with explorer links: initialize, PQ SOL and SPL transfers, arbitrary CPI, replay and tampering rejections, rotation, hybrid mode, relay-sponsored actions and the PQ-governed upgrade flow, against `PqV5rUyp4YAwKAwkoezzbZJaM5N4kZ1AkKyB9pW9Hsp` |

---

## Appendix B: scope coverage

| Checklist / vector group | Scope | Coverage |
|---|---|---|
| 01 Account validation | IN-SCOPE | 90 items: 39 PASS, 0 FAIL, 51 N/A (Anchor-only) |
| 02 Access control | IN-SCOPE | 55 items: 24 PASS, 1 FAIL (SR-06, upgrade key; mitigated on Devnet in v0.4.0), 2 PARTIAL, 28 N/A |
| 03 Arithmetic safety | IN-SCOPE | 63 items: 18 PASS, 0 FAIL, 45 N/A |
| 04 CPI and PDA | IN-SCOPE | 70 items: 30 PASS, 0 FAIL, 2 PARTIAL (SR-46), 38 N/A |
| 05 State machine | IN-SCOPE | 74 items: 21 PASS, 1 FAIL (SR-48), 2 PARTIAL, 50 N/A |
| 06 Economic and logic | IN-SCOPE | 92 items: 7 PASS, 0 FAIL, 85 N/A (no pools, shares, oracles or fees on chain) |
| 07 OpSec and governance | IN-SCOPE | all items with verdicts (findings SR-06, SR-26) |
| 08 TypeScript safety | IN-SCOPE (SDK, extension, web) | all items with verdicts |
| 09 Backend security | IN-SCOPE (`/api/relay`, `/api/scan`) | all items with verdicts |
| 10 Frontend security | IN-SCOPE (web hub, extension) | all items with verdicts |
| 11 Supply chain | IN-SCOPE | all items with verdicts; `cargo audit` N/A (not installed) |
| 12 Secrets and OpSec | IN-SCOPE | all items with verdicts; no secret in the tree or history |
| 13 Deployment and infrastructure | IN-SCOPE | all items with verdicts (build not executed) |
| 14 Python safety | OUT-OF-SCOPE | no Python in the repository |
| 15 General language safety | OUT-OF-SCOPE | no Go, Java, Ruby or PHP; selected items applied to TypeScript client code |
| 16 Formal verification and testing | IN-SCOPE | all items with verdicts |
| 17 Logging, monitoring, incident response | IN-SCOPE | all items with verdicts |
| 18 Privacy, compliance, change management | IN-SCOPE | all items with verdicts |
| 19 AI-agent security | OUT-OF-SCOPE | no agent SDK or MCP configuration in the product |
| 20 Off-chain Rust services | OUT-OF-SCOPE | no Rust service; the `pq-xmss` signer is a library, reviewed under 03 and KV-112 |
| Known vectors, on-chain and Rust | IN-SCOPE | 62 evaluated: 31 PASS, 3 FAIL at severity 1-3 (KV-020, KV-024, KV-112), 2 PARTIAL (KV-119, KV-138), 26 N/A (feature absent) |
| Known vectors, off-chain | IN-SCOPE | evaluated with the web and extension layers |

Per-item verdict files (`audit_1/*-verdicts.md`) were kept as local working files and are not part of this
repository.

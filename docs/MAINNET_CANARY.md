# Mainnet path: canary criteria (second review, item 18)

Status on 2026-12-16: **nothing is deployed on mainnet, and nothing in this document authorizes a deployment.** It
states the conditions under which a mainnet canary could be proposed, so that "not yet" has a definite meaning. Each
condition is checkable by someone outside the project; none can be waived by the maintainer alone.

## 1. Prerequisites (all must hold before a canary is proposed)

| # | Condition | How it is checked |
|---|---|---|
| P1 | A third-party audit of the exact build to be deployed, with every High and Medium finding fixed or accepted in writing by the auditor | the audit report names the ELF SHA-256; `scripts/verify-build.sh <tag> <sha256>` reproduces it |
| P2 | The same build has run on Devnet for at least 30 days with no change, with the escape watcher (`packages/sdk/scripts/escape-watch.ts`) running against the governance wallet and every canary-scale wallet | Devnet deployment record (`docs/deployment.json`) and the watcher's log |
| P3 | Governance at stage 2: the upgrade authority is a 2-of-3 Squads v4 multisig of PQ wallets held by different people on different devices, with a time lock of at least 24 hours and no config authority | `pq-governance:devnet handoff-to-squads` refuses anything else; the multisig account is public |
| P4 | At least one governance member whose verification does not run through this program (for example a Vector Falcon-512 account, Section 9.4 of the whitepaper), once such a member is deployed on mainnet with an upgrade authority that is not a single Ed25519 key | `docs/ecosystem-onchain.json` regenerated on the proposal date |
| P5 | The upgrade rehearsal (`tests/integration/tests/upgrade_rehearsal.rs`) has passed for every upgrade since the audited build, and the mainnet ProgramData is created with room for at least one more build | CI history; `upgrade-rehearsal.json` |
| P6 | The mutation, fuzz and model campaigns of `docs/assurance/` have been rerun on the audited build with no survivor that changes the ELF left unexplained | `docs/assurance/mutants-sbf.json`, `fuzz.txt` |
| P7 | A published incident runbook: who runs the watcher, who can freeze, how users are told, and how funds leave if the program must be abandoned | `docs/` |

## 2. Limits during the canary

| Limit | Value | Enforcement |
|---|---|---|
| Value per wallet | at most 10 SOL equivalent | a client-side check to be added to the SDK before the canary (it does not exist today) and a published commitment; the program cannot see value in other tokens, so this is a commitment, not a guarantee |
| Total value under the program | at most 1,000 SOL equivalent | monitored from public balances; crossing it pauses onboarding |
| Wallet types | PQ-only and hybrid with the escape **off** | hybrid with escape on only after P2 has shown the watcher working for 30 days |
| Program authorities held by PQ wallets | none other than this program's own | the canary is for funds, not for governing other programs |
| Duration | 90 days before limits are raised | a new proposal is needed to raise them |

## 3. Freeze conditions

The governance multisig proposes `SetAuthority(program, None)` (freeze) or an upgrade that makes the program refuse
new deposits, and users are told to withdraw, if any of these happens:

- a finding rated High or Critical by an independent reviewer against the deployed build;
- any loss of funds from a wallet not caused by the loss of its own seed;
- a leaf accepted twice in one tree, or a rotation installed without a valid confirmation, observed on chain;
- the watcher failing to report an escape event that occurred;
- a change in the Solana runtime that alters `sol_sha256`, loader-v3 or the transaction formats the SDK builds,
  until the rehearsal and the suites pass against it.

Freezing is irreversible (later fixes need a new program id and a migration); the time lock applies to it as to any
upgrade, so a freeze takes at least 24 hours from approval.

## 4. What the canary would not establish

A canary with these limits tests operations, not security: low value attracts little attack effort. It does not
replace P1, and its absence of incidents is not evidence that the cryptography or the program is sound.

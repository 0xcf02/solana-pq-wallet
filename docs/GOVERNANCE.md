# Governance of the Solana PQ Wallet program itself (SR-06, gap 4)

Status on 2026-12-16: **stage 2 executed on Devnet.** The upgrade authority of `PqV5…` is the vault
`733bFXbPGn9bc76Mgk98CWpDScHRUB5k7p8NqRwjFkp` of the Squads v4 multisig `95QqjuE9TfWBSBVhk4VmbVv4PbfZ3rTsp4d3dvZyJeu7`:
2-of-3 PQ wallets of this program, time lock 86,400 s, no config authority (hand-off `5fg1m4AC…`, evidence in
`docs/DEVNET.md`). Every upgrade must pass a rehearsal (v0.5.0). **Open:** one maintainer holds all three member
seeds, so the threshold does not yet separate people.

## 0a. The mandatory upgrade rehearsal (v0.5.0, second review item 13)

The governance wallet is verified by the program it governs. An upgrade to a build whose authorization path is broken
would lose the authority for good and freeze the program and every wallet. So every upgrade is rehearsed first:

- **LiteSVM, in CI on every push** (`tests/integration/tests/upgrade_rehearsal.rs`): the ELF Devnet serves
  (`node scripts/fetch-live-elf.mjs`, checked against `docs/deployment.json`) is deployed to a copy with the live
  ProgramData capacity, handed to a PQ + Guardian wallet of the copy, upgraded to the candidate under the live code,
  and the candidate upgrades **itself** again under its own code, then still authorizes PQ actions. Output:
  `docs/assurance/upgrade-rehearsal.json`. A mutant whose `Execute` cannot reach loader-v3 passes the first upgrade and
  fails the second: the rehearsal alone catches it.
- **Devnet, on a throwaway copy** (`npm run pq-governance:devnet -- rehearse-upgrade`): the same sequence on chain,
  recorded under `upgradeRehearsals[<candidate sha256>]` in `docs/pq-governance-evidence.json`.
- `npm run pq-governance:devnet -- upgrade` refuses a candidate unless **both** records cover exactly the live →
  candidate transition, and extends the ProgramData first if needed. The loader refuses an `ExtendProgram` below
  10,240 bytes; the v4 build needs one (the live ProgramData holds 46,800 bytes).

## 0. Stage 1 (done): PQ + Guardian

The upgrade authority of `PqV5rUyp4YAwKAwkoezzbZJaM5N4kZ1AkKyB9pW9Hsp` is no longer the Ed25519 key
`EHdhi7STMCx9yirKrfGYWnoh2938ki8gbbVWdGh4NYrB`. It is the PQ wallet PDA
`E4tpG1EZotPCcgyz4wPtjRBwG5iexi9TZaLsDcMmHQoj` (state `Dj5jrYTVxXXiMV9gj2hTKQGpFCYgruyHTk8M7rsuD5dS`) of the program
itself, in hybrid mode with that former deployer key as guardian. The hand-off is
`3tTUu9ftLs4bCRqAioMrrgUeymhChoFBMFDqNozt4hTCeFXFZEkHjmLAgTRBNenrDJuyxcVVtPXbKacosR5W7W3y`. Every step, the two
attacks refused on chain and the PQ + guardian self-upgrade to the identical ELF are in `docs/DEVNET.md`. The flow was
first rehearsed on a throwaway copy of the same ELF, which also showed the emergency path (PQ + guardian hand the
authority back to an Ed25519 key) and that `ExtendProgram` stays permissionless.

```bash
# Devnet only. The governance master seed goes to SEEDS_FILE (mode 600, outside the repository); never commit it.
export PAYER_KEYPAIR=~/.config/solana/id.json SEEDS_FILE=~/keys/solana-pq-vault/pq-governance.json \
       ELF_PATH=pq_wallet.so EXPECTED_SHA256=<sha256 of the live ELF>
npm run pq-governance:devnet -- rehearse                    # full flow on a throwaway copy, then closed
CONFIRM_HANDOFF=PqV5rUyp4YAwKAwkoezzbZJaM5N4kZ1AkKyB9pW9Hsp \
  npm run pq-governance:devnet -- handoff                   # live program: Initialize, SetGuardian, SetAuthority, self-upgrade
```

What it gives: neither the Ed25519 key alone (stolen, or recovered by a CRQC) nor the PQ seed alone can change the
program. What it does not: one maintainer holds both factors and there is no time lock. Stage 2 adds both.

Later upgrades from stage 1: write the build to a buffer, set the buffer's authority to `E4tpG1EZ…`, then
`PqUpgradeAuthority.upgrade(program, buffer, spill, { expectedSha256 })` with a client that has the governance seed and
the guardian as fee payer. A build larger than the current 46,800-byte ProgramData needs a (permissionless)
`ExtendProgram` first.

## Stage 2 (done on 2026-12-16): threshold and time lock

Moving from stage 1 to stage 2 is a PQ + guardian-signed `SetAuthority` to the Squads vault:
`npm run pq-governance:devnet -- handoff-to-squads`, after `self-governance:devnet setup` created the multisig. It
refuses unless the multisig on chain is 2-of-3, has a time lock of at least 86,400 s, has no config authority, and its
members are this program's PQ wallets from `SQUADS_SEEDS_FILE`. (The Ed25519 `handoff` of `self-governance:devnet`
only applies while the authority is an Ed25519 key, which it no longer is.)

A 24-hour time lock means no proposal can be executed on the day the multisig is created. Before the hand-off the
proposal path was therefore proven on a twin multisig of the same three wallets with time lock 0 (`setup-twin`; a
harmless SPL Memo signed by the vault, proposed, approved and executed), and on the governance multisig the same
proposal was approved by two members and its execution refused on chain by the time lock (`try-execute`). The
operator chose to hand off on that evidence. Each script keeps its PQ wallets' leaves in a file next to the seed file,
so a leaf whose signature reached an RPC node in a failed preflight is never signed again (SR-68).

**On Devnet, Squads v4 itself is upgradeable by an Ed25519 key** (`docs/ecosystem-onchain.json`), unlike mainnet,
where it is immutable. A Devnet stage 2 therefore rests on a Squads program that a classical key can change.

## 1. Target state

```text
loader-v3 upgrade authority of PqV5…  =  Squads v4 vault (index 0)
Squads multisig: 2-of-3, time lock 86,400 s, no config authority (autonomous)
members: three Solana PQ Wallet PDAs, each acting only through a PQ-signed Execute
```

An upgrade then needs two PQ signatures from two independent seeds, then 24 hours during which anyone
can see the approved proposal, then a third PQ-signed `Execute` to run it. No Ed25519 key can upgrade,
freeze or hand over the program. The fee payer has no authority.

Evidence that this composition works with the real, immutable mainnet Squads v4 program:
`tests/integration/tests/squads.rs` (`pq_wallets_as_squads_members_govern_an_upgrade_with_a_time_lock`)
and `docs/squads-benchmarks.json`. A proposal approved by one member is refused (`InvalidProposalStatus`),
an execution inside the time lock is refused (`TimeLockNotReleased`), and after the time lock the
upgrade lands.

## 2. Why Squads and not an in-program timelock

- Squads v4 is audited (OtterSec, Neodyme, Trail of Bits, Certora formal verification, per its README)
  and its mainnet program has no upgrade authority (read on chain by `scripts/fetch-squads-fixture.mjs`:
  `upgradeAuthority: null`). A timelock written here would be new, unaudited code in the trust anchor.
- The same composition gives M-of-N thresholds of PQ roots (gap 10) with no new program state.

## 3. The circular dependency, and what bounds it

The members sign through the very program they govern. If a defect in a future build of the program
stopped `Execute` from working, the members could no longer approve the fix, and the program would be
stuck at that build. Mitigations, in order:

1. **Version dispatch.** Protocol v3 reads v2 state and keeps the same layout, so routine upgrades do not
   touch `Execute`'s path (`v2_state_is_read_and_relabeled_v3`).
2. **Test gate.** An upgrade proposal is only created for a build whose full suite passed, including
   `pq_wallets_as_squads_members_govern_an_upgrade_with_a_time_lock`, which exercises exactly the path the
   members need. `scripts/verify-build.sh` ties the buffer's SHA-256 to that commit.
3. **Time lock.** 24 hours between approval and execution, so a bad build can be withdrawn by approving
   nothing else and letting the proposal stay unexecuted.
4. **Mandatory rehearsal** (section 0a): no upgrade is proposed for a build that has not upgraded itself on a copy.
5. **An independent PQ path: tested, not deployable yet.** In LiteSVM a Blueshift Vector account controlled by a
   Falcon-512 key voted beside two PQ wallets of this program in one 2-of-3 Squads multisig
   (`tests/integration/tests/squads.rs`, `docs/vector-squads.json`). Such a member does not depend on this program.
   Vector is not deployed (its README, commit `4a6177e`; no program at its id on Devnet or mainnet), and its deployed
   verifiers are upgradeable by one Ed25519 key, so this waits for both to change.

## 4. Path to freezing

1. Bake-in on Devnet with the self-governance in place; then a mainnet canary with deposit limits.
2. A third-party audit of the build to be frozen (see `docs/WHITEPAPER.md`, Section 17).
3. `propose-freeze`: a Squads proposal for loader-v3 `SetAuthority(program, None)`; two PQ approvals;
   24 hours; execute. After it lands the program is immutable: later changes need a new program id and a
   migration of wallets, which v3's separate pending account and version byte are designed to allow.
4. Publish the frozen hash, verifiable with `PROGRAM_ID=… scripts/verify-build.sh <tag> <sha256>`.

## 5. Commands (Devnet only; each needs the operator's approval)

```bash
# Seeds of the three member wallets are written to SEEDS_FILE (mode 600). Never commit it.
export PAYER_KEYPAIR=~/.config/solana/id.json SEEDS_FILE=~/keys/solana-pq-vault/self-governance.json
npm run self-governance:devnet -- setup            # 3 PQ wallets + 2-of-3 multisig, 24 h time lock (done)
TWIN=1 npm run self-governance:devnet -- setup-twin # same members, time lock 0, to prove the path (done)
# Stage 1 -> 2 hand-off, signed by the PQ + Guardian authority (done):
SEEDS_FILE=~/keys/solana-pq-vault/pq-governance.json SQUADS_SEEDS_FILE=~/keys/solana-pq-vault/self-governance.json \
CONFIRM_SQUADS_HANDOFF=PqV5rUyp4YAwKAwkoezzbZJaM5N4kZ1AkKyB9pW9Hsp npm run pq-governance:devnet -- handoff-to-squads
# Later upgrades:
ELF_PATH=target/deploy/pq_wallet.so npm run self-governance:devnet -- propose-upgrade
npm run self-governance:devnet -- approve <index>  # second PQ wallet
npm run self-governance:devnet -- execute <index>  # after 24 h
```

Every step appends its transaction to `docs/self-governance-evidence.json`.

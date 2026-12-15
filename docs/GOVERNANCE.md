# Governance of the Solana PQ Wallet program itself (SR-06, gap 4)

Status on 2026-12-15: **designed, tested in LiteSVM, scripted, not yet executed on Devnet.** The Devnet
program `PqV5rUyp4YAwKAwkoezzbZJaM5N4kZ1AkKyB9pW9Hsp` is still upgradeable by one Ed25519 key
(`EHdhi7STMCx9yirKrfGYWnoh2938ki8gbbVWdGh4NYrB`, `docs/deployment.json`). Running the steps below
spends Devnet SOL and moves the authority for good, so it waits for the operator's approval.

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
4. **Not done here: an independent PQ path.** A member that does not depend on this program (for example
   a Squads native Falcon-512 or ML-DSA signer, which Squads reports for early Q1 2027) would remove the
   circularity. Tracked in the roadmap.

## 4. Path to freezing

1. Bake-in on Devnet with the self-governance in place; then a mainnet canary with deposit limits.
2. A third-party audit of the build to be frozen (see `docs/WHITEPAPER.md`, Section 17).
3. `propose-freeze`: a Squads proposal for loader-v3 `SetAuthority(program, None)`; two PQ approvals;
   24 hours; execute. After it lands the program is immutable: later changes need a new program id and a
   migration of wallets, which v3's separate pending account and version byte are designed to allow.
4. Publish the frozen hash, verifiable with `PROGRAM_ID=… scripts/verify-build.sh <tag> <sha256>`.

## 5. Commands (Devnet only; each needs approval)

```bash
# Seeds of the three member wallets are written to SEEDS_FILE (mode 600). Never commit it.
export PAYER_KEYPAIR=~/.config/solana/id.json SEEDS_FILE=~/keys/solana-pq-vault/self-governance.json
npm run self-governance:devnet -- setup            # 3 PQ wallets + 2-of-3 multisig, 24 h time lock
CONFIRM_HANDOFF=PqV5rUyp4YAwKAwkoezzbZJaM5N4kZ1AkKyB9pW9Hsp \
  npm run self-governance:devnet -- handoff        # last Ed25519 act: authority -> Squads vault
# Later upgrades:
ELF_PATH=target/deploy/pq_wallet.so npm run self-governance:devnet -- propose-upgrade
npm run self-governance:devnet -- approve <index>  # second PQ wallet
npm run self-governance:devnet -- execute <index>  # after 24 h
```

Every step appends its transaction to `docs/self-governance-evidence.json`.

# Outside review package: protocol v3 and v4 (v0.3.1 .. v0.5.0-rc.1)

This package is for a reviewer outside the project (second review, item 14). Everything in it was written by the
project; none of it is an independent assessment. The last structured review (`docs/SECURITY_REVIEW.md`, a Solana
Audit Skill pass, not a third-party audit) examined commit `921c1ad`; v0.3.1 added only its fixes. **Everything after
`v0.3.1` has not been reviewed by anyone outside the project.** That is protocol v3 (v0.4.0) and protocol v4 plus the
HSS/LMS build (v0.5.0-rc.1).

## Contents

| File | What it is |
|---|---|
| `DELTA.md` | Every changed file since `v0.3.1`, with line counts, grouped as on-chain, off-chain and tests |
| `on-chain.diff` | The full diff of the on-chain code and the crypto crates since `v0.3.1` |
| `sdk.diff` | The full diff of the SDK and the governance scripts since `v0.3.1` |
| `../WHITEPAPER.md` | Design and claims (Sections 4-10); Appendix A maps claims to artifacts |
| `../assurance/` | Mutation, fuzz, rehearsal and forgery artifacts |

Regenerate with `bash scripts/review-package.sh [base]`.

## Where to look first, by risk

1. **Rotation (`programs/pq-wallet/src/instructions/rotate_root.rs`, `confirm_rotation.rs`, `policy.rs`).** Invariant
   I7: a leaf-63 stage may create a pending rotation but not replace one unless leaf 63 is the last unspent leaf; a
   stage from any other leaf needs an expiry. Questions: can any sequence leave a tree with no path to a successor
   (I3)? Can a stale stage or confirmation install a tree the owner did not confirm? Whitepaper Section 5.4.
2. **The opt-in escape (`guardian_escape.rs`, `set_escape_delay.rs`, `state.rs`).** The policy account is bound to the
   guardian it was made with and found by its stored bump. The escape timer moved from slots (v3) to unix seconds
   (v4); a v3 value is ignored while the version byte is below 4. Questions: can a stale policy (other guardian,
   other wallet) enable an escape? Can a v3 timer complete under v4?
3. **`authorize` ordering (`instructions/mod.rs`).** Checks before the signature, the guardian co-signature and timer
   cancellation, the bitmask write before any CPI, the lazy relabel to version 4.
4. **The HSS/LMS build (`programs/pq-wallet-lms`, `crates/lms-verify/src/lib.rs` `hss_verify_indexed`).** The composite
   index across HSS levels, the monotone `next_index`, the proof of possession in `ReplaceKey`, the message digest.
   This is new code with no deployment and no HSM testing.
5. **SDK safety (`packages/sdk/src/history.ts`, `client.ts`, `leaf-tracker.ts`).** The history scan now covers every
   PQ tag and stops at the rotation that installed the tree; rotation chooses leaf 63 with expiry 0 or a spare leaf
   with an expiry. Questions: can a restored device ever sign a leaf twice?
6. **Governance scripts (`packages/sdk/scripts/pq-governance-devnet.ts`).** `upgrade` and `handoff-to-squads` refuse
   unless their preconditions hold; check that the refusals cannot be bypassed by environment variables.

## Invariants the tests claim

| Id | Statement | Where checked |
|---|---|---|
| I1 | Within one tree a spent bit only goes 0 → 1 | `programs/pq-wallet/tests/policy_props.rs`, `bitmask_model.rs` |
| I2 | A set bit never authorizes again in that tree | same |
| I3 | Leaf 63 is spent only by `RotateRoot` and never revoked | same |
| I4 | `ConfirmRotation` is the only reset; the new bitmask has exactly the confirming leaf | same |
| I5 | Every action but `ConfirmRotation`, `RevokeLeaves` and a leaf-63 stage carries a bounded expiry | `policy_props.rs`, `protocol_v3.rs` |
| I6 | No escape without an opt-in for the current guardian; never before its delay | `policy_props.rs`, `escape_model.rs` |
| I7 | A leaf-63 stage never replaces a pending rotation unless it is the last leaf | `policy_props.rs`, `bitmask_model.rs`, `protocol_v3.rs` |
| L1 | HSS/LMS: an index is accepted only if `>= next_index`, which becomes `index + 1` | `programs/pq-wallet-lms/tests/policy_props.rs`, `lms_wallet.rs` |
| L2 | HSS/LMS: every action carries a bounded expiry | same |
| L3 | HSS/LMS: only supported HSS public keys of exact length are stored | same |

Property and model tests are not proofs. Formal verification of I1-I7 is on the roadmap, not done.

## Reproduce

```bash
bash scripts/build-program.sh
node scripts/fetch-squads-fixture.mjs && node scripts/fetch-vector-fixture.mjs && node scripts/fetch-live-elf.mjs
bash scripts/test-program.sh
cargo +1.97.1 test -p pq-wallet -p pq-wallet-lms --features pq-wallet/no-entrypoint,pq-wallet-lms/no-entrypoint --release
bash scripts/mutation-check.sh
python3 scripts/mutants-sbf.py pq-wallet 2 /tmp/mutants
npm ci && npm run build:sdk && npm test
```

## Known open items (self-assessed)

- SR-12: the extension holds the decrypted seed in session storage while the browser is open.
- SR-20: dependency advisories via `@solana/spl-token` 0.4 and `@solana/web3.js` 1.x; the fix is the move to
  `@solana/kit`, not done.
- A wallet that has spent every leaf but 63 and leaked a wrong leaf-63 stage cannot rotate (whitepaper Section 5.4).
- Mutation survivors listed in `../assurance/mutants-sbf.json` and `../assurance/mutants-crates.json`.
- Nothing of protocol v4 runs on Devnet.

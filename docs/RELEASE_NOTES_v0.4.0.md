# Release notes: v0.4.0 (protocol v3)

Final release of protocol v3, after `v0.4.0-rc.1` ([RELEASE_NOTES_v0.4.0-rc.1.md](RELEASE_NOTES_v0.4.0-rc.1.md)
lists the protocol changes). The on-chain program is unchanged since rc.1: `programs/` and `crates/` have no diff,
and Devnet still serves `c6f4c2d5…`. Nothing in this release touches mainnet.

## What changed since rc.1

| Area | Change |
|---|---|
| Program self-governance (SR-06) | The Devnet program's upgrade authority moved from the Ed25519 key `EHdhi7ST…` to the PQ + Guardian wallet `E4tpG1EZotPCcgyz4wPtjRBwG5iexi9TZaLsDcMmHQoj` of the program itself (state `Dj5jrYTVxXXiMV9gj2hTKQGpFCYgruyHTk8M7rsuD5dS`, guardian `EHdhi7STMCx9yirKrfGYWnoh2938ki8gbbVWdGh4NYrB`). Hand-off: `3tTUu9ftLs4bCRqAioMrrgUeymhChoFBMFDqNozt4hTCeFXFZEkHjmLAgTRBNenrDJuyxcVVtPXbKacosR5W7W3y` |
| Proof that upgrades remain possible | PQ + guardian `Execute` of loader-v3 `Upgrade` redeployed the identical ELF (`3mCpiXEY…`, 40,194 CU, 1,104 B); an Ed25519-only upgrade (`IncorrectAuthority`) and a PQ signature without the guardian (`GuardianSignatureMissing`) were refused on chain |
| Rehearsal | The whole flow ran first on a throwaway copy of the same ELF, plus `ExtendProgram` after the hand-off and a PQ + guardian return of the authority to Ed25519 (emergency path); the copy was closed |
| Relayer | `/api/relay` now sponsors every v3 instruction: `RevokeLeaves` (6), `ConfirmRotation` (7) and `GuardianEscape` (8) were refused before, which broke the second half of a relay-sponsored rotation |
| Playground | **Revoke leaves** burns leaves this browser signed that never landed; the relayer drip is confirmed before the balance refresh |
| Extension | Rebuilt for protocol v3 (manifest 0.4.0); deterministic zip, SHA-256 in `SHA256SUMS.txt` |
| Docs | `docs/DEVNET.md` (59 transactions, 10 attacks refused), `SECURITY_REVIEW.md` (SR-06 mitigated on Devnet), `WHITEPAPER.md` 2.1 and `.pdf`, `GOVERNANCE.md` (stage 1 done), `docs/DEMO_SCRIPT.md` |

## Builds

| Artifact | Bytes | SHA-256 |
|---|---:|---|
| `pq_wallet.so` (n = 16, protocol v3, live on Devnet) | 46,800 | `c6f4c2d5758b89e3cc2c6417985ad4ca27be08d34f055d4270047ea4a2688af5` |
| `pq_wallet_n24.so` (n = 24, separate program) | 47,656 | `d64caf24518289a1a18c5bfe43a557d99c85bd6b30eaf75db14a8c6ef4f95e47` |
| `solana-pq-wallet-extension.zip` (MV3, 0.4.0) | 194,562 | `dc266582ace7f9ce33634d871fd623471601413d77716421dd26f361eaa920b2` |

Rebuild and check the program: `scripts/verify-build.sh v0.4.0 c6f4c2d5758b89e3cc2c6417985ad4ca27be08d34f055d4270047ea4a2688af5`.

## Residual risk and next steps

- One maintainer holds both the governance seed and the guardian key, and there is no time lock. Stage 2 of
  `docs/GOVERNANCE.md` (2-of-3 Squads of PQ wallets, 24 h time lock) is a PQ + guardian `SetAuthority` to the Squads
  vault; it needs the maintainer's approval.
- `RevokeLeaves` is still billed by the paymaster metering (rotation is free).
- Relayer budgets are shared across instances only with a Redis REST store configured in Vercel.

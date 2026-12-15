# Release notes: v0.4.0-rc.1 (protocol v3)

Release candidate on branch `release/v0.4.0`. **Deployed to Devnet on 2026-12-15** (approved): ExtendProgram
`5zrcKeDE…`, Upgrade `qTdn47EH…`; on-chain ProgramData hashes to `c6f4c2d5…`. Evidence regenerated (42
transactions, `docs/DEVNET.md`). Nothing in this release touches mainnet.

## Builds

| Artifact | Bytes | SHA-256 |
|---|---:|---|
| `target/deploy/pq_wallet.so` (n = 16, protocol v3) | 46,800 | `c6f4c2d5758b89e3cc2c6417985ad4ca27be08d34f055d4270047ea4a2688af5` |
| `target/deploy/pq_wallet_n24.so` (n = 24, separate program) | 47,656 | `d64caf24518289a1a18c5bfe43a557d99c85bd6b30eaf75db14a8c6ef4f95e47` |

Rebuild and check: `scripts/verify-build.sh v0.4.0-rc.1 c6f4c2d5758b89e3cc2c6417985ad4ca27be08d34f055d4270047ea4a2688af5`.

## Compatibility

- **State:** protocol v3 reads v2 state (same 128-byte layout) and relabels it on the first action, so the
  in-place upgrade keeps every Devnet wallet usable.
- **Signatures:** the hash construction and digest are unchanged; v2 trees stay valid. Non-rotation intents now
  need a nonzero expiry at most 1,512,000 slots ahead, and `RotateRoot` takes three more accounts.
- **Clients:** SDK, web hub and extension move together with the program. The Devnet program is upgraded, so
  merging to `main` (which auto-deploys the hub) is now safe for the hub; it is the maintainer's call.

## Devnet commands

Steps 1-4 were run on 2026-12-15. Step 5 still needs approval.

All spend Devnet SOL from `~/.config/solana/id.json` (the current upgrade authority). Run from WSL for the build,
from the repository root for the rest.

```bash
# 1. Build and check the hash (no network)
bash scripts/build-program.sh
sha256sum target/deploy/pq_wallet.so   # must be c6f4c2d5...

# 2. Upgrade the Devnet program in place to protocol v3
# (the script extends ProgramData first when the new ELF is larger; PROGRAM_SO defaults to
#  target/deploy/pq_wallet.so and a relative override resolves inside packages/sdk)
PAYER_KEYPAIR=~/.config/solana/id.json PROGRAM_ID=PqV5rUyp4YAwKAwkoezzbZJaM5N4kZ1AkKyB9pW9Hsp npm run deploy:devnet

# 3. Verify the deployed bytes against this tag (read-only)
PROGRAM_ID=PqV5rUyp4YAwKAwkoezzbZJaM5N4kZ1AkKyB9pW9Hsp RPC_URL=https://api.devnet.solana.com \
  scripts/verify-build.sh v0.4.0-rc.1 c6f4c2d5758b89e3cc2c6417985ad4ca27be08d34f055d4270047ea4a2688af5

# 4. Regenerate Devnet evidence with the v3 build
PAYER_KEYPAIR=~/.config/solana/id.json npm run governance:devnet
PAYER_KEYPAIR=~/.config/solana/id.json RELAY_URL=http://localhost:3000/api/relay npm run e2e:devnet

# 5. Program self-governance (irreversible for the Ed25519 key; see docs/GOVERNANCE.md)
export PAYER_KEYPAIR=~/.config/solana/id.json SEEDS_FILE=~/keys/solana-pq-vault/self-governance.json
npm run self-governance:devnet -- setup
CONFIRM_HANDOFF=PqV5rUyp4YAwKAwkoezzbZJaM5N4kZ1AkKyB9pW9Hsp npm run self-governance:devnet -- handoff
```

After step 5, no Ed25519 key can upgrade the
program; later upgrades go through `propose-upgrade`, `approve` and `execute` with a 24-hour time lock.

## Decisions for the maintainer

- `RevokeLeaves` is billed like any PQ action by the paymaster metering (rotation stays free). Making it free
  removes any disincentive to revoke a leaked leaf.
- The relayer's budgets are shared across serverless instances only with `UPSTASH_REDIS_REST_URL` and
  `UPSTASH_REDIS_REST_TOKEN` (or Vercel KV variables) configured in Vercel.
- `LICENSE-BSL` was not changed: the new Apache-2.0 files (`loader-v3.ts`, `swap-checks.ts`, `squads.ts`,
  `tx-format.ts`, `rate-store.ts`) are Apache by default because they are not listed.
- The extension zip in `apps/web/public/downloads` is still the v0.3.1 build; rebuild it with
  `npm run build:extension` when the program is upgraded.

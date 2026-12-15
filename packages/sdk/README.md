# @0xcf02/solana-pq

TypeScript SDK for [Solana PQ Wallet](https://github.com/0xcf02/solana-pq-wallet): post-quantum custody and
program governance on Solana with persistent, rotatable Merkle-Winternitz (WOTS+ / XMSS-style) smart wallets.

- Protocol v2: RFC 8391 / FIPS 205-style domain-separated tweakable hashing (per-tree seed binding program,
  wallet and epoch; 16-byte ADRS) and randomized, wallet-bound intent digests. Bit-for-bit identical to the
  on-chain Rust code, enforced by cross-language test vectors.
- Deterministic key derivation: one 32-byte master seed gives unlimited 64-leaf trees behind one address.
- Instruction builders: `initialize`, `transferSol`, `transferToken`, `execute` (arbitrary CPI), `rotateRoot`,
  `setGuardian`.
- `PqWalletClient`: reserves each leaf atomically (chosen and recorded under a lock, write verified, before
  anything is signed), adds the hybrid-mode guardian co-signature, measures transaction bytes and CUs,
  rebroadcasts until confirmed, and decodes program errors. Before its first signature in a tree it recovers,
  from the state PDA's on-chain history, every leaf whose signature is public (`syncLeafHistory`), and refuses
  to sign if that history cannot be read. `rotateRoot` signs a deterministic intent (expiry 0), stores it, resends
  the identical bytes on retry, and clears it only once the on-chain epoch has advanced. Leaf state is per
  device: use one active device per seed.
- `RelayFeePayer`: accepts a relayer's reply only if it carries the submitted message and a valid relayer
  signature (`verifyRelayReply`).
- `planDappTransaction`: splits a dApp transaction into setup instructions and the wallet instruction, and
  refuses any instruction that lists the local fee payer.
- `inspectWalletInstruction`: decodes an instruction the wallet PDA would sign and grades it `block`, `high`,
  `warn` or `info`, for approval screens.
- Fee payers: a local Ed25519 gas burner, or `RelayFeePayer` for a sponsoring relayer (no user Ed25519 key).
- `decodeJupiterSwap` and `estimateExecuteTransactionBytes`: read the integrator fee of a Jupiter v6 swap, and
  compute the exact size of an `Execute` transaction before any leaf is reserved.
- `RelayFeePayer.connect(url, fetch, { apiKey })`: paid paymaster tiers; `lastTelemetry` holds the `x-pq-*`
  metering headers of the last sponsored transaction.
- `@0xcf02/solana-pq/governance`: a PQ wallet as `BPFLoaderUpgradeable` upgrade authority (BSL 1.1, see below).
- `@0xcf02/solana-pq/paymaster`: paymaster tiers, per-transaction metering and monthly estimates (BSL 1.1).
- `@0xcf02/solana-pq/swap-fee`: swap-fee tiers and the Jupiter Swap V2 `/build` helper with direct-route, fee and
  byte-budget checks (BSL 1.1).

```ts
import { createConnection, PqWallet, PqWalletClient, randomBytes, RelayFeePayer } from '@0xcf02/solana-pq';
import { Keypair, PublicKey } from '@solana/web3.js';

const connection = createConnection('https://api.devnet.solana.com');
const wallet = PqWallet.fromMasterSeed(randomBytes(32));            // back up this seed
const feePayer = await RelayFeePayer.connect('https://<hub>/api/relay').catch(() => Keypair.generate());
const client = new PqWalletClient(connection, wallet, feePayer);

console.log('PQ address:', wallet.address.toBase58());              // never changes
await client.initialize();
const res = await client.transferSol(new PublicKey('...'), 1_000_000n);
console.log(res.txBytes, 'bytes', res.computeUnits, 'CU', res.explorerUrl);

const guardian = Keypair.generate();
await client.setGuardian(guardian);                                  // hybrid mode: XMSS + Ed25519
await client.rotateRoot();                                           // fresh 64 keys, same address
```

```ts
import { PqUpgradeAuthority } from '@0xcf02/solana-pq/governance';

const gov = new PqUpgradeAuthority(client);
const { bufferSha256 } = await gov.upgrade(program, bufferOwnedByTheWallet, spill, {
  expectedSha256: auditedElfSha256,                                  // checked, with the buffer authority, before signing
});                                                                  // PQ-signed loader-v3 Upgrade
await gov.setAuthority(program, successorWalletPda);                 // PQ -> PQ hand-off
```

Scripts (from the repository root): `npm test -w packages/sdk`, `npm run deploy:devnet`, `npm run e2e:devnet`,
`npm run governance:devnet`.

```ts
import { buildJupiterSwapFeeQuote, checkJupiterBuild, fetchJupiterSwapBuild, treasuryFeeAccount } from '@0xcf02/solana-pq/swap-fee';

const quote = buildJupiterSwapFeeQuote({ inputMint, outputMint, amount, taker: wallet.address, tier: 'vault-plus',
  feeAccount: treasuryFeeAccount(treasury, outputMint) });                   // platformFeeBps = 20
const plan = checkJupiterBuild(quote, await fetchJupiterSwapBuild(quote, { apiKey }), { wallet: wallet.address });
if (!plan.ok) throw new Error(plan.problems.join('; '));                     // fee, direct route, 1,232 bytes
await client.execute(plan.swapInstruction);
```

License: `(Apache-2.0 AND BUSL-1.1)`. Everything is Apache-2.0 except `src/governance.ts`, `src/paymaster.ts`,
`src/swap-fee.ts`, their tests and `scripts/governance-devnet.ts`, which are under the Business Source License 1.1 (Devnet / Testnet and evaluation
use granted; Change Date 2030-12-16, Change License Apache-2.0). See the repository's `LICENSE` and `LICENSE-BSL`.

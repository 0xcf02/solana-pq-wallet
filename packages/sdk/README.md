# @0xcf02/solana-pq

TypeScript SDK for [Solana PQ Wallet](https://github.com/0xcf02/solana-pq-wallet): a persistent, rotatable
Merkle-Winternitz (WOTS+ / XMSS-style) post-quantum smart wallet on Solana.

- Deterministic key derivation (one 32-byte master seed -> unlimited 64-leaf trees)
- WOTS+ signing, Merkle proofs and off-chain verification, bit-for-bit identical to the on-chain Rust code
- Instruction builders: `initialize`, `transferSol`, `transferToken`, `execute` (arbitrary CPI), `rotateRoot`
- `PqWalletClient`: picks unused leaves, burns them locally before broadcast, measures tx bytes and CUs,
  rebroadcasts until confirmed, and decodes program errors
- Gas-burner fee-payer helpers and a retrying RPC connection

```ts
import { createConnection, PqWallet, PqWalletClient, randomBytes } from '@0xcf02/solana-pq';
import { Keypair, PublicKey } from '@solana/web3.js';

const wallet = PqWallet.fromMasterSeed(randomBytes(32));        // back up this seed
const client = new PqWalletClient(createConnection('https://api.devnet.solana.com'), wallet, Keypair.generate());

console.log('PQ address:', wallet.address.toBase58());          // never changes
await client.initialize();                                       // fee payer only
const res = await client.transferSol(new PublicKey('...'), 1_000_000n);
console.log(res.txBytes, 'bytes', res.computeUnits, 'CU', res.explorerUrl);
await client.rotateRoot();                                       // fresh 64 keys, same address
```

Scripts (from the repository root): `npm test -w packages/sdk`, `npm run deploy:devnet`, `npm run e2e:devnet`.

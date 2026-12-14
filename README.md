# Solana PQ Wallet

**A self-custodial post-quantum smart wallet for Solana that works today.** Funds live at a persistent address
controlled only by hash-based Merkle-Winternitz (WOTS+ / XMSS-style) signatures, verified on chain with the
native `sol_sha256` syscall. Each signed transaction fits in Solana's 1,232-byte packet, and `rotate_root`
replenishes keys indefinitely without changing the address.

| | |
|---|---|
| Devnet program | [`PqV5rUyp4YAwKAwkoezzbZJaM5N4kZ1AkKyB9pW9Hsp`](https://explorer.solana.com/address/PqV5rUyp4YAwKAwkoezzbZJaM5N4kZ1AkKyB9pW9Hsp?cluster=devnet) (SBPFv3, Pinocchio, 31,656 bytes) |
| Devnet evidence | [docs/DEVNET.md](docs/DEVNET.md): 13 transactions covering init, multi-spend, replay rejection, SPL, CPI, rotation |
| Browser extension | [`solana-pq-wallet-extension.zip`](apps/web/public/downloads/solana-pq-wallet-extension.zip) (Chrome / Brave / Edge, Manifest V3, Wallet Standard) |
| Mobile | [`apps/mobile`](apps/mobile) (Expo, iOS + Android, EAS APK profile) |
| SDK | [`packages/sdk`](packages/sdk) (`@0xcf02/solana-pq`) |
| Web hub + playground | [`apps/web`](apps/web) (Next.js 16, deploys on Vercel) |

Built for the Quantum Solana hackathon (`#quantum-`). Experimental, not audited, Devnet only.

---

## Contents

1. [Why: the threat and Solana's roadmap](#1-why-the-threat-and-solanas-roadmap)
2. [What it is](#2-what-it-is)
3. [Architecture](#3-architecture)
4. [Cryptographic specification](#4-cryptographic-specification)
5. [On-chain program](#5-on-chain-program)
6. [Benchmarks: bytes and compute units](#6-benchmarks-bytes-and-compute-units)
7. [Devnet evidence](#7-devnet-evidence)
8. [Fee-payer abstraction (gas burner)](#8-fee-payer-abstraction-gas-burner)
9. [Browser extension: install guide](#9-browser-extension-install-guide)
10. [Mobile app: run guide](#10-mobile-app-run-guide)
11. [Local setup, tests and Devnet deployment](#11-local-setup-tests-and-devnet-deployment)
12. [Deploy the web hub on Vercel](#12-deploy-the-web-hub-on-vercel)
13. [Security notes and limitations](#13-security-notes-and-limitations)
14. [Product and roadmap](#14-product-and-roadmap)

---

## 1. Why: the threat and Solana's roadmap

- **Every Solana address is an Ed25519 public key.** Shor's algorithm on a cryptographically relevant quantum
  computer recovers an elliptic-curve private key from its public key, and on Solana the public key *is* the
  address. Every balance becomes exposed on that day, and addresses are public forever (harvest now, drain later).
- **Solana is migrating, on a schedule.** The Solana Foundation published its post-quantum roadmap
  ([Solana is going post-quantum](https://solana.com/news/solana-is-going-post-quantum)) on December 3, 2026,
  with two targets:
  - **March 31, 2027:** post-quantum protection for user assets on mainnet.
  - **End of 2027:** post-quantum consensus.

  A Post-Quantum Working Group of about 60 companies (wallets, exchanges, payments firms, Anza, Firedancer) was
  announced on December 9, 2026 to coordinate the migration. Coverage of the plan says the first step for holders
  is to *"register backup post-quantum keys derived from the recovery phrase they already use, and to keep the
  same address"* ([AltcoinBuzz](https://www.altcoinbuzz.io/solana-quantum-safe-wallets-march-2027),
  [Crypto Briefing](https://cryptobriefing.com/solana-foundation-forms-post-quantum-group-targets-2027-security-upgrades/)).
- **Until then, there is a gap.** Standard lattice signatures do not fit today's L1:
  - ML-DSA-44 signatures are 2,420 bytes, larger than a whole 1,232-byte transaction.
  - There is no SBF syscall to verify them.
  - Existing open-source hash-based vaults are single-use: the vault must be closed or split after one spend, and
    they handle native SOL only.

**Solana PQ Wallet closes that gap now,** with exactly the properties the roadmap asks for:
- keys deterministically derived from one backed-up seed;
- an address that never changes;
- security that rests only on SHA-256.

It works with SPL tokens and arbitrary CPIs, so it can also hold a protocol treasury, a mint authority or a
program upgrade authority.

> Note on sources: the solana.com article rate-limited every automated fetch during development (HTTP 429), so
> the dates above come from the secondary reports linked here. The design does not depend on any unreleased
> protocol feature.

## 2. What it is

| Component | Path | What it does |
|---|---|---|
| On-chain program | [`programs/pq-wallet`](programs/pq-wallet) | Pinocchio (zero-dependency) SBPFv3 program: `Initialize`, `TransferSol`, `TransferToken`, `Execute` (arbitrary CPI), `RotateRoot` |
| Crypto core | [`crates/pq-xmss`](crates/pq-xmss) | `no_std` WOTS+ / Merkle verification shared by the program, tests and the vector generator |
| SDK | [`packages/sdk`](packages/sdk) | `@0xcf02/solana-pq`: key derivation, signing, Merkle proofs, instruction builders, leaf tracking, relaying client |
| Browser extension | [`apps/extension`](apps/extension) | Manifest V3 wallet implementing the Solana Wallet Standard; built into a downloadable `.zip` |
| Mobile app | [`apps/mobile`](apps/mobile) | Expo / React Native wallet (iOS, Android), seed in the OS keychain |
| Web hub | [`apps/web`](apps/web) | Landing page, extension download, mobile guide, live Devnet playground with byte/CU telemetry |
| Tests | [`tests/integration`](tests/integration) | LiteSVM integration suite + CU/byte benchmarks |

## 3. Architecture

```mermaid
flowchart LR
  subgraph Client["Client (SDK: web, extension, mobile)"]
    Seed["32-byte master seed"] -->|"PRF per epoch"| Tree["64 WOTS+ keys<br/>Merkle tree h=6"]
    Tree -->|"sign(leaf, digest)"| Sig["560 B signature<br/>+ 96 B auth path"]
    Burner["Ed25519 gas burner<br/>(fees only)"]
  end
  subgraph Solana["Solana (Devnet)"]
    Prog["pq-wallet program<br/>(Pinocchio)"]
    State["State PDA<br/>root, pub_seed, epoch,<br/>u64 spent bitmask"]
    Wallet["Wallet PDA<br/>(persistent address)<br/>holds SOL, owns ATAs"]
    Sys["System / SPL Token /<br/>any program"]
  end
  Sig --> Tx["Transaction < 1,232 B"]
  Burner -->|"fee-payer signature"| Tx
  Tx --> Prog
  Prog -->|"verify via sol_sha256<br/>burn leaf bit"| State
  Prog -->|"invoke_signed<br/>[pq-wallet, vault_id, bump]"| Sys
  Wallet -. signer .-> Sys
```

```
solana-pq-wallet/
├── programs/pq-wallet/        Pinocchio on-chain program (SBPFv3)
├── crates/pq-xmss/            no_std Merkle-Winternitz primitives (+ off-chain signer, test vectors)
├── tests/integration/         LiteSVM integration tests and benchmarks
├── packages/sdk/              @0xcf02/solana-pq TypeScript SDK (+ deploy and e2e scripts)
├── apps/extension/            Chromium MV3 Wallet Standard extension -> .zip
├── apps/mobile/               Expo / React Native app
├── apps/web/                  Next.js hub, downloads and Devnet playground
├── docs/                      benchmarks.json, deployment.json, DEVNET.md, LAUNCH_THREAD.md
└── scripts/                   build-program.sh, test-program.sh
```

**Two PDAs per wallet**, both seeded with `vault_id = root_0 || pub_seed_0` (the first tree):

- `state = PDA(["pq-state", vault_id])` is program-owned (88 bytes). It stores the current root, the public seed,
  the epoch and the spent-leaf bitmask.
- `wallet = PDA(["pq-wallet", vault_id])` is system-owned and holds no data. This is the user's address: it holds
  SOL, owns token accounts and signs every CPI through `invoke_signed`.

Because the address depends only on the *first* tree, `rotate_root` can replace the tree any number of times
while the address, the token accounts and any authority the wallet holds stay put. Anyone can send funds to the
address before the wallet is even initialized.

## 4. Cryptographic specification

The WOTS+ and Merkle layers follow SLH-DSA (FIPS 205, "simple" SHA-2 instantiation). The parameters are those of
NIST security category 1, the same `n` and `w` as SLH-DSA-SHA2-128.

| Parameter | Value |
|---|---|
| Hash | SHA-256 (`sol_sha256` syscall on chain, `sha2` / `@noble/hashes` off chain) |
| Security parameter `n` | 16 bytes (128-bit), every hash output truncated to `n` |
| Winternitz `w` | 16 (`log w` = 4 bits per digit) |
| Chains | `len1` = 32 message digits, `len2` = 3 checksum digits, `len` = 35 |
| Signature | 35 x 16 = **560 bytes** |
| Merkle tree | height `h` = 6, **64 one-time keys per root**, leaf 63 reserved for `RotateRoot` |
| Authentication path | 6 x 16 = **96 bytes** |
| Signature + proof | **656 bytes** |
| Replay protection | on-chain u64 spent-leaf bitmask, plus epoch and optional expiry slot in the signed digest |

**Tweakable hash.** Every hash call is `T(PK.seed, ADRS, M) = Trunc16(SHA-256(PK.seed || ADRS || M))`, with an
8-byte address `ADRS = [type, a, b, 0, index_be32]`:

| `type` | Use | `a` | `b` | `index` |
|---|---|---|---|---|
| 0 `WOTS_HASH` | one chain step | chain `i` | position `j` | leaf |
| 1 `WOTS_PK` | compress 35 chain ends into a leaf | 0 | 0 | leaf |
| 2 `TREE` | Merkle node | height (1..6) | 0 | node index |
| 3 `WOTS_PRF` | derive a secret chain start (off chain) | chain `i` | 0 | leaf |

Each call is domain-separated by the public seed and its position, so an attacker gains nothing by attacking
many targets at once (multi-target attacks). Security rests on SHA-256 preimage and second-preimage resistance;
Grover's algorithm only gives a square-root speed-up.

**Signing.**

```
digest = Trunc16(SHA-256("SOLANA-PQ-WALLET-v1" || program_id || state_pda || epoch_le32
                        || leaf_le32 || expiry_slot_le64 || tag || action_body))
d[0..32]  = base-16 digits of digest;  csum = sum(15 - d_i);  d[32..35] = base-16 digits of csum
sig_i     = F^{d_i}(sk_i)                     for i in 0..35
```

**On-chain verification.**

```
pk_i  = F^{15 - d_i}(sig_i)                    (same ADRS positions)
leaf  = T(WOTS_PK, pk_0 || ... || pk_34)
root' = fold the 6 auth-path siblings with T(TREE, ...)
accept iff root' == state.root  and  bit[leaf] == 0;   then bit[leaf] := 1   (before any CPI)
```

The checksum makes any forgery that advances chains (raising digits) lower a checksum digit, which would require
inverting the hash. A unit test tries every such single-digit forgery and checks that all of them fail.

**What the digest binds.** Each field closes a specific attack:
- **Program id and state PDA:** one deployment, one wallet.
- **Epoch:** one tree generation, so signatures die on rotation.
- **Leaf:** the one-time nonce.
- **Expiry slot:** a signed but unlanded intent cannot be replayed into the chain later.
- **Action body:** every byte of the action:

| Action | Signed body |
|---|---|
| `TransferSol` | `destination || lamports` |
| `TransferToken` | `token_program || source || mint || destination || amount || decimals` |
| `Execute` | `target_program || n || (pubkey_i || flags_i)* || data_len || data` (every account, privilege bit and data byte) |
| `RotateRoot` | `new_root || new_pub_seed` |

**Key derivation** (deterministic, one backup for every future tree):

```
SK.seed(e) = SHA-256("SOLANA-PQ-WALLET/sk-seed"  || master || e_le32)
PK.seed(e) = Trunc16(SHA-256("SOLANA-PQ-WALLET/pub-seed" || master || e_le32))
sk[leaf][i] = Trunc16(SHA-256(PK.seed || ADRS(WOTS_PRF, i, 0, leaf) || SK.seed))   (FIPS 205 PRF shape)
```

Rust and TypeScript are verified bit for bit by cross-language test vectors
([`packages/sdk/test/vectors.json`](packages/sdk/test/vectors.json), generated by
`cargo run -p pq-xmss --features signer --example vectors`).

**Why n = 16 and not 20 or 24 bytes?** With `w` = 16:
- `n` = 20 needs 43 chains, an 860-byte signature;
- `n` = 24 needs 51 chains, a 1,224-byte signature.

Add the Merkle path, an SPL transfer's six program accounts and the fee-payer signature, and both exceed the
1,232-byte packet. `n` = 16 is exactly the SLH-DSA-128 security parameter.

**Why h = 6?** It gives 64 leaves, exactly one u64 bitmask word, and only 6 hashes per proof. Capacity is not
limited, because `rotate_root` chains unlimited trees behind the same address.

## 5. On-chain program

Written with [Pinocchio](https://github.com/anza-xyz/pinocchio) 0.12: no allocator, zero-copy state, ~31 KB
SBPFv3 ELF.

| Tag | Instruction | Accounts | Notes |
|---|---|---|---|
| 0 | `Initialize { root, pub_seed }` | payer (s,w), state (w), system | No PQ signature needed: the vault id *is* the first root, so front-running yields an identical state. A pre-funded state PDA (griefing) is topped up, allocated and assigned instead of failing. |
| 1 | `TransferSol { auth, lamports }` | state (w), wallet (w), destination (w), system | System transfer signed by the wallet PDA |
| 2 | `TransferToken { auth, amount, decimals }` | state (w), wallet, source (w), mint, destination (w), token program | `TransferChecked` CPI; SPL Token and Token-2022 |
| 3 | `Execute { auth, n, flags[n], data }` | state (w), wallet, target program, `n` accounts | Arbitrary CPI with the wallet PDA as signer (max 16 inner accounts; self-CPI forbidden) |
| 4 | `RotateRoot { auth, new_root, new_pub_seed }` | state (w) | Installs the next tree: epoch + 1, bitmask reset, same address |

`auth` is the shared 668-byte header `leaf u32 || expiry_slot u64 || signature[560] || auth_path[96]`.

**Checks, in order.**
1. State owner, size and discriminator.
2. Leaf range.
3. Leaf 63 is reserved for `RotateRoot`, so a tree can never be exhausted without a successor.
4. Expiry (Clock sysvar).
5. Spent bit, which rejects replays.
6. WOTS+ and Merkle verification.
7. Set the spent bit, then the wallet PDA check (one SHA-256 with the stored canonical bump), then the CPI.

**Errors** (`custom program error: 0x..`):

| Code | Name | Code | Name |
|---|---|---|---|
| 0 | InvalidInstruction | 7 | InvalidWalletAccount |
| 1 | InvalidLeafIndex | 8 | InvalidProgram |
| 2 | LeafAlreadySpent | 9 | TooManyAccounts |
| 3 | InvalidSignature | 10 | SelfCpiForbidden |
| 4 | SignatureExpired | 11 | AlreadyInitialized |
| 5 | ReservedLeaf | 12 | InvalidPda |
| 6 | InvalidStateAccount | 13 | InvalidAccountFlags |

**State layout** (88 bytes):

| Bytes | Field | Bytes | Field |
|---|---|---|---|
| `[0]` | discriminator `0x50` | `[8..16]` | spent bitmask |
| `[1]` | version | `[16..24]` | action count |
| `[2..4]` | bumps | `[24..56]` | vault_id |
| `[4..8]` | epoch | `[56..72]` | root |
| | | `[72..88]` | pub_seed |

## 6. Benchmarks: bytes and compute units

Measured by [`tests/integration/tests/benchmarks.rs`](tests/integration/tests/benchmarks.rs) on LiteSVM 0.18.4
(Agave 4.3 SVM) with the SBPFv3 build. Results are written to [`docs/benchmarks.json`](docs/benchmarks.json).
WOTS+ verification cost depends on the digest (each chain advances `15 - d_i` steps), so every action is sampled
over many leaves.

| Action | Samples | CU min | CU mean | CU max | Ix data (B) | Tx size (B) / 1,232 |
|---|---:|---:|---:|---:|---:|---:|
| Initialize (no PQ signature) | 10 | 4,523 | 6,773 | 9,023 | 33 | 269 |
| PQ SOL transfer | 62 | 32,644 | 40,181 | 48,149 | 677 | **979** |
| PQ SPL transfer (`TransferChecked`) | 30 | 32,781 | 40,077 | 48,281 | 678 | **1,046** |
| PQ arbitrary CPI (`Execute`, system transfer) | 30 | 35,025 | 42,398 | 52,471 | 686 | **989** |
| `rotate_root` | 10 | 29,300 | 39,363 | 44,790 | 701 | **904** |

- Every PQ action stays under 53k CU: about 4% of the 1.4M transaction budget and below the default 200k
  per-instruction limit, so no compute-budget instruction is needed.
- The largest transaction is an SPL transfer that bundles the recipient's ATA creation: 1,152 bytes on Devnet.
- Key generation for a 64-leaf tree takes about 62 ms in Node.js.

## 7. Devnet evidence

Produced by `npm run e2e:devnet` against the deployed program. The full table with explorer links is in
[docs/DEVNET.md](docs/DEVNET.md); raw data is in [docs/devnet-evidence.json](docs/devnet-evidence.json).

| Step | Result | Bytes | CU | Tx |
|---|---|---:|---:|---|
| Deploy program (loader-v3, SBPFv3) | success | | | [2AHXBViL...](https://explorer.solana.com/tx/2AHXBViLQKRRjaoSpX6yL41uRWXx9uAhomeNxDCbCQxBGHoMYu8tGQ7Mw1egPmNvC7gExQSEEidn8ssBbB8VAZso?cluster=devnet) |
| Initialize wallet | success | 269 | 9,023 | [3dS9nwnD...](https://explorer.solana.com/tx/3dS9nwnDSqvvgQ1pSMaC2orq4q1Pu87LakgW54sJYgqBL7qWoxZp3NXFx6PSHkxcz2rAhJUWApUeLkT9BQNVmQL5?cluster=devnet) |
| PQ SOL transfer #1 | success | 979 | 44,398 | [5UNGyXZu...](https://explorer.solana.com/tx/5UNGyXZuCRkSUVUqVXaipFkWVhKtYUZD5RSRyZVttzGphbDee5mK3RNR9RN6qsPJnvRj6RL4Eu4tZ9JDJQQaJJ2F?cluster=devnet) |
| PQ SOL transfer #2 | success | 979 | 40,534 | [2G4ANxda...](https://explorer.solana.com/tx/2G4ANxdaBuL2Lx6nXBwKR4x9thfReedjzx9Zys7sFRsm8mzLZo4ipakcrWVN1cz7Djm8KF3m4nnvcY3t3XmZ4FCP?cluster=devnet) |
| PQ SOL transfer #3 | success | 979 | 36,654 | [KnswYT4c...](https://explorer.solana.com/tx/KnswYT4cA7RM6hyGrgb1XM9scVoj8GNsMMrN9j1E8t8ATv46iRasNqn2jQqvZRps75JWFCiuv4t5nMey8MpQU2z?cluster=devnet) |
| **Replay** of transfer #1 | rejected: `LeafAlreadySpent (0x2)` | 979 | | [3ZRZvR2r...](https://explorer.solana.com/tx/3ZRZvR2rPNUtELKMprZBhesPLxA8oD5e2z7HemkM5bCrNukp9TJrjKo9CDNjLwjF2ALhxSx2NBVfYqSGae1zJGJN?cluster=devnet) |
| **Tampered** leaf + amount | rejected: `InvalidSignature (0x3)` | 979 | | [5uPJHAjK...](https://explorer.solana.com/tx/5uPJHAjKdZej6Wn9eMcmPvsZ8XotSnT49BckZNzyo6LEjGHjJkFejSwpCxcMPdoTAdUKH3wj58UbP8PAuj2AHQou?cluster=devnet) |
| PQ SPL transfer (+ recipient ATA) | success | 1,152 | 49,859 | [3oauHAPy...](https://explorer.solana.com/tx/3oauHAPyeG6CjS9xg7xqM1LhzyWzteuPB8Zyvsy9xypfLmutE12VfF72LqehcVv5KEnRaDPadPHyHRGeTVg8pHCf?cluster=devnet) |
| Arbitrary CPI: SPL Memo signed by the wallet PDA | success | 1,018 | 88,256 | [H9apDh3r...](https://explorer.solana.com/tx/H9apDh3rgG83mzsuH2gDKMcCib7mcGPDp52KcHr1gjk6X6FNzaPixE3G7qo3sh88tr2jiSkx7XCytbqZM4MZnaU?cluster=devnet) |
| `rotate_root` epoch 0 -> 1 | success | 904 | 46,856 | [3E8BgBrE...](https://explorer.solana.com/tx/3E8BgBrE9Ch1vS1zxeb4TWjYqsVUCYEomAaNU8eHD1aVBktEcyU58ZC7nGj5agtRREWZtXC5guBfVhMTcJREqg31?cluster=devnet) |
| PQ transfer from the new tree (same address) | success | 979 | 46,343 | [5ErAR7Wa...](https://explorer.solana.com/tx/5ErAR7WaHLPtPxbqonwFeusbMybGEApuewKRdPi33tZshHBymHX9Y9DRvmE7F5iearvViEZTDNuBfgekYo3bgHnZ?cluster=devnet) |

The deployed bytes match the local build: the first 31,656 bytes of the on-chain program data hash to
`8ddfc6f9...4d58`, the same as `target/deploy/pq_wallet.so`.

## 8. Fee-payer abstraction (gas burner)

Solana L1 still requires one Ed25519 signature per transaction to pay fees. Every client in this repo (playground,
extension, mobile, scripts) uses an **ephemeral gas burner**:
- It is a throwaway Ed25519 key that holds a few cents of SOL for fees.
- It has **zero authority** over the wallet: it is never a signer of the wallet PDA, which only signs through
  `invoke_signed` after a valid Merkle-Winternitz signature.
- A quantum attacker who breaks it can steal the gas money and nothing else.

Because the PQ signature authorizes the action rather than the fee payer, any relayer can submit it.
`PqWalletClient` accepts any `Signer` as fee payer, so a sponsored relayer endpoint is a drop-in replacement.

## 9. Browser extension: install guide

1. Download [`solana-pq-wallet-extension.zip`](apps/web/public/downloads/solana-pq-wallet-extension.zip) from the
   hub, the GitHub release, or this repository. Its checksum is in
   [`SHA256SUMS.txt`](apps/web/public/downloads/SHA256SUMS.txt).
2. Unzip it.
3. Open `chrome://extensions` (or `brave://extensions`, `edge://extensions`) and enable **Developer mode**.
4. Click **Load unpacked** and select the unzipped folder.
5. Pin **Solana PQ Wallet**, create a wallet with a password, and back up the 64-hex master seed it shows once.
6. Fund the gas burner (**Airdrop** or [faucet.solana.com](https://faucet.solana.com)), click **Initialize**,
   and send SOL to your PQ address.

**Security model.**
- The master seed is encrypted at rest with PBKDF2-SHA256 (600,000 iterations) and AES-256-GCM.
- While unlocked, the decrypted seed lives only in `chrome.storage.session`, which is memory-backed and cleared
  when the browser closes.

**dApp integration.** The extension registers itself through the **Solana Wallet Standard**
(`standard:connect`, `standard:disconnect`, `standard:events`, `solana:signAndSendTransaction` on
`solana:devnet`). Any Wallet Standard dApp discovers it automatically. When a dApp requests a transaction:
1. A popup asks for approval.
2. The instruction that needs the wallet's signature is wrapped into a PQ-signed `Execute`.
3. Setup instructions that need no wallet signature are kept, and the burner pays the fee.

Build from source with `npm run build:extension`. It writes `apps/extension/dist/` and the zip.

## 10. Mobile app: run guide

```bash
npm install && npm run build:sdk          # from the repository root
cd apps/mobile && npm install
npx expo start                            # scan the QR code with Expo Go (iOS / Android)
npx expo export --platform android --platform ios   # offline bundle check (Hermes bytecode)
npx eas-cli build -p android --profile preview      # installable APK (needs a free Expo account)
```

- The app uses the same `@0xcf02/solana-pq` SDK as the web hub and the extension.
- The master seed and gas burner are stored with `expo-secure-store` (Keychain / Keystore,
  `WHEN_UNLOCKED_THIS_DEVICE_ONLY`).
- Screens: create or import, persistent address, balance, live 64-leaf bitmask, PQ SOL transfer, `rotate_root`,
  and the last transaction's bytes and CU.

## 11. Local setup, tests and Devnet deployment

**Prerequisites:**
- Rust and the Solana CLI (Agave). On Windows, use WSL2 for the Rust side.
- Rust 1.97.1 for LiteSVM 0.18.
- platform-tools v1.58 for SBPFv3 (downloaded automatically by `cargo build-sbf`).
- Node.js 20 or newer.

```bash
# Program: build (SBPFv3) + 8 crypto unit tests + 15 LiteSVM integration tests + benchmarks
bash scripts/test-program.sh

# TypeScript: SDK (7 tests incl. Rust<->TS vectors), extension zip, web hub
npm install
npm test
npm run build            # sdk -> extension (.zip) -> web
npm run typecheck
```

**Devnet deployment:**

```bash
PAYER_KEYPAIR=~/.config/solana/id.json PROGRAM_KEYPAIR=path/to/program-keypair.json npm run deploy:devnet
PAYER_KEYPAIR=~/.config/solana/id.json npm run e2e:devnet   # regenerates docs/DEVNET.md
```

Devnet (Agave 4.5, December 2026) only accepts **SBPFv3** deployments. The Solana CLI 3.x cannot parse SBPFv3
ELF headers. [`packages/sdk/scripts/deploy-program.ts`](packages/sdk/scripts/deploy-program.ts) therefore
deploys through the upgradeable loader directly with web3.js:
- It writes the buffer in chunks with resumable retries.
- It runs `DeployWithMaxDataLen` for a first deploy and `Upgrade` after that.
- It records `docs/deployment.json`.

## 12. Deploy the web hub on Vercel

1. Import `0xcf02/solana-pq-wallet` in Vercel and set **Root Directory** to `apps/web`.
   [`apps/web/vercel.json`](apps/web/vercel.json) already sets:
   - install: `cd ../.. && npm install`
   - build: `cd ../.. && npm run build:sdk && npm run build:extension && npm run build -w apps/web`

   The extension zip is therefore rebuilt and served from `/downloads/` on every deploy.
2. Optional: set the environment variable `NEXT_PUBLIC_RPC_URL` to a dedicated Devnet RPC. The default is
   `https://api.devnet.solana.com`, which is rate-limited.
3. Deploy. From the CLI instead:

   ```bash
   npm i -g vercel
   cd apps/web
   vercel link
   vercel --prod
   ```

## 13. Security notes and limitations

- **Experimental and unaudited. Devnet only.**
- **One-time keys must never sign twice.** The bitmask stops replays of landed signatures. However, a signature
  that was broadcast and then failed is public while its leaf still looks unused. The SDK therefore burns every
  leaf locally *before* broadcasting (`LeafTracker`), and signed intents carry an expiry slot.

  Restoring a seed on a new device loses that local history. In that case, rotate first (`rotate_root` uses the
  reserved leaf), or pick leaves above anything you might have broadcast.
- **One PQ-authorized action per transaction.** A 656-byte signature plus proof leaves room for one action.
  Address lookup tables would allow larger CPIs; they are on the roadmap.
- **The fee payer is still Ed25519,** with no authority over funds (see section 8).
- **The upgrade authority** of the Devnet program is a regular key. For production it should itself be a PQ
  wallet, and `Execute` already supports this.
- **The extension's dApp support** is limited to `signAndSendTransaction` for transactions whose signer is the
  wallet. Off-chain `signMessage` would burn a leaf per message and is deliberately not exposed.

## 14. Product and roadmap

- **Now (hackathon MVP):** persistent rotatable PQ wallet program, SDK, Wallet Standard extension, Expo app,
  public benchmarks and Devnet evidence.
- **Q1 2027:**
  - independent audit;
  - sponsored relayer network (gasless UX);
  - address lookup tables for large CPIs;
  - M-of-N PQ multisig (several roots);
  - treasury and upgrade-authority templates for protocols that want PQ custody before the March 31, 2027
    mainnet target.
- **After the protocol migration:** replace the Ed25519 gas burner with native PQ transaction signatures as Solana
  ships them. Wallet addresses and funds do not move.

**Who it is for:**
- long-term holders and treasuries that do not want to depend on a single migration date;
- protocols that need a quantum-safe upgrade or mint authority today;
- wallets that want to ship PQ accounts with the same seed-backup UX users already know.

## License

Apache-2.0. See [LICENSE](LICENSE).

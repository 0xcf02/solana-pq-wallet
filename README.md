# Solana PQ Wallet

**Post-quantum custody and program governance for Solana, working today.** Funds, treasuries and
`BPFLoaderUpgradeable` upgrade authorities live at a persistent smart-wallet address controlled by hash-based
Merkle-Winternitz (WOTS+ / XMSS-style) signatures. The program verifies them on chain with the native `sol_sha256`
syscall, and every signed transaction fits in Solana's 1,232-byte packet. Institutions can additionally require a
classical Ed25519 co-signature (hybrid mode) during the transition period.

| | |
|---|---|
| **Live hub + playground** | **https://solana-pq-wallet.vercel.app** (try it with no wallet: fees sponsored by `/api/relay`) |
| **Whitepaper** | **[docs/WHITEPAPER.md](docs/WHITEPAPER.md)** (3.0): formal construction, security analysis, runtime mechanics, benchmarks and Devnet evidence, ecosystem comparison, threat model and limitations. Generated from [docs/whitepaper/WHITEPAPER.src.md](docs/whitepaper/WHITEPAPER.src.md): every figure comes from a committed artifact, and CI fails on any difference |
| Release notes | [docs/RELEASE_NOTES_v0.5.0.md](docs/RELEASE_NOTES_v0.5.0.md): protocol v4 (on Devnet since 2026-12-16), the HSS/LMS build (not deployed), the rehearsed upgrade and the stage-2 hand-off to a 2-of-3 PQ Squads multisig, with every Devnet command that was run |
| Outside review package | [docs/review/README.md](docs/review/README.md): the unreviewed delta since v0.3.1 (protocol v3 and v4), where to look first, invariants, reproduction |
| Mainnet path | [docs/MAINNET_CANARY.md](docs/MAINNET_CANARY.md): canary prerequisites, limits and freeze conditions; nothing is deployed on mainnet |
| Devnet program | [`PqV5rUyp4YAwKAwkoezzbZJaM5N4kZ1AkKyB9pW9Hsp`](https://explorer.solana.com/address/PqV5rUyp4YAwKAwkoezzbZJaM5N4kZ1AkKyB9pW9Hsp?cluster=devnet): the v0.5.0 build (protocol v4, `8b1666ce…`, SBPFv3, Pinocchio), the build the whitepaper measures, upgraded in place on 2026-12-16 by its own PQ + guardian authority after a rehearsal on a throwaway copy ([`docs/deployment.json`](docs/deployment.json)). **Governed by PQ wallets:** since 2026-12-16 its upgrade authority is the vault [`733bFXbPGn9bc76Mgk98CWpDScHRUB5k7p8NqRwjFkp`](https://explorer.solana.com/address/733bFXbPGn9bc76Mgk98CWpDScHRUB5k7p8NqRwjFkp?cluster=devnet) of a 2-of-3 Squads v4 multisig of PQ wallets of this program with a 24-hour time lock (hand-off [`5fg1m4AC…`](https://explorer.solana.com/tx/5fg1m4ACtqKCAis1Gj2RjoJdR24T1b7kj5qFV7qmLvuRhVBQFeWEaHugtNB1TotF5tY5WZgJQ6o4x4TooLhwub5W?cluster=devnet)); the three member seeds are still held by one maintainer |
| PQ-governed program | [`BTtmBaPS3KmEFvdgYwuA2ofqnApYfbnkPjpjcj1Q7Djr`](https://explorer.solana.com/address/BTtmBaPS3KmEFvdgYwuA2ofqnApYfbnkPjpjcj1Q7Djr?cluster=devnet): its upgrade authority is a PQ wallet PDA, upgraded on Devnet by a PQ signature |
| Devnet evidence | [docs/DEVNET.md](docs/DEVNET.md), rendered from the committed JSON and checked in CI: the protocol v4 build (core wallet, two-phase rotation, revocation of a leaked signature, a v1 transfer, hybrid mode, the opt-in guardian escape, gas relayer), its rehearsed upgrade, and the earlier governance and hand-off under v0.4.0. Counts per build: whitepaper Section 12.4 |
| Web hub + playground + relayer | [`apps/web`](apps/web) (Next.js 16, `/api/relay` Devnet paymaster, deploys on Vercel) |
| SDK | [`packages/sdk`](packages/sdk) (`@0xcf02/solana-pq`; commercial subpaths `/governance`, `/paymaster`, `/swap-fee`) |
| Pricing and enterprise | [`/pricing`](https://solana-pq-wallet.vercel.app/pricing) (4 offerings, cost estimator) and [`/enterprise`](https://solana-pq-wallet.vercel.app/enterprise) (live upgrade-authority exposure scanner) |
| Browser extension | [`solana-pq-wallet-extension.zip`](apps/web/public/downloads/solana-pq-wallet-extension.zip) (Chrome / Brave / Edge, Manifest V3, Wallet Standard) |
| Mobile | [`apps/mobile`](apps/mobile) (Expo, iOS + Android) |
| License | Open core: Apache-2.0, with the paymaster, metering, governance and enterprise-onboarding modules under BSL 1.1 ([details](#18-licensing-open-core)) |
| Business plan | [docs/BUSINESS_PLAN.md](docs/BUSINESS_PLAN.md): products, pricing, unit economics and go-to-market |
| Security review | [docs/SECURITY_REVIEW.md](docs/SECURITY_REVIEW.md): Solana Audit Skill structured review (not a third-party firm audit); SR-01 to SR-05 mitigated in v0.3.1; v0.4.0 addendum re-rates and closes SR-09, 10, 11, 14, 16, 21, 24, 26 and adds SR-56; v0.5.0 addendum (self-assessed) adds SR-57 to SR-69 and mitigates SR-06 on Devnet |
| Assurance artifacts | [docs/assurance](docs/assurance): fuzzing, mutation and proof-of-concept checks, forgery-cost derivation; CI in [.github/workflows/ci.yml](.github/workflows/ci.yml) |
| HSM study | [docs/LMS_HSS_FEASIBILITY.md](docs/LMS_HSS_FEASIBILITY.md): HSS/LMS (SHA-256/192) verifier prototype and measured on-chain cost |
| Program governance | [docs/GOVERNANCE.md](docs/GOVERNANCE.md): the upgrade authority went from one Ed25519 key to a PQ + Guardian wallet (v0.4.0) and to a 2-of-3 Squads multisig of PQ wallets with a 24-hour time lock (v0.5.0); every upgrade is rehearsed; next, member seeds held by different people, then freezing |
| Ecosystem references | [docs/REFERENCES.md](docs/REFERENCES.md): verified notes on SIMD-0385, SIMD-0461, SIMD-0579, Blueshift, Anza PoKoS and Quantumglow |

> **Figures in this README.** Sections 6, 10 and 11 are generated from the committed artifacts of the build Devnet
> serves (`scripts/render-readme.mjs`, checked in CI). The narrative sections were written across releases; where they
> and the whitepaper differ, the whitepaper (also generated and checked) is authoritative.

Built for the Quantum Solana hackathon (`#quantum-`). **Experimental, Devnet only, not audited by a third-party
firm** (assurance: structured Solana Audit Skill reviews, see [section 5](#5-threat-model-and-security-model)).

### Release v0.4.0 (protocol v3)

| Area | Change | Evidence |
|---|---|---|
| One-time-key safety on chain | `RevokeLeaves` burns leaked leaves; expiry mandatory and at most 7 days ahead off rotation; two-phase rotation (`RotateRoot` stages, `ConfirmRotation` must be signed by the new tree) | `tests/integration/tests/protocol_v3.rs`, property and model tests, mutation check |
| Guardians | Timelocked PQ-only `GuardianEscape` from a lost guardian; a Squads vault can be the guardian | `protocol_v3.rs`, `squads.rs` |
| Thresholds and governance | PQ wallets as Squads v4 members: M-of-N PQ control with a time lock, tested against the real Squads program | `squads.rs`, `docs/squads-benchmarks.json`, `docs/GOVERNANCE.md` |
| Tokens | `TransferToken` forwards signed Token-2022 transfer-hook accounts | `transfer_hook.rs` |
| Formats | SDK and relayer build and sponsor legacy, v0 (lookup tables) and v1 (4,096 B) transactions | `packages/sdk/src/tx-format.ts`, Rust-generated vectors |
| Category 3 | `n24` program build: SOL transfer 64,095 CU, 1,727 B (v1) | `docs/benchmarks-n24.json` |
| HSM path | HSS/LMS verifier prototype: 72,522 CU at SHA-256/192, W = 4 | `docs/LMS_HSS_FEASIBILITY.md` |
| Upgrades | v2 state is read and relabeled (no stranding); `sol_log_data` events on key transitions | `protocol_v3.rs` |
| Assurance | CI, deterministic benchmarks, fuzzing, PoCs for every Medium finding, verifiable build | `docs/assurance`, `scripts/verify-build.sh` |
| Self-governance (SR-06) | The Devnet program's upgrade authority moved from one Ed25519 key to a PQ + Guardian wallet of the program; Ed25519-only and PQ-without-guardian upgrades refused on chain; PQ + guardian self-upgrade landed (same ELF); rehearsed first on a copy | `docs/DEVNET.md`, `packages/sdk/scripts/pq-governance-devnet.ts` |
| Relayer and clients | `/api/relay` sponsors every v3 instruction (`ConfirmRotation`, `RevokeLeaves`, `GuardianEscape`); Playground **Revoke leaves**; extension rebuilt for v3 | `apps/web/test/relay-policy.test.ts` |

Deployed to Devnet on 2026-12-15 with fresh evidence ([docs/DEVNET.md](docs/DEVNET.md)), and the program's
upgrade authority handed to PQ + Guardian governance the same day. Still open: a threshold with a time lock, then a
freeze ([docs/GOVERNANCE.md](docs/GOVERNANCE.md)).

---

## Contents

1. [Why: the threat, and who faces it first](#1-why-the-threat-and-who-faces-it-first)
2. [What is new in v0.2 and v0.3](#2-what-is-new-in-v02-and-v03)
3. [Components and architecture](#3-components-and-architecture)
4. [Cryptographic specification (protocol v2)](#4-cryptographic-specification-protocol-v2)
5. [Threat model and security model](#5-threat-model-and-security-model)
6. [On-chain program](#6-on-chain-program)
7. [Hybrid mode: Ed25519 guardian + XMSS](#7-hybrid-mode-ed25519-guardian--xmss)
8. [Post-quantum program governance](#8-post-quantum-program-governance)
9. [Devnet gas relayer (`/api/relay`)](#9-devnet-gas-relayer-apirelay)
10. [Benchmarks: bytes and compute units](#10-benchmarks-bytes-and-compute-units)
11. [Devnet evidence](#11-devnet-evidence)
12. [Browser extension: install guide](#12-browser-extension-install-guide)
13. [Mobile app: run guide](#13-mobile-app-run-guide)
14. [Local setup, tests and Devnet deployment](#14-local-setup-tests-and-devnet-deployment)
15. [Deploy the web hub on Vercel](#15-deploy-the-web-hub-on-vercel)
16. [Limitations](#16-limitations)
17. [Institutional production roadmap](#17-institutional-production-roadmap)
18. [Licensing (open core)](#18-licensing-open-core)

---

## 1. Why: the threat, and who faces it first

- **Every Solana address is an Ed25519 public key.** Shor's algorithm on a cryptographically relevant quantum
  computer recovers an elliptic-curve private key from its public key, and on Solana the public key *is* the
  address. Addresses are public forever (harvest now, drain later).
- **Solana is migrating, on a schedule.** The Solana Foundation published its post-quantum roadmap
  ([Solana is going post-quantum](https://solana.com/news/solana-is-going-post-quantum)) on December 3, 2026:
  post-quantum protection for user assets on mainnet by **March 31, 2027**, and post-quantum consensus by the end
  of 2027, with a recovery-key native program planned for Q1 2027. Its reference implementation,
  [`solana-program/pq-key-registry`](https://github.com/solana-program/pq-key-registry) (status: demo, no program
  id, not audited), lets a wallet commit to ML-DSA, FN-DSA and SLH-DSA keys that patched validators would accept
  after a cluster halt and snapshot restore; since PR #28 (merged December 11, 2026) it also accepts keys made in
  HSMs and wallets without a readable seed (MPC, hardware wallets). A Falcon syscall proposal (SIMD-0461) was
  closed without merging on June 17, 2026.
- **What the registry does not give** (its protocol document): protection before a halt and restore, thresholds
  (a registered tree is 1-of-n), or coverage of PDAs ("PDAs may not register"). Upgrade, treasury, mint and DAO
  authorities need governance (thresholds, time locks, auditable hand-offs), not only a backup key:
  - a program's **`BPFLoaderUpgradeable` upgrade authority**, where whoever recovers one Ed25519 key can replace
    the code for every user at once;
  - **treasury, mint and DAO-executor authorities**, which are single Ed25519 keys or multisigs of them.

  These keys are high-value, long-lived and already public, which makes them the first systemic target.
- **Lattice signatures are possible on chain, but heavy.** Since 4,096-byte v1 transactions (SIMD-0385) activated
  (mainnet slot 447,120,000, epoch 1035; Devnet slot 492,480,000), a Falcon-512 (666 B) or ML-DSA-44 (2,420 B)
  signature fits in a transaction, and Blueshift's open-source verifier checks Falcon-512 without any syscall at
  **~175k CU** (~133k CU with nonstandard TurboSHAKE). Solana PQ Wallet verifies its XMSS / WOTS+ signature in
  **~42k CU** with the native `sol_sha256` syscall, inside a **legacy 1,232-byte transaction**, and relies only on
  SHA-256. If the Keccak syscall SIMD-0579 lands (a Foundation Q1 2027 milestone expected to halve PQ signature
  cost), lattice verification would cost roughly 2× our complete action instead of 4× (an inference): cost then
  stops being the argument, and the SHA-256-only assumption and governance remain.

**Solana PQ Wallet closes that gap now.** The same smart wallet holds SOL, SPL and Token-2022 balances, and acts
as the upgrade authority, mint authority or DAO executor of any program. Its security rests only on SHA-256, plus
an optional classical co-signer.

> Sources: the Foundation posts were read from their sources in `solana-foundation/solana-com`; registry facts from
> its README and `docs/PROTOCOL.md`. Full citations: [docs/WHITEPAPER.md](docs/WHITEPAPER.md#references).

### How it compares (verified December 15, 2026; details in [docs/REFERENCES.md](docs/REFERENCES.md))

| Project | Scheme and cost | Status | Difference from Solana PQ Wallet |
|---|---|---|---|
| **Solana PQ Wallet** (this repo) | WOTS+ / XMSS, SHA-256 via `sol_sha256`; sizes and compute units of the build Devnet serves in [section 10](#10-benchmarks-bytes-and-compute-units) | Devnet runs protocol v4 (evidence in [section 11](#11-devnet-evidence); the program governs its own upgrades); not third-party audited | On-chain bitmask and revocation, two-phase rotation, hybrid co-signing (Ed25519 or a Squads vault), loader-v3 governance, M-of-N through Squads |
| **PQ Key Registry** (`solana-program/pq-key-registry`) | Commits ML-DSA / FN-DSA / SLH-DSA keys; post-Q-day spend 1.8-8.1 KB | Demo; no program id; not audited | Protects every Ed25519 account in place, after a halt; 1-of-n per wallet; PDAs cannot register |
| **Squads / Altitude** | Falcon-512 signing on mainnet; ML-DSA being added; "lattice-based and hash-based" target | Broader rollout "early Q1 2027" | Native PQ multisig signers; this wallet can be a Squads member or a Squads-guarded account |
| **Blueshift Vector** | Winternitz 849 B at 36.2k CU; XMSS (256 signatures per key) 1,037 B at 37.8k CU; Keccak-256 (verify + advance only) | Not deployed, audit not complete | Same PDA + hash-based pattern; rotation does not track spent keys or require a new key; no upgrade-authority governance |
| **Blueshift `solana-falcon512`** | Falcon-512, 666 B signature, 897 B key; ~175k CU (SHAKE256), ~133k CU (TurboSHAKE256), no syscall | Verifier crate, not audited | Lattice; about 4× our CU; runtime wire keys need v1 transactions |
| **Anza PoKoS** (`ed25519-pokos-program`) | STARK proof of knowledge of the Ed25519 seed: ~66 KB proof, ~5.6 GB prover RAM, 25 planned `Verify` steps assuming 4,096-B transactions | On-chain verifier still a placeholder | Ownership proof the Foundation asks developers to support; not used by the registry protocol v1 |
| **Anza Quantumglow** | Hash-based XMSS-style "Ax" votes for consensus | Research proposal | Same cryptographic family for consensus; it notes that user vaults do not protect fee-payer accounts, and our fee-payer-only relayer lets users hold no fee-payer key at all (the relayer's own key stays exposed, bounded by float caps) |

## 2. What is new in v0.2 and v0.3

| Upgrade | What it does | Cost |
|---|---|---|
| **RFC 8391 / FIPS 205-style domain separation** | Every one of the ~600 SHA-256 calls of a verification runs under its own tweak: a per-tree seed binding the program id, the wallet's permanent genesis public seed and the epoch, plus a 16-byte ADRS `[type, chain, step, height, epoch, leaf, index]`. | 0 bytes, about 3% more CU |
| **Randomized, wallet-bound intent digest** | Signed digest = `H("…-v2" \|\| R \|\| program_id \|\| state_pda \|\| wallet_pda \|\| epoch \|\| leaf \|\| expiry_slot \|\| tag \|\| body)`. `R` is a 16-byte per-signature randomizer (SLH-DSA style) that defeats offline digest-collision attacks by whoever composes the action. | +16 bytes |
| **Hybrid Ed25519 + XMSS mode** | `SetGuardian` stores an Ed25519 guardian; every PQ action then also needs its signature. Enabling, changing and disabling are PQ-signed and need the current and new guardian. | 0 instruction bytes; +1 byte (guardian = fee payer) or +97 bytes (separate key) |
| **PQ program upgrade authority** | SDK module, CLI script and playground flow that make the wallet PDA a program's loader-v3 upgrade authority, then upgrade the program or hand the authority over with PQ-signed `Execute`. | 1,135 bytes per upgrade |
| **Devnet gas relayer `/api/relay`** | Policy-checked paymaster: it signs only as fee payer, so evaluators drive PQ transactions with no Ed25519 key at all. It can refuse a transaction, never alter one. | none for the user |

Protocol v2 changes the hash tweaks, the digest and the state layout (128 bytes, version 2). The Devnet program
was upgraded in place: the program id is unchanged, and v1 state accounts are rejected (`InvalidStateAccount`).

**v0.2.1 (client and relayer hardening, no on-chain change).** It follows an internal security triage:

| Change | Why |
|---|---|
| Atomic leaf reservation: `nextAuth` picks **and records** the leaf under a lock (in-process, plus Web Locks across tabs and extension contexts); every leaf-state write is read back, and a failed write aborts before signing | Two concurrent requests (for example two dApp approvals in the extension) could otherwise sign two messages with one leaf. If both then fail on chain, the leaf stays unspent while two signatures are public, and a classical forgery then costs a median of about 2^29 hashes (`docs/assurance/forgery-after-reuse.json`); since v0.4.0 such leaves can be revoked on chain |
| Rotation intents valid for about 24 h, persisted before broadcast and resent byte for byte on retry; 2 regular leaves (61, 62) kept as rotation fallbacks | A failed or dropped `RotateRoot` is retried without ever signing leaf 63 twice, and an expired one can still rotate |
| Extension approval screen decodes the instruction the wallet PDA would sign: System `Assign` / `Allocate` of the wallet are **blocked**, authority changes, closes, delegations, upgrades and unrecognized programs (**Unverified CPI (High Risk)**) need an explicit acknowledgment | One blind approval of `Assign(wallet)` would let another program debit all of the wallet's SOL |
| Relayer: priority fee capped at 1,000 micro-lamports per CU, per-wallet budget (charged only after simulation passes), per-IP and global `Initialize` budgets, platform-wide per-IP firewall rule | Bounds what transactions that pass simulation and revert on chain can cost the relayer |

**v0.3.0 (commercial layer, no on-chain change).** It turns the [business plan](docs/BUSINESS_PLAN.md) into live
product surfaces. `crates/pq-xmss` and `programs/pq-wallet` are unchanged; the new commercial modules are BSL 1.1.

| Module | What it does |
|---|---|
| Paymaster tiers and metering (`/api/relay`, `@0xcf02/solana-pq/paymaster`) | `Authorization: Bearer <key>` selects Pro ($199/month, $0.015 per action, +10% gas), Business ($999, $0.008, +8%) or Enterprise (custom, +3-5%); no key is the free public Devnet tier. Every sponsored transaction gets a structured metering log and `x-pq-*` headers; `RotateRoot` is metered at $0. A tier changes only the record: the anti-drain policy, budgets and fee-payer-only invariant are identical for everyone, and Devnet traffic is recorded `devnet-free`, never charged |
| Swap-fee helper (`@0xcf02/solana-pq/swap-fee`) | `TREASURY_FEE_TIERS` (35 / 20 / 10 / 10 / 5 bps), `resolveSwapFeeBps`, `buildJupiterSwapFeeQuote` for Jupiter Swap V2 `/build` (`platformFeeBps`, `feeAccount`, `maxAccounts` capped at 16), and `checkJupiterBuild`, which refuses a route unless the fee signed in the instruction equals the tier, the route is one direct pool (`/build` has no direct-routes flag, so this is enforced client-side), the fee account is present and the PQ `Execute` fits 1,232 bytes. No second fee-transfer instruction is ever added |
| Fee transparency (`decodeJupiterSwap`, `estimateExecuteTransactionBytes`, Apache-2.0 core) | Decodes Jupiter v6 `route` / `route_v2` families (fee, slippage, route steps; layouts checked against mainnet transactions) and computes the exact PQ transaction size before any leaf is reserved. The extension shows both next to the P4 review, and refuses an oversized transaction before reserving a one-time key. Measured today: a direct route fits only with at most 6 inner accounts, and Jupiter's `route_v2` alone needs 10, so swap routing waits for v0 transactions with lookup tables inside `Execute` (planned Q2 2027) |
| [`/pricing`](https://solana-pq-wallet.vercel.app/pricing) | The four offerings and tiers of the plan, an interactive paymaster / swap / assessment estimator built on the SDK tables, the "Complements Squads" positioning and a Devnet / assurance-status disclosure |
| [`/enterprise`](https://solana-pq-wallet.vercel.app/enterprise) | Live `BPFLoaderUpgradeable` (and loader-v4) authority scanner on Mainnet, Devnet or a custom RPC: Single On-Curve Ed25519 Key, Squads v3 / v4 Vault, SPL Governance, PQ Wallet PDA (re-derived from the seeds when possible), Other PDA or Immutable; registry eligibility, migration scope, a copy-ready `@0xcf02/solana-pq/governance` command and an Assessment request |

**v0.3.1 (security remediation, no on-chain change).** It closes the five Medium findings of the
[Solana Audit Skill security review](docs/SECURITY_REVIEW.md), all off-chain. `programs/` and `crates/` are
unchanged, so the deployed Devnet program and the 36 transactions in [`docs/DEVNET.md`](docs/DEVNET.md) still apply.

| Finding | Change |
|---|---|
| SR-01: leaf history was device-local | Before its first signature in a tree, the client scans the state PDA's history (failed transactions included) and marks every leaf that carries a signature of this wallet's key; look-alike instructions from other keys are ignored, and an unreadable history aborts before anything is signed. `RotateRoot` is signed with expiry 0, so a retry on any device re-signs byte-identical bytes, and a published rotation that did not land is resumed from the chain |
| SR-02: the relay's reply was trusted | `RelayFeePayer.submit` accepts a reply only if it carries the submitted message, a valid relayer signature and the client's signatures unchanged, and reports that transaction's own signature. A pending rotation is cleared only when the state account shows the epoch has advanced |
| SR-03: sponsored rent could be recovered | A sponsored buffer must be initialized in the same transaction with a PQ wallet PDA as authority, and a sponsored token account must belong to an acting PQ wallet or receive its `TransferToken`. Rent has per-IP and global lamport budgets, and the relayer's simulated balance may drop by at most its fee plus that rent |
| SR-04: extension setup instructions could use the gas burner | The extension refuses any dApp instruction that lists the burner, whatever signer flag it declares, and lists every setup instruction on the approval screen |
| SR-05: a PQ upgrade covered the buffer's address only | `PqUpgradeAuthority.upgrade` reads the buffer first: its authority must be the wallet PDA (so no Ed25519 key can still rewrite it) and its SHA-256 must match `expectedSha256` when given; the hash is returned |

## 3. Components and architecture

| Component | Path | What it does |
|---|---|---|
| On-chain program | [`programs/pq-wallet`](programs/pq-wallet) | Pinocchio SBPFv3 program: `Initialize`, `TransferSol`, `TransferToken`, `Execute` (arbitrary CPI), `RotateRoot`, `SetGuardian` |
| Crypto core | [`crates/pq-xmss`](crates/pq-xmss) | `no_std` WOTS+ / Merkle verification with v2 tweakable hashing, shared by the program, tests and vector generator |
| Governance demo program | [`programs/governed-demo`](programs/governed-demo) | Tiny program (v1 / v2 builds) whose upgrade authority is a PQ wallet |
| SDK | [`packages/sdk`](packages/sdk) | `@0xcf02/solana-pq`: keys, signing, builders, leaf tracking, hybrid guardian, relayer client; `/governance` subpath |
| Web hub | [`apps/web`](apps/web) | Landing page, playground (relay, hybrid, governance), `/api/relay` paymaster, extension download |
| Browser extension | [`apps/extension`](apps/extension) | Manifest V3 Wallet Standard wallet, built into a downloadable `.zip` |
| Mobile app | [`apps/mobile`](apps/mobile) | Expo / React Native wallet (iOS, Android), seed in the OS keychain |
| Tests | [`tests/integration`](tests/integration) | LiteSVM integration suite (wallet, hybrid, loader-v3 governance) + CU/byte benchmarks |

```mermaid
flowchart LR
  subgraph Client["Client (SDK: web, extension, mobile, CLI)"]
    Seed["32-byte master seed"] -->|"PRF per epoch"| Tree["64 WOTS+ keys<br/>Merkle tree h=6"]
    Tree -->|"R + sign(leaf, digest)"| Sig["16 B R + 560 B sig<br/>+ 96 B auth path"]
    Guardian["Ed25519 guardian<br/>(hybrid mode, optional)"]
  end
  Relay["Fee payer: /api/relay<br/>or gas burner<br/>(no authority)"]
  subgraph Solana["Solana (Devnet)"]
    Prog["pq-wallet program"]
    State["State PDA<br/>root, pub_seed, epoch,<br/>u64 bitmask, guardian"]
    Wallet["Wallet PDA<br/>(persistent address)"]
    Targets["System / SPL Token /<br/>loader-v3 / any program"]
  end
  Sig --> Tx["Transaction < 1,232 B"]
  Guardian -->|"co-signature"| Tx
  Relay -->|"fee-payer signature"| Tx
  Tx --> Prog
  Prog -->|"verify (sol_sha256),<br/>guardian check, burn leaf"| State
  Prog -->|"invoke_signed"| Targets
  Wallet -. "signer / upgrade authority" .-> Targets
```

**Two PDAs per wallet**, both seeded with `vault_id = root_0 || pub_seed_0` (the first tree):

- `state = PDA(["pq-state", vault_id])` is program-owned (128 bytes): current root, public seed, epoch, spent-leaf
  bitmask, action count and guardian.
- `wallet = PDA(["pq-wallet", vault_id])` is system-owned and holds no data. It is the address: it holds SOL, owns
  token accounts, holds authorities and signs every CPI through `invoke_signed`.

Because the address depends only on the *first* tree, `rotate_root` can replace the tree any number of times while
the address, the token accounts and every authority the wallet holds stay put.

## 4. Cryptographic specification (protocol v2)

The WOTS+ and Merkle layers follow SLH-DSA (FIPS 205, "simple" SHA-2 instantiation) and the tweakable-hash
discipline of RFC 8391 (XMSS), with the NIST category 1 parameters of SLH-DSA-SHA2-128.

| Parameter | Value |
|---|---|
| Hash | SHA-256 (`sol_sha256` on chain, `sha2` / `@noble/hashes` off chain) |
| Security parameter `n` | 16 bytes; every hash output truncated to `n` |
| Winternitz `w` | 16 (4 bits per digit) |
| Chains | `len1` = 32 message digits, `len2` = 3 checksum digits, `len` = 35 |
| Signature | 35 x 16 = **560 bytes**, plus the 16-byte message randomizer `R` |
| Merkle tree | height 6, **64 one-time keys per root**, leaf 63 reserved for `RotateRoot` |
| Authentication path | 6 x 16 = **96 bytes** |
| Replay protection | on-chain u64 spent-leaf bitmask, epoch, optional expiry slot |

### 4.1 Tweakable hash and domain separation

```
seed  = Trunc16(SHA-256("SOLANA-PQ-WALLET/v2/tweak" || program_id || genesis_pub_seed || pub_seed || epoch_le32))
ADRS  = [type, chain, step, height, epoch_be32, leaf_be32, index_be32]                    (16 bytes)
T(M)  = Trunc16(SHA-256(seed || ADRS || M))
```

| `type` | Use | Fields set |
|---|---|---|
| 0 `WOTS_HASH` | one chain step | `chain`, `step`, `epoch`, `leaf` |
| 1 `WOTS_PK` | compress the 35 chain ends into a leaf | `epoch`, `leaf` |
| 2 `TREE` | Merkle node | `height` (1..6), `epoch`, `index` |
| 3 `WOTS_PRF` | derive a secret chain start (off chain) | `chain`, `epoch`, `leaf` |

- **Every call is a distinct function.** The `(seed, ADRS)` pair differs for every chain step, leaf compression
  and node, across leaves, epochs, wallets and program deployments. An attacker facing `T` targets gets no
  `T`-fold speed-up (multi-target precomputation), which is what makes truncation to 128 bits sound. Unit tests
  check that each field changes the output.
- **Zero extra bytes.** `seed || ADRS || chain value` is 48 bytes: still one SHA-256 block per chain step. The
  seed is computed once per verification.
- **Why the genesis public seed, not the wallet PDA, inside the tree hashes.** The wallet PDA is derived from the
  first root (that commitment is what makes `Initialize` front-running harmless), so the first root cannot depend
  on the PDA: the binding would be circular. The genesis public seed is the half of the PDA seed that is known
  before the tree exists, so it binds every tree generation of a wallet to that wallet. The full `wallet_pda` and
  `state_pda` are bound explicitly in every signed digest (4.2).

### 4.2 Randomized, wallet-bound intent digest

```
R      = Trunc16(SHA-256("SOLANA-PQ-WALLET/v2/msg-rand" || SK.seed || leaf || program_id || state || wallet
                         || expiry || tag || body))                              (deterministic, secret)
digest = Trunc16(SHA-256("SOLANA-PQ-WALLET-v2" || R || program_id || state_pda || wallet_pda
                         || epoch_le32 || leaf_le32 || expiry_slot_le64 || tag || body))
d[0..32] = base-16 digits of digest; csum = sum(15 - d_i); d[32..35] = digits of csum
sig_i    = F^{d_i}(sk_i), i = 0..34
```

**Why `R`?** WOTS+ signs a 128-bit digest. Without a randomizer, whoever composes an action (for example a dApp
proposing an `Execute` through the extension) could search offline for two bodies with the same digest, about
2^64 work, have the benign one signed, and replay the signature on the malicious one. `R` is unpredictable without
the secret seed and fixed only at signing time, so a forgery needs a second preimage of a fixed digest instead:
2^128 classically, 2^64 with Grover, as for SLH-DSA-128. `R` travels in the instruction (16 bytes), as it does in
an SLH-DSA signature.

| Digest field | Attack it closes |
|---|---|
| `program_id` | cross-deployment replay |
| `state_pda`, `wallet_pda` | cross-wallet replay |
| `epoch` | replay after rotation |
| `leaf` | one-time nonce (bitmask) |
| `expiry_slot` | late submission of a signed but unlanded intent |
| `body` | any change to amounts, accounts, privileges or CPI data |

The Solana blockhash is **not** signed. A PQ intent can be produced on an air-gapped machine and submitted later by
any relayer, bounded by its expiry slot, which matters if durable nonces are removed (SIMD-0723, as reported by
[Unchained](https://unchainedcrypto.com/anzas-plan-to-kill-solanas-durable-nonces-puts-custodians-on-a-six-month-clock/)).

| Action | Signed body |
|---|---|
| `TransferSol` | `destination || lamports` |
| `TransferToken` | `token_program || source || mint || destination || amount || decimals` |
| `Execute` | `target_program || n || (pubkey_i || flags_i)* || data_len || data` (every account, privilege bit and data byte) |
| `RotateRoot` | `new_root || new_pub_seed` |
| `SetGuardian` | `new_guardian` (32 zero bytes = disable) |

### 4.3 Verification and key derivation

```
on chain:  pk_i = F^{15 - d_i}(sig_i);  leaf = T(WOTS_PK, pk_0..pk_34);  root' = fold 6 siblings with T(TREE, ...)
           accept iff root' == state.root and bit[leaf] == 0 (and the guardian signed, in hybrid mode)
           then bit[leaf] := 1, before any CPI

SK.seed(e)  = SHA-256("SOLANA-PQ-WALLET/v2/sk-seed" || master || e_le32)
PK.seed(e)  = Trunc16(SHA-256("SOLANA-PQ-WALLET/v2/pub-seed" || master || e_le32))
sk[leaf][i] = Trunc16(SHA-256(seed(e) || ADRS(WOTS_PRF, chain = i, epoch = e, leaf) || SK.seed(e)))
```

The checksum makes any forgery that advances chains lower a checksum digit, which would require inverting the
hash; a unit test tries every single-digit forgery. Rust and TypeScript agree bit for bit on tweak seeds, ADRS,
randomizers, roots, digests, signatures and authentication paths, enforced by cross-language vectors
([`packages/sdk/test/vectors.json`](packages/sdk/test/vectors.json), from
`cargo run -p pq-xmss --features signer --example vectors`).

**Why n = 16?** With `w` = 16, `n` = 20 needs an 860-byte signature and `n` = 24 a 1,224-byte one. With the
authentication path, an SPL transfer's accounts and the fee-payer signature, both exceed 1,232 bytes. `n` = 16 is
the SLH-DSA-128 security parameter; v2's domain separation and randomized digest are what make that truncation
sound. 4,096-byte v1 transactions (SIMD-0385, active on mainnet and Devnet; the size was first proposed in
SIMD-0296, still in Review) make room for `n` = 24 (category 3). Since v0.4.0 it exists as the separate `n24`
program build (SOL transfer 1,727 B, 64,095 CU, `docs/benchmarks-n24.json`); the SDK and relayer build and
sponsor v1 transactions.

**Why h = 6?** 64 leaves fill exactly one u64 bitmask word and cost 6 hashes per proof. `rotate_root` chains
unlimited trees behind the same address.

## 5. Threat model and security model

**Assets.** Wallet balances (SOL, SPL, Token-2022), and every authority held by the wallet PDA: program upgrade
authorities, mint authorities, DAO executors.

**Assumptions.** SHA-256 truncated to 128 bits behaves as a random function for preimage and second-preimage
search (the SLH-DSA-128 assumption). Solana's runtime correctly enforces PDA signing, account ownership and the
transaction signatures it verifies.

| Adversary / threat | Mitigation | Residual risk |
|---|---|---|
| Quantum attacker breaking Ed25519 (Shor) | No Ed25519 key controls funds or authorities in PQ-only mode; fee payers have zero authority | In hybrid mode the guardian alone is not enough (the PQ signature is still required) |
| Generic preimage search on 128-bit hashes (Grover) | n = 16 = SLH-DSA category 1: about 2^64 quantum queries, sequential | Category 1 by design; category 3/5 needs larger transactions (roadmap) |
| Multi-target / precomputation attacks on truncated hashes | Per-tree seed (program, wallet, epoch) + 16-byte ADRS per call | None known beyond generic bounds |
| Digest collision by the party composing an action | 16-byte secret randomizer `R` in every digest | Second preimage only: 2^128 classical / 2^64 quantum |
| Replay (same tx, same intent, other wallet, other program, old tree) | Bitmask, leaf + epoch + state + wallet + program id in the digest | None (tested on chain) |
| Malicious relayer (swap destination, accounts, privileges, data, spill) | Every byte of the action is signed | Censorship or delay only |
| Relayer drain via sponsored transactions | Strict policy: relayer key refused in every spendable position; priority fee <= 400 lamports per transaction; sponsored buffers and token accounts bound to a PQ wallet; per-IP, per-wallet and global transaction and rent budgets; simulation with signature verification and a cap on the relayer's simulated balance drop | A transaction can pass simulation and revert on chain (base fee lost, no leaf burned), within those budgets; rent the relayer pays for a PQ wallet's own state, buffers and token accounts (Devnet) |
| One-time key reuse (two messages, one leaf) | Leaf reserved and recorded under a lock before signing, write verified (failure aborts); bitmask on chain; expiry slot; before the first signature in a tree, the leaves exposed on chain (failed transactions included) are recovered from the state PDA's history; deterministic rotation intents resent byte for byte | A signature that never reached the chain (dropped, or withheld by a relayer) cannot be recovered after a restore, and two devices used at the same time cannot see each other's attempts. Use one device per seed; after a restore, rotate first |
| Malicious dApp request through the extension | The wallet PDA's instruction is decoded before approval: `Assign` / `Allocate` of the wallet blocked, high-risk and unrecognized programs need an acknowledgment; any instruction that lists the gas burner is refused, and setup instructions are listed | A user who acknowledges a hostile high-risk instruction still signs it |
| Front-running `Initialize` | Wallet id = first root: same root, same state | Guardian cannot be set at `Initialize` for this reason |
| Guardian key loss in hybrid mode | Guardian may be a multisig PDA invoking via CPI; change requires PQ + both guardians | A lost guardian freezes the wallet (by design of dual control); a timelocked PQ-only escape hatch is on the roadmap |
| Compromised classical guardian | PQ signature still required | None for theft; the guardian can refuse to co-sign |
| Upgrade-authority hijack | Authority is the wallet PDA; only `Execute` (PQ, plus guardian) can upgrade or move it; the old Ed25519 deployer is rejected on chain (`IncorrectAuthority`) | Same as the wallet |

**Not covered:** side channels in client devices, seed backup hygiene, and the Devnet relayer's availability.

**Assurance.** The code is **not externally audited by a third-party firm**. Security assurance is driven by
structured Solana Audit Skill reviews (`auditor-skill` methodology), with findings and fixes tracked publicly in
this repository; the v0.2.1 P1-P4 hardening (section 2) is the first published round. Institutional trust rests on
(a) hybrid defense in depth: `SetGuardian` keeps the customer's existing Squads or HSM key a mandatory co-signer;
(b) a minimal, reproducible Apache-2.0 core: a Pinocchio program (section 6) and Rust / TypeScript parity vectors;
(c) live Devnet evidence of the build Devnet serves (section 11). A third-party firm audit is optional, client-funded or
Foundation-grant-sponsored.

The latest round is the **[Solana Audit Skill security review](docs/SECURITY_REVIEW.md)** of commit `921c1ad`
(December 15, 2026): no Critical or High findings, and five Medium findings, all off-chain (SDK leaf-history
recovery and relay-reply checks, relayer rent sponsorship, extension setup instructions, upgrade-buffer
binding). All five are **mitigated in v0.3.1** (section 2), each with regression tests that replay its exploit
path; Low and Informational findings remain tracked in the review. It is a structured review, not a third-party
firm audit.

## 6. On-chain program

<!-- generated:program -->
Written with [Pinocchio](https://github.com/anza-xyz/pinocchio) 0.12: no allocator, zero-copy state,
51,296-byte SBPFv3 ELF `8b1666ce…` (protocol v4), the build Devnet serves
([`docs/deployment.json`](docs/deployment.json)).
<!-- /generated:program -->

| Tag | Instruction | Accounts | Notes |
|---|---|---|---|
| 0 | `Initialize { root, pub_seed }` | payer (s,w), state (w), system | No PQ signature: the wallet id *is* the first root. Pre-funded (griefed) state PDAs are handled. |
| 1 | `TransferSol { auth, lamports }` | state (w), wallet (w), destination (w), system, [guardian (s)] | System transfer signed by the wallet PDA |
| 2 | `TransferToken { auth, amount, decimals }` | state (w), wallet, source (w), mint, destination (w), token program, [guardian (s)] | `TransferChecked`; SPL Token and Token-2022 |
| 3 | `Execute { auth, n, flags[n], data }` | state (w), wallet, target, `n` accounts, [guardian (s)] | Arbitrary CPI with the wallet PDA as signer (max 16 inner accounts; self-CPI forbidden) |
| 4 | `RotateRoot { auth, new_root, new_pub_seed }` | state (w), pending (w), wallet (w), system, [guardian (s)] | Stage the next tree in the pending PDA (rent from the wallet, refunded on confirmation). Signed by leaf 63 it may omit the expiry but cannot replace a pending rotation unless leaf 63 is the last unspent leaf (invariant I7, protocol v4) |
| 5 | `SetGuardian { auth, new_guardian }` | state (w), current guardian (s), new guardian (s) | Enable, change or disable hybrid mode; cancels a guardian escape |
| 6 | `RevokeLeaves { auth, mask }` | state (w), [guardian (s)] | Burn leaked leaves (never leaf 63) |
| 7 | `ConfirmRotation { auth }` | state (w), pending (w), wallet (w), [guardian (s)] | Signed by a leaf of the staged tree: epoch + 1, bitmask = that leaf, same address |
| 8 | `GuardianEscape { auth }` | state (w), escape policy | PQ-only, and only if owner and guardian opted in (tag 9): start a timer of the opted-in delay on the cluster clock, then remove the guardian; any guardian-co-signed action cancels it |
| 9 | `SetEscapeDelay { auth, delay_secs }` | state (w), escape policy (w), payer (s, w), system, guardian (s) | Protocol v4: PQ key + guardian opt into the escape with a delay of 1 to 365 days in seconds, bound to that guardian; 0 turns it off |

`TransferToken` takes optional `n, flags[n]` and `n` Token-2022 transfer-hook accounts, all signed. Expiry 0 is
accepted only for `ConfirmRotation`, `RevokeLeaves` and a `RotateRoot` signed by leaf 63; any expiry must be at most
1,512,000 slots ahead.

`auth` is the 684-byte header `leaf u32 || expiry_slot u64 || R[16] || signature[560] || auth_path[96]`.

**Checks, in order.** State owner, size, discriminator and version; leaf range; reserved leaf 63; expiry (Clock);
spent bit; guardian co-signature (hybrid mode); WOTS+ and Merkle verification under the v2 tweak seed; set the
spent bit; wallet PDA check; CPI.

**Errors** (`custom program error: 0x..`):

| Code | Name | Code | Name |
|---|---|---|---|
| 0 | InvalidInstruction | 8 | InvalidProgram |
| 1 | InvalidLeafIndex | 9 | TooManyAccounts |
| 2 | LeafAlreadySpent | 10 | SelfCpiForbidden |
| 3 | InvalidSignature | 11 | AlreadyInitialized |
| 4 | SignatureExpired | 12 | InvalidPda |
| 5 | ReservedLeaf | 13 | InvalidAccountFlags |
| 6 | InvalidStateAccount | 14 | GuardianSignatureMissing |
| 7 | InvalidWalletAccount | 15 | InvalidGuardian |
| 16 | ExpiryRequired | 20 | InvalidRotation |
| 17 | ExpiryTooFar | 21 | NoGuardian |
| 18 | InvalidRevocation | 22 | EscapeNotReady |
| 19 | InvalidPendingRotation | 23 | UnsupportedStateVersion |
| 25 | EscapeDisabled | 24 | TooManyHookAccounts |
| 26 | InvalidEscapeDelay | 27 | InvalidEscapePolicy |
| 28 | RotationAlreadyPending | | |

**State layout** (128 bytes, version 4, byte-compatible with versions 2 and 3): `[0]` discriminator `0x50`, `[1]`
version, `[2..4]` bumps, `[4..8]` epoch, `[8..16]` spent bitmask, `[16..24]` action count, `[24..56]` vault_id,
`[56..72]` root, `[72..88]` pub_seed, `[88..120]` guardian (zero = PQ only), `[120..128]` guardian-escape ready time
in unix seconds (zero = none; a version-3 value, a slot, is ignored). Older states are relabeled 4 on their first
action. The escape opt-in lives in a separate 48-byte PDA `["pq-escape", vault_id]`.

## 7. Hybrid mode: Ed25519 guardian + XMSS

Hash-based signatures are new to most custody stacks. Hybrid mode lets an institution keep a classical control in
place while they earn trust: an attacker then needs **both** a post-quantum and a classical break.

- `SetGuardian` stores a 32-byte guardian key. From then on every PQ-authorized instruction (including
  `RotateRoot` and `SetGuardian` itself) must list the guardian as a signer, in any position. The guardian adds
  **no instruction data**.
- Enabling or changing needs the PQ signature, the current guardian and the **new** guardian (proof of
  possession, so a typo cannot freeze the wallet). The guardian cannot be the wallet PDA, the state PDA or the
  program (`InvalidGuardian`).
- It cannot be set during `Initialize`: an unauthenticated initializer could otherwise front-run with its own
  guardian and freeze the wallet.
- **Cost.** If the guardian is also the fee payer, its signature is already in the transaction and the only cost
  is one account index: **+1 byte** (995 to 996 B for a SOL transfer). A separate guardian costs one key and one
  signature: **+97 bytes**. CU is unchanged within sampling noise.
- **Who can be a guardian.** Any account that can sign: an HSM-backed Ed25519 key, or a multisig PDA that invokes
  the wallet program through CPI with `invoke_signed`.

```ts
const client = new PqWalletClient(connection, wallet, institutionKey);   // fee payer
await client.setGuardian(institutionKey);                                // guardian = fee payer: +1 byte
await client.transferSol(destination, 1_000_000n);                       // XMSS + Ed25519
```

## 8. Post-quantum program governance

The wallet PDA can hold a program's `BPFLoaderUpgradeable` upgrade authority. From then on, upgrades and authority
hand-offs are loader-v3 instructions wrapped in `Execute`, so the PQ signature covers the program, the buffer, the
spill account and the new authority byte for byte.

```ts
import { PqUpgradeAuthority } from '@0xcf02/solana-pq/governance';

const gov = new PqUpgradeAuthority(client);               // client of the governance wallet
await gov.status(program);                                // { authority, governedByThisWallet, ... }
await gov.upgrade(program, bufferOwnedByWallet, spill);   // PQ-signed loader-v3 Upgrade (1,135 B)
await gov.setAuthority(program, successorWalletPda);      // PQ -> PQ hand-off, or null to freeze
```

- [`packages/sdk/scripts/governance-devnet.ts`](packages/sdk/scripts/governance-devnet.ts) (`npm run
  governance:devnet`) reproduces the full lifecycle on Devnet: deploy with an Ed25519 key, hand the authority to a
  PQ wallet, enable hybrid mode, stage v2 in a PQ-owned buffer, two attacks rejected on chain, PQ upgrade, the
  program logs v2, PQ hand-off to a successor PQ wallet.
- [`packages/sdk/scripts/pq-governance-devnet.ts`](packages/sdk/scripts/pq-governance-devnet.ts) (`npm run
  pq-governance:devnet`) applies the same flow to this program itself. `rehearse` runs it on a throwaway copy of
  the exact ELF, then hands the authority back and closes the copy. `handoff` does it on the live program and
  proves the path with a PQ + guardian self-upgrade to the identical ELF. Both ran on 2026-12-15
  ([docs/DEVNET.md](docs/DEVNET.md)).
- The playground (`/playground`, Governance tab) shows the live governed program's authority read from its ProgramData
  account, and lets anyone create a loader-v3 buffer owned by their own PQ wallet, then hand its authority over
  or close it, all PQ-signed and relay-sponsored.
- The LiteSVM suite covers the same flow, including tampered spill accounts and the powerless former authority.

## 9. Devnet gas relayer (`/api/relay`)

Solana still needs one Ed25519 fee-payer signature per transaction. The hub's
[`/api/relay`](apps/web/src/app/api/relay/route.ts) route plays that role on Devnet, standing in for
protocol-level fee sponsorship:

```
GET  /api/relay                          -> { relayer, programId, dripLamports, policy, tier, metering }
POST /api/relay { transaction: base64 }  -> { signature, transaction, metering }   (relayer signs as fee payer)
POST /api/relay { op: "drip", state, wallet } -> 0.02 Devnet SOL to an initialized PQ wallet
```

The client is `RelayFeePayer` in the SDK; `new PqWalletClient(connection, wallet, await RelayFeePayer.connect(url))`
sends every action through it. The policy ([`relay-policy.ts`](apps/web/src/lib/relay-policy.ts), 13 unit tests):

- the fee payer must be the relayer; legacy transactions; at most 3 signatures and 6 instructions;
- PQ wallet instructions only, where the relayer may appear **only** as the rent payer of `Initialize`. A fee
  payer's signature extends to every instruction that lists it, so a PQ-signed `Execute` naming the relayer
  could otherwise spend it (tested, and refused on Devnet);
- Compute Budget caps: unit limit <= 400,000 and unit price <= 1,000 micro-lamports, so a transaction's priority
  fee is at most 400 lamports; `CreateAccount` only for loader-v3 buffers of 64 bytes or fewer at the rent
  minimum, each initialized in the same transaction; `InitializeBuffer` only, with a PQ wallet PDA as authority
  (proven by its state account, listed third, or by a PQ action of that wallet in the transaction); ATA creation
  with the relayer as payer only, for a PQ wallet acting in the transaction or the destination of its
  `TransferToken`. Rent the relayer pays therefore stays with a PQ wallet instead of returning to the requester;
- simulation of the exact signed bytes with signature verification before broadcast, rejected if the relayer's
  simulated balance drops by more than the fee plus the rent listed above (0.01 SOL at most); drips only to
  verified, initialized PQ wallets below 0.05 SOL, and only while the relayer holds its floor balance;
- budgets: 40 requests per IP per 10 minutes; 20 sponsored transactions per PQ wallet (keyed by its state PDA) per
  10 minutes, charged only after simulation passes, so forged requests naming someone else's wallet cannot use up
  its budget; 3 sponsored `Initialize` per IP and 60 in total per hour (each costs 659,200 lamports, about 0.00066 SOL, of rent);
  0.02 SOL of sponsored rent per IP and 0.25 SOL in total per hour; 600 sponsored transactions per hour in total. These counters are per server instance. A Vercel Firewall
  rule (60 `POST /api/relay` per IP per 10 minutes) applies across instances and regions.

**Paymaster tiers and metering (v0.3.0).** An optional `Authorization: Bearer <api key>` header selects a tier
(`PQ_PRO_API_KEYS`, `PQ_BUSINESS_API_KEYS`, `PQ_ENTERPRISE_API_KEYS`; keys are compared as SHA-256 digests in
constant time, and an unknown key is refused with 401, never downgraded). After broadcast the relay logs one JSON
event (`type: "pq.paymaster.metering"`, the API key only as a fingerprint) and answers with:

| Header | Meaning |
|---|---|
| `x-pq-tier` | `public-devnet`, `pro`, `business` or `enterprise` |
| `x-pq-action-fee-usd` | action fee recorded for this transaction (`RotateRoot` and the free tier: 0) |
| `x-pq-gas-admin-bps` | admin fee on the sponsored network cost (1,000 / 800 / 300-500 bps) |
| `x-pq-estimated-network-lamports` | base fee + priority fee on the CU limit + rent funded by the relayer |
| `x-pq-billable-action` | `true` when the transaction holds an action billed at a non-zero price |
| `x-pq-metered-actions`, `x-pq-settlement`, `x-pq-metering-id` | the actions, `devnet-free` or `ledger`, the event id |

The SDK exposes them as `RelayFeePayer.lastTelemetry` (`RelayFeePayer.connect(url, fetch, { apiKey })`). Tiers
never change the policy, the budgets or what the relayer signs.

Residual cost, by design: simulation cannot prove that a transaction will succeed on chain (an `Execute` can
target a program that behaves differently in simulation, or two copies of one intent can race). Such a
transaction costs the relayer its base fee plus at most 400 lamports and burns no leaf, within the budgets above.
Anyone who sees a signed PQ instruction can also rewrap it with another fee payer: it then executes exactly as
signed, and only the original wrapper fails.

## 10. Benchmarks: bytes and compute units

<!-- generated:benchmarks -->
Measured by [`tests/integration/tests/benchmarks.rs`](tests/integration/tests/benchmarks.rs) on LiteSVM 0.18.4 (Agave 4.3 SVM),
ELF `8b1666ce…` (protocol v4, the build Devnet serves; [`docs/benchmarks.json`](docs/benchmarks.json),
n = 24 in [`docs/benchmarks-n24.json`](docs/benchmarks-n24.json)). Keys and the clock are seeded, so reruns are
byte-identical; CI regenerates and compares the files, and `scripts/render-readme.mjs --check` this table.
The PQ authorization header is 684 bytes at n = 16 and 1,404 bytes at n = 24.

| Action | Format | Samples | CU min | CU mean | CU max | Tx (B) |
|---|---|---:|---:|---:|---:|---:|
| Initialize (no PQ signature) | legacy | 10 | 4,539 | 7,539 | 13,539 | 269 |
| PQ SOL transfer | legacy | 62 | 34,414 | 42,180 | 50,398 | 995 |
| PQ SOL transfer | v1 | 30 | 32,432 | 42,604 | 52,383 | 1,007 |
| PQ SPL transfer (`TransferChecked`) | legacy | 30 | 38,739 | 41,142 | 48,731 | 1,062 |
| PQ Token-2022 transfer with a transfer hook | legacy | 10 | 46,423 | 52,407 | 60,398 | 1,165 |
| PQ arbitrary CPI (`Execute`, system transfer) | legacy | 30 | 36,868 | 42,193 | 50,846 | 1,005 |
| `RotateRoot` (stage) | legacy | 10 | 38,703 | 43,881 | 50,663 | 1,019 |
| `ConfirmRotation` | legacy | 10 | 37,180 | 42,777 | 51,150 | 954 |
| Rotation, both steps in one transaction | v1 | 10 | 88,348 | 93,153 | 104,338 | 1,723 |
| `RevokeLeaves` | legacy | 9 | 33,461 | 41,224 | 47,431 | 896 |
| Hybrid SOL transfer, guardian = fee payer | legacy | 30 | 36,488 | 41,624 | 46,491 | 996 |
| Hybrid SOL transfer, separate guardian | legacy | 30 | 34,500 | 41,559 | 48,487 | 1,092 |
| `SetGuardian` | legacy | 2 | 41,532 | 41,575 | 41,619 | 1,018 |
| `SetEscapeDelay` (escape opt-in, protocol v4) | legacy | 10 | 36,770 | 45,349 | 53,735 | 1,092 |
| `GuardianEscape` start | legacy | 10 | 37,405 | 43,584 | 49,375 | 921 |
| `GuardianEscape` complete | legacy | 10 | 33,292 | 41,676 | 51,257 | 921 |
| PQ program upgrade (`Execute` + loader-v3 `Upgrade`) | legacy | 10 | 39,761 | 46,154 | 51,747 | 1,135 |
| PQ upgrade-authority hand-off (`SetAuthority`) | legacy | 1 | 43,231 | 43,231 | 43,231 | 1,031 |
| n = 24: PQ SOL transfer (benchmark build only) | v1 | 62 | 55,800 | 64,095 | 75,148 | 1,727 |

Transfer-hook accounts that fit: 4 in a legacy transaction, 8 in v1 (the program's maximum is
8; 34 bytes per account).
<!-- /generated:benchmarks -->

- v0.3.1's benchmark used random destinations, so its means were one random draw; v0.4.0 fixes the seeds.
- Squads composition (PQ wallets as members, vault as guardian): [`docs/squads-benchmarks.json`](docs/squads-benchmarks.json).

## 11. Devnet evidence

<!-- generated:devnet -->
All transactions below are real; [docs/DEVNET.md](docs/DEVNET.md) links each one (raw data:
[devnet-evidence.json](docs/devnet-evidence.json)). They were recorded on 2026-12-16 against the build Devnet serves,
`8b1666ce…` (protocol v4), which the program's own PQ + guardian authority installed on
2026-12-16: `ExtendProgram` [`48S3KV9d...`](https://explorer.solana.com/tx/48S3KV9d7mvhuYnrKZzwjhEZiFszCQYFUEbfQkUsxcRF3LqseKzweaJUjVzznxpcFCunvNy1ARfHn5k5j9Y8L6of?cluster=devnet), upgrade
[`2o6oU7rt...`](https://explorer.solana.com/tx/2o6oU7rtrv2e6mvK4MKAH73o2ek6rU8Z53jpT51Kz83YYja2a87w7fELfqKXwYPFbVLMB3SGGyGqcDsyviMW3142?cluster=devnet), after a rehearsal on a throwaway copy. Its ProgramData hashes to
`8b1666ce…`, the same as `target/deploy/pq_wallet.so` (`scripts/onchain-program-hash.mjs`).

| Section | Transactions | Rejected attacks |
|---|---:|---:|
| Core wallet | 14 | 2 |
| Protocol v3 | 4 | 1 |
| Hybrid Ed25519 + XMSS | 5 | 1 |
| Protocol v4: opt-in guardian escape | 6 | 2 |
| Gas relayer (/api/relay) | 4 | 0 |

| Step | Result | Bytes | CU | Tx |
|---|---|---:|---:|---|
| Fund ephemeral Ed25519 gas burner (fees only) | success |  |  | [5xTQ1vyR...](https://explorer.solana.com/tx/5xTQ1vyR5Ye5QgXeNwPoq82s8MQKbVdXfLqB8MnpiRhwXBHvu4isTCbt4uZBzfKEQUo2fs6Ecq8SSMycEXeS9zY7?cluster=devnet) |
| Initialize wallet (binds the persistent PDA to Merkle root #0) | success | 269 | 7,539 | [3G5vCLTe...](https://explorer.solana.com/tx/3G5vCLTeSmwbwBswfrEBvTEYE9oRSkZdu8S9bKgkwXg6BZzv3A9AHuY5v6TAMXZ8xzWwYZfb7kghnrdUp1Fe7qk4?cluster=devnet) |
| Fund the wallet PDA with 0.1 SOL (plain transfer) | success |  |  | [38ZDHzFX...](https://explorer.solana.com/tx/38ZDHzFX9S22i68ncvPbBSrsDYUhYborS3znAPhTYBCXzPuEjtQwwebxhTUqmEqaFF71VbN8Eze8AFrq9jFGTdHK?cluster=devnet) |
| PQ transfer #1: 0.001 SOL | success | 995 | 42,410 | [5c8kgeAu...](https://explorer.solana.com/tx/5c8kgeAuZ4mjosK6Wd3oBGZ8d4hfxZPyB486JWhdz5s3CEpAQqHnyKLtWPpneLUXx9n3Y3jqPqmFBJuTh3k4oYki?cluster=devnet) |
| PQ transfer #2: 0.0005 SOL | success | 995 | 46,396 | [odxHfEZn...](https://explorer.solana.com/tx/odxHfEZnGKd2ykGwxfdEc1attUuQMoL2d9RHZUXdzptagX4jyFS6BLxUke5D7Wx23LLtv7qGxNxahYnq1vidCAc?cluster=devnet) |
| PQ transfer #3: 0.00025 SOL | success | 995 | 38,416 | [3nqwHgpe...](https://explorer.solana.com/tx/3nqwHgpeCSLvbqmneZQJZUK8X5CLxpRD9dcwJ7HxwE8aszpSQQuJ47LMXcHmMcfsdw3qJPJVfjjedPWTebwyTbJP?cluster=devnet) |
| Replay attack: resubmit transfer #1 (expected LeafAlreadySpent) | rejected `LeafAlreadySpent` | 995 |  | [3DtN8hBa...](https://explorer.solana.com/tx/3DtN8hBaF8T2J8AGDN3thNENBTnLNH8sLkTkS369JqWUMpFd6HnWos7ee4534nA7KcbxAjjzxKtzbQrfDeZgTrG5?cluster=devnet) |
| Tampered intent: forged leaf + amount (expected InvalidSignature) | rejected `InvalidSignature` | 995 |  | [5EeSRyed...](https://explorer.solana.com/tx/5EeSRyed679gcxL1c1RMpvDgQ45qFNXmehhJUYkhs9fvr3qmXVWh74o62bZCCBYqCEvGx6AajRzz2apoXvKgo1bo?cluster=devnet) |
| Create test SPL mint and mint 1,000 tokens to the wallet PDA | success |  |  | [2SoVByd2...](https://explorer.solana.com/tx/2SoVByd2sPLZZ3wqcFbxNsCqbCwvnmuRyRoBbTJweCFKfg6kHKpUjnGR8FYxaSvktYptPCZh8gyeazWsFNnARQ1c?cluster=devnet) |
| PQ SPL transfer: 125 test tokens (TransferChecked CPI) | success | 1,168 | 57,267 | [3YQpNCs4...](https://explorer.solana.com/tx/3YQpNCs4xcoxzsxZnJTKWf4mjFfnUKzjjQcoa3xfco7JcGGZUgvoWA2onPYx6guYDgTJbZJPQ1TEsjbGcCyUYVQM?cluster=devnet) |
| Arbitrary CPI: SPL Memo signed by the wallet PDA | success | 1,034 | 88,340 | [8omPFiH3...](https://explorer.solana.com/tx/8omPFiH3qbNUonLtY7ccKimbHed8KPFFArTrAHm4aM4EnL92kgh5pPBBV9gyW1TKCTnteQxbcjiNwQJQsCNj3v6?cluster=devnet) |
| RotateRoot: stage tree 1 (leaf 63 of tree 0) | success | 1,019 | 48,531 | [2w6jHG1v...](https://explorer.solana.com/tx/2w6jHG1vQca6UJSGtZi6X723zkbLDKsiUh82Gy1qVWx9BRSzvcSgnahQd6AQbB7PruSTHEt78mxcnGqhKFLgkZTM?cluster=devnet) |
| ConfirmRotation: epoch 0 -> 1, proof of possession by leaf 0 of the new tree (same address) | success | 954 | 49,165 | [Vgwc9ekW...](https://explorer.solana.com/tx/Vgwc9ekW99BGo5EEQP1wSUzFc1GumZv64YRTbGiwUMXnoPoDdLRPcrSixmzWnpUa17oHB78vnw55FMLjEU4UVW5?cluster=devnet) |
| PQ transfer from tree #1 after rotation | success | 995 | 46,391 | [6712SA4N...](https://explorer.solana.com/tx/6712SA4Nhz7L1RmmMLXb4vTpsyjPvfnwEn1k8owwH7HruFawxQc2KyArSPFgXYuyxYpRyB4UJhitXWwUqrcswYE7?cluster=devnet) |
| Transfer that fails on chain (insufficient funds): leaf 2 is public but not spent | failed as intended | 995 |  | [21cNFMYy...](https://explorer.solana.com/tx/21cNFMYyWpSRaMf5ZA4hrk7i9eRZZh9AfKSABtBqGEcoxrcvSbM5Z61oHhmeKF7cWrJnVxuHLkFuenVyX8bR5zgL?cluster=devnet) |
| RevokeLeaves: burn leaf 2 on chain | success | 896 | 37,312 | [4uJCpQrd...](https://explorer.solana.com/tx/4uJCpQrdtvdi6oFbMnrq56bpBoW4Xn7MXas4Lf1XwefRLtuCvY3R5qcyqgnGwG552MAr3ptWnPrPiPUVxvRWSgK1?cluster=devnet) |
| Replay of the leaked, revoked signature (expected LeafAlreadySpent) | rejected `LeafAlreadySpent` | 995 |  | [4e17h6wc...](https://explorer.solana.com/tx/4e17h6wcrGNHdDrwmQpc2vxQP7o9Tma4jrWM81KFCEngkfKXvM6myjSmG5jDwwcCurT5vbEcCAfE41sxQyauAhae?cluster=devnet) |
| PQ transfer in a v1 transaction (SIMD-0385) | success | 1,007 | 42,401 | [65gENFzE...](https://explorer.solana.com/tx/65gENFzEyeHZF21Kenaxb3uWbaQH6Bugbt8eJe7ezmCeRfx4nJrMv7qSKRsFJCn6uBQ6RG8saKoTaQ62K7qdgheq?cluster=devnet) |
| SetGuardian: hybrid mode ON (separate guardian key, must co-sign) | success | 1,017 | 37,544 | [5F8BQ981...](https://explorer.solana.com/tx/5F8BQ981WRAtFTW4oqfffGsgWNfBXKM4U5Kc7SPeuanLs3Hfqu9ky5jFacPYs39d5gTQJQNqsmRJvoD73DdyZXNH?cluster=devnet) |
| Hybrid PQ transfer: XMSS signature + guardian co-signature | success | 1,092 | 50,471 | [yVXZXn2z...](https://explorer.solana.com/tx/yVXZXn2zDv8uRVhxLFt7hnp8KyDJxcqPYtwPoPJFpjGeuRyfwu5H1xkp1MMiDWk8Nv5kiBfv5eTNPhvCtcZ73p4?cluster=devnet) |
| Attack: valid PQ signature without the guardian (expected GuardianSignatureMissing) | rejected `GuardianSignatureMissing` | 995 |  | [5t3wp7zr...](https://explorer.solana.com/tx/5t3wp7zrMW7Jcv2cR5Jv1HJL33jBJRLJ2Eda6Lci7gSmQJF2mPpYgPZJhiQGDHK3FVAtnte7sLnLYA2J8iiy2y1b?cluster=devnet) |
| Attack: PQ seed alone starts a guardian escape before any opt-in (expected EscapeDisabled) | rejected `EscapeDisabled` | 921 |  | [4tcPi779...](https://explorer.solana.com/tx/4tcPi779T9VLSztGgsNtQVFb6Qzx4PfFQTCvKVzBVkF9xZtuGr1u1dM4MH1sKrpvW94MEVAaCCmUXeosmTMpatyJ?cluster=devnet) |
| SetEscapeDelay: owner + guardian opt in, delay 86400 s on the cluster clock | success | 1,092 | 45,750 | [66zZJpmx...](https://explorer.solana.com/tx/66zZJpmxBKN5YCDu26idmDr71pGrDTynNeEgX9nX2XzRGBDmHdAchH1FRi9Gn8jdyZwRs18LpVYq4sGMFBJcffeC?cluster=devnet) |
| GuardianEscape: PQ seed alone starts the timer (ready at unix 1797520561) | success | 921 | 47,381 | [2byCi16j...](https://explorer.solana.com/tx/2byCi16jgYL2yVk8hmSq7ccogmfYwzK1zfdLhaA7oc8PtPpZkiBBCV3YTp1mRK9yKt6Gp9i8tFZM1hn96L6FXXpv?cluster=devnet) |
| Attack: complete the escape before the delay (expected EscapeNotReady) | rejected `EscapeNotReady` | 921 |  | [42B74FdP...](https://explorer.solana.com/tx/42B74FdPWQgnjN87BW2EFkmHqmwQcdZLby9faVbo3XYuN9XBnL3GA3fgFhivZPfFdpQAwzeRD1xi1zSyNsQMsEpa?cluster=devnet) |
| Hybrid PQ transfer: the guardian co-signature cancels the pending escape | success | 1,092 | 46,483 | [2e2zFn6p...](https://explorer.solana.com/tx/2e2zFn6pEAZGB5hrHNdzNBVcfMSZhHritx6fY7z6yf9HSdK1gabwBppK2mHuSE4vkPbVv7YnefpDK4S4TzgEnjCp?cluster=devnet) |
| SetEscapeDelay 0: owner + guardian turn the escape off again | success | 1,092 | 44,378 | [3uiGmxzv...](https://explorer.solana.com/tx/3uiGmxzvrykV52bDkFqGut4jkzmJMtyCQmniMg2LvkBeVLsWBgRnXW5ZjpzLCm9fhYiWzayGccZvhvwfZsSCidDE?cluster=devnet) |
| SetGuardian: hybrid mode OFF (PQ + current guardian sign) | success | 1,017 | 37,558 | [32sTBwCY...](https://explorer.solana.com/tx/32sTBwCYXnS8gJxeLxSoBoTwx4xS9DqgEu6f4EH61HtAp86AMKc2ji4b6MBtiQTtb1WTz6ZgVYnyTuxs9mynSjwd?cluster=devnet) |
| PQ-only transfer after disabling hybrid mode | success | 995 | 40,419 | [4Zu6jS58...](https://explorer.solana.com/tx/4Zu6jS58AsSvz6uEieznaigTTewiyvnDWZLJBkjif8GqFDTCSVZfzPfForzy5XJZC7KoKBCfYR3XM2xkTd7VJnRM?cluster=devnet) |
| Relay-sponsored Initialize (relayer pays rent and fees) | success | 269 | 6,039 | [56a19NHo...](https://explorer.solana.com/tx/56a19NHoZytM86F8xmZQoffCagQtUA7jJcdaJyEC2vCcUY2gpQy4CRTimifm3CdK8mCPzSLbwRLGjovqMjbtgadw?cluster=devnet) |
| Relayer drip: 0.02 SOL to the initialized PQ wallet | success |  |  | [3THGngkL...](https://explorer.solana.com/tx/3THGngkLZB7QvUMuwmxteEKSoJ5iF5ujcFeTdeFaDZSBE3EsMUpfz3LEJfSnzd5mPa2ceTqZtZwVDH7F1FHVWUo9?cluster=devnet) |
| Relay-sponsored PQ transfer (user holds no Ed25519 key) | success | 995 | 42,400 | [4s8X5pvD...](https://explorer.solana.com/tx/4s8X5pvDzo7FrbvPndjhzjabs7WzCRip9WNcwn6z4PJUbbBtXCvU2ETuE5fQhwNQMzjEVXmk3Dpanxu71LNUWHat?cluster=devnet) |
| Relay-sponsored arbitrary CPI (SPL Memo signed by the wallet PDA) | success | 1,004 | 73,809 | [65PJ8RRu...](https://explorer.solana.com/tx/65PJ8RRuUqBDycJP267T1aZuRaDWnFUCT3vmda3UjzNmCzRjTpjRtiEzaZdScWjMVKY29xFj1s5UBqjurUxe2Gfy?cluster=devnet) |

Program governance on Devnet (the upgrade, its rehearsal, the hand-off of the authority and the Squads multisig) is
in [docs/DEVNET.md](docs/DEVNET.md) and Section 8.
<!-- /generated:devnet -->

## 12. Browser extension: install guide

1. Download [`solana-pq-wallet-extension.zip`](apps/web/public/downloads/solana-pq-wallet-extension.zip) from the
   hub, the GitHub release, or this repository. Its checksum is in
   [`SHA256SUMS.txt`](apps/web/public/downloads/SHA256SUMS.txt).
2. Unzip it, open `chrome://extensions` (or `brave://extensions`, `edge://extensions`), enable **Developer mode**,
   click **Load unpacked** and select the folder.
3. Pin **Solana PQ Wallet**, create a wallet with a password, and back up the 64-hex master seed shown once.
4. Fund the gas burner (**Airdrop** or [faucet.solana.com](https://faucet.solana.com)), click **Initialize**, and
   send SOL to your PQ address.

The master seed is encrypted at rest (PBKDF2-SHA256, 600,000 iterations, AES-256-GCM); while unlocked it lives only
in the memory-backed `chrome.storage.session`. The extension registers through the **Solana Wallet Standard**
(`standard:connect`, `standard:events`, `solana:signAndSendTransaction` on `solana:devnet`); the instruction that
needs the wallet's signature is wrapped into a PQ-signed `Execute`. v0.2 of the extension speaks protocol v2;
wallets created with v0.1 must be re-created.

**Fees and routing (v0.3.0).** For a Jupiter swap the approval screen also shows the integrator fee signed in the
swap (`platformFeeBps`), whether it matches a Solana PQ Wallet tier, the slippage and the route length, plus the
exact size of the PQ transaction. A transaction that cannot fit one `Execute` is refused before a one-time key is
reserved. The P4 review below is unchanged: Jupiter remains an Unverified CPI that needs an acknowledgment.

**Approval screen (v0.2.1).** Before you approve a dApp transaction, the extension decodes the instruction the
wallet PDA would sign (System, SPL Token, Token-2022, Associated Token Account, loader-v3, Memo):

- **Blocked**, never signed for a website: System `Assign`, `Allocate`, `AssignWithSeed` or `AllocateWithSeed`
  of the wallet PDA. The new owner program could debit all of the wallet's SOL.
- **High risk**: token `SetAuthority`, `CloseAccount` and `Approve`, loader-v3 `Upgrade`, `SetAuthority` and
  `Close`, and any program the wallet does not recognize, labeled **Unverified CPI (High Risk)**. Approve stays
  disabled until you tick an acknowledgment.
- **Moves value** (transfers, burns, mints) and **info** entries show amounts and accounts.

The background worker re-derives the review from the exact bytes it signs, and enforces the block and the
acknowledgment itself, whatever the approval window reports. A locked wallet is unlocked before the review is
shown, so nothing is approved unreviewed.

## 13. Mobile app: run guide

```bash
npm install && npm run build:sdk          # from the repository root
cd apps/mobile && npm install
npx expo start                            # scan the QR code with Expo Go (iOS / Android)
npx eas-cli build -p android --profile preview      # installable APK (needs a free Expo account)
```

The app uses the same SDK; the master seed and gas burner are stored with `expo-secure-store` (Keychain / Keystore,
`WHEN_UNLOCKED_THIS_DEVICE_ONLY`).

## 14. Local setup, tests and Devnet deployment

**Prerequisites:** Rust and the Solana CLI (on Windows, WSL2 for the Rust side), Rust 1.97.1 for LiteSVM 0.18,
platform-tools v1.58 for SBPFv3 (downloaded by `cargo build-sbf`), Node.js 20 or newer.

```bash
# Rust: SBPFv3 build of both programs + 12 crypto unit tests + 21 LiteSVM integration tests + benchmarks
bash scripts/test-program.sh

# TypeScript: SDK (52 tests incl. Rust<->TS vectors and security regressions) + web (28: relay policy, metering, scanner), builds, typecheck
npm install
npm test
npm run build            # sdk -> extension (.zip) -> web
npm run typecheck
```

**Devnet:**

```bash
PAYER_KEYPAIR=~/.config/solana/id.json PROGRAM_ID=PqV5rUyp4YAwKAwkoezzbZJaM5N4kZ1AkKyB9pW9Hsp npm run deploy:devnet
PAYER_KEYPAIR=~/.config/solana/id.json npm run governance:devnet       # writes docs/governance-evidence.json
PAYER_KEYPAIR=~/.config/solana/id.json RELAY_URL=http://localhost:3000/api/relay npm run e2e:devnet
                                                                       # writes docs/devnet-evidence.json + DEVNET.md
```

Devnet (Agave 4.5) only accepts **SBPFv3** deployments, and the Solana CLI 3.x cannot parse SBPFv3 ELF headers, so
[`deploy-program.ts`](packages/sdk/scripts/deploy-program.ts) deploys through loader-v3 directly with web3.js. It
resumes interrupted uploads, skips chunks already on chain, and records `docs/deployment.json`.

## 15. Deploy the web hub on Vercel

1. Import `0xcf02/solana-pq-wallet` in Vercel and set **Root Directory** to `apps/web`.
   [`apps/web/vercel.json`](apps/web/vercel.json) installs and builds from the monorepo root and rebuilds the
   extension zip on every deploy.
2. Environment variables:

   | Variable | Required | Purpose |
   |---|---|---|
   | `RELAYER_SECRET_KEY` | for `/api/relay` | Devnet-only keypair (JSON byte array or base58), funded with Devnet SOL. **Never a mainnet key.** |
   | `RELAY_RPC_URL` | no | Devnet RPC for the relayer (default `https://api.devnet.solana.com`) |
   | `RELAY_DRIP_LAMPORTS` | no | Drip size (default 20,000,000 = 0.02 SOL; `0` disables) |
   | `RELAY_FLOOR_LAMPORTS` | no | Drips stop below this relayer balance (default 0.5 SOL) |
   | `NEXT_PUBLIC_RPC_URL` | no | Browser RPC (default public Devnet, rate-limited) |
   | `PQ_PRO_API_KEYS`, `PQ_BUSINESS_API_KEYS`, `PQ_ENTERPRISE_API_KEYS` | no | Comma-separated paymaster API keys (24+ characters each) per tier; none set = public tier only |
   | `PQ_ENTERPRISE_ACTION_FEE_USD`, `PQ_ENTERPRISE_GAS_ADMIN_BPS` | no | Enterprise contract terms, clamped to $0.002-0.005 and 300-500 bps (default 0.005 and 500) |
   | `PQ_METERING_SETTLEMENT` | no | `ledger` to mark Devnet events billable (default `devnet-free`) |
   | `MAINNET_RPC_URL` | no | Private mainnet RPC for `/api/scan` (tried first, never sent to the browser) |
   | `NEXT_PUBLIC_MAINNET_RPC_URL` | no | Mainnet RPC for the scanner's browser fallback (default public mainnet, rate-limited) |
   | `TREASURY_FEE_RECIPIENT` | no | Treasury owner (ideally a PQ wallet PDA) whose USDC fee account the swap-fee preview shows |
   | `NEXT_PUBLIC_ASSESSMENT_URL` | no | Private intake form for Readiness Assessment requests (default: a GitHub issue with no program details) |

   Without `RELAYER_SECRET_KEY` the relay answers 503 and the playground falls back to the gas burner.
3. Deploy: `cd apps/web && vercel link && vercel --prod`.

## 16. Limitations

- **Experimental, Devnet only, not audited by a third-party firm** (Solana Audit Skill reviews, section 5).
- **One-time keys must never sign twice.** The SDK reserves every leaf before anything is signed (`LeafTracker`),
  atomically across hosts when the store offers `compareAndSet`; a leaf-state write that cannot be verified aborts
  the action. Since v0.4.0 a leaf whose signature leaked without landing can be burned on chain
  (`revokeLeaves`, `exposedLeaves`), and every non-rotation intent expires within 7 days.
- **Do not use one seed concurrently on several devices** unless they share a `compareAndSet` store. Otherwise
  they cannot see each other's attempted leaves and can sign two messages with one leaf before either lands.
- **Restoring a seed.** On a new install (or after cleared storage) the client rebuilds its leaf record from the
  chain before its first signature in the current tree: it scans the state PDA's history, failed transactions
  included, and marks every leaf that carries a signature of this wallet's key (`syncLeafHistory`). If the RPC
  node cannot serve that history, nothing is signed. Then rotate first (`rotate_root` moves to a fresh tree):
  the rotation is deterministic, so it re-signs byte-identical bytes even if another device already signed it,
  and a published rotation that did not land is resumed from the chain. The scan cannot see a signature that
  never reached the chain (dropped, or withheld by a relayer), which is why the old device should stop first.
- **Rotation (protocol v3).** Rotation is two steps: `RotateRoot` stages the next tree, `ConfirmRotation` (signed by
  leaf 0 of the new tree) installs it; a wrong staged tree never locks the wallet, it is restaged from a spare leaf.
  The wallet must hold the pending account's rent (refunded). With v1 transactions both steps go in one.
- **Rotation retries.** A `RotateRoot` is signed with expiry 0 (it never expires: landing late can only move the
  owner to their own next tree), stored before broadcast, and resent byte for byte, with the current guardian,
  until an independent read of the state account shows the epoch has advanced; a relayer's report alone never
  clears it. Regular actions stop two leaves early (leaves 61 and 62 are kept), so a rotation can still be signed
  on a fresh leaf if leaf 63 already carries a different signature (for example a v0.3.0 intent that expired).
- **One PQ-authorized action per legacy transaction** (684-byte header); v1 fits two.
- **Category 1 by default.** The category 3 (`n` = 24) build is a separate program; its TypeScript signer is not
  written yet (the Rust signer is).
- **The Devnet relayer** is a single server. Its budgets are reserved atomically and shared across instances only
  when a Redis REST store is configured (`GET /api/relay` reports `sharedRateLimits`); transactions that pass
  simulation can still revert on chain at a bounded fee cost.
- **The pq-wallet program's own upgrade authority** on Devnet is a PQ + Guardian wallet of the program since
  v0.4.0 (the section 8 flow, applied to the program itself). One maintainer holds both the PQ seed and the guardian
  key, and there is no time lock yet: a Squads threshold of PQ wallets with a time lock, then a freeze, come before
  any production use.

## 17. Institutional production roadmap

**Phase 1: Devnet, now (December 2026).** Persistent XMSS wallet with protocol v2: RFC 8391 / FIPS 205-style
domain-separated hashing, randomized wallet-bound intents, hybrid Ed25519 + XMSS mode, PQ upgrade-authority
governance (live on Devnet), the policy-checked gas relayer, SDK, extension, mobile app and public benchmarks.

**Phase 2: Q1 2027. Assurance.**
- Structured Solana Audit Skill review rounds (parameter choice, tweakable hash, randomizer, key derivation,
  program and relayer), with findings and fixes published. No third-party firm audit is required or budgeted; one
  can be client-funded or Foundation-grant-sponsored.
- Formal verification of the u64 bitmask transitions: a leaf bit only ever goes 0 to 1 within an epoch, the bit is
  set before any CPI, rotation is the only reset, and leaf 63 is reachable only by `RotateRoot`. Proven at the
  instruction level, for example with a model checker over the state machine.
- Air-gapped offline signing: PQ intents sign no blockhash, so an offline device produces `(R, signature, path)`
  for an intent with an expiry slot and any online relayer submits it, without durable nonces.
- Transfer of the Devnet program's own upgrade authority to a 2-of-3 Squads multisig of PQ wallets with a time lock
  (**scripted in v0.4.0**, awaiting approval: `docs/GOVERNANCE.md`); mainnet-beta canary with deposit limits.
- **Encrypted leaf-state sync** across a seed's devices (attempted leaves and pending rotation intents, encrypted
  under a key derived from the seed), so a seed can be used safely on more than one device.
- **Guardian escape hatch: done in v0.4.0** (`GuardianEscape`, 1,512,000-slot delay, cancelled by any guardian
  co-signed action; the ready slot uses the 8 reserved state bytes).

**Phase 3: Q2 2027. Native migration bridge.**
- Bridge to Solana's native **PQ Key Registry** (targeted for March 31, 2027): register the wallet's keys there and
  keep the same addresses, so assets and authorities move to the protocol-native path without a migration
  transaction.
- Falcon-512 / ML-DSA-44 as a second PQ signature family beside XMSS (alternative or PQ-PQ hybrid): in software
  today (~175k CU for Falcon-512, since SIMD-0461 was closed without merging), about half that if the Keccak
  syscall SIMD-0579 lands (file status Idea; a Q1 2027 milestone of the Solana Foundation).
- `n` = 24: **program build and benchmarks done in v0.4.0**; remaining: the TypeScript signer and a deployment.

**Phase 4: H2 2027. Institutional custody.**
- **Timelocks and M-of-N post-quantum thresholds: available in v0.4.0 through Squads v4** (PQ wallets as members,
  `docs/GOVERNANCE.md`); native in-program thresholds are not planned.
- **HSM integration:** HSS/LMS (SHA-256/192) authorization with an on-chain monotone leaf index, so keys live in
  FIPS 140 Level 3 HSMs (feasibility and cost measured in `docs/LMS_HSS_FEASIBILITY.md`; not integrated).
- Policy engines (allow-lists, spend limits, role separation) and audit exports for compliance.

## 18. Licensing (open core)

| Scope | License |
|---|---|
| Everything not listed below, including the verifiable core `crates/pq-xmss` and `programs/pq-wallet`, the SDK core, the extension, the mobile app and the hub UI | [Apache-2.0](LICENSE) |
| Commercial modules: the paymaster (`apps/web/src/app/api/relay/route.ts`, `apps/web/src/lib/relay-policy.ts`, `apps/web/src/lib/relay-metering.ts`, `packages/sdk/src/paymaster.ts`), swap-fee tiering (`packages/sdk/src/swap-fee.ts`), governance (`packages/sdk/src/governance.ts`, `packages/sdk/scripts/governance-devnet.ts`), enterprise onboarding (`apps/web/src/lib/authority-scanner.ts`, `apps/web/src/app/api/scan/route.ts`, `apps/web/src/app/enterprise/page.tsx`, `apps/web/src/components/AuthorityScanner.tsx`) and their tests (the full list is in [LICENSE-BSL](LICENSE-BSL)) | [Business Source License 1.1](LICENSE-BSL) |

- **Why the split.** The cryptography and the on-chain program stay under Apache-2.0 so anyone can verify, audit,
  build and deploy them. The paymaster and the governance tooling are the commercial layer.
- **BSL 1.1 parameters.**
  - Licensor: 0xcf02.
  - Additional Use Grant: production use on Solana Devnet and Testnet, plus evaluation, research, security review
    and hackathon judging on any network.
  - Mainnet production use, and running a fee-sponsorship, relaying or governance service for third parties,
    need a commercial license.
  - Change Date: 2030-12-16, when these files become Apache-2.0.
- Each BSL file carries an `SPDX-License-Identifier: BUSL-1.1` header. The SDK package is
  `(Apache-2.0 AND BUSL-1.1)`, and its BSL part lives only at the `@0xcf02/solana-pq/governance`, `/paymaster` and
  `/swap-fee` subpaths. Fee transparency stays open: the Jupiter decoder and the `Execute` size budget are in the
  Apache-2.0 core.
- **Commercial model.** Pricing tiers, revenue flows and the sales plan built on this split are in
  [docs/BUSINESS_PLAN.md](docs/BUSINESS_PLAN.md).

# Solana PQ Wallet: Business Plan

**Post-quantum authority, treasury and wallet infrastructure for Solana.**
Version 1.1, December 15, 2026. Applies to release `v0.3.1` (protocol v2, Devnet program
`PqV5rUyp4YAwKAwkoezzbZJaM5N4kZ1AkKyB9pW9Hsp`).

> **Status disclosure.** The product is experimental and live on Devnet only. It is **not externally audited by a
> third-party firm**: security assurance is driven by structured Solana Audit Skill reviews (`auditor-skill`
> methodology), with findings and fixes tracked publicly in the repository (the v0.2.1 P1-P4 hardening is the first
> published round; the [December 15, 2026 Solana Audit Skill security review](SECURITY_REVIEW.md) found no Critical
> or High issues and five Medium findings, all off-chain and all mitigated in `v0.3.1` with regression tests). Every mainnet revenue line depends on the Phase 2 assurance work (further Solana Audit Skill
> review rounds, formal verification of the leaf bitmask, a mainnet canary with deposit limits) described in the
> [README roadmap](../README.md#17-institutional-production-roadmap). A third-party firm audit is optional and
> would be client-funded or Foundation-grant-sponsored; the plan neither budgets for one nor waits for one. Competitor prices were
> checked on December 14, 2026 against the sources in [Appendix A](#appendix-a-sources); figures that come from
> third-party aggregators are marked as such. Every number we chose ourselves is labeled an assumption.

## Contents

1. [Executive summary and open-core thesis](#1-executive-summary-and-open-core-thesis)
2. [Product and service suite](#2-product-and-service-suite)
3. [Pricing architecture and unit economics](#3-pricing-architecture-and-unit-economics)
4. [Target ICPs and buyer personas](#4-target-icps-and-buyer-personas)
5. [Operational and revenue flows](#5-operational-and-revenue-flows)
6. [Go-to-market and sales playbook](#6-go-to-market-and-sales-playbook)
7. [Risks and mitigations](#7-risks-and-mitigations)
8. [Appendix A: sources](#appendix-a-sources)

---

## 1. Executive summary and open-core thesis

### 1.1 The opportunity in one paragraph

Every Solana address is an Ed25519 public key, so every key is already exposed to a future quantum attacker. The
Solana Foundation set a public clock on December 3, 2026: post-quantum protection for user assets on mainnet by
**March 31, 2027**, and post-quantum consensus by the end of 2027. A 62-member Post-Quantum Working Group (Anza,
Firedancer, Jito, Coinbase, Tether, Mastercard, Stripe and others) formed on December 9. The protocol-native
**PQ Key Registry** will let holders of *seed-derived* keys register post-quantum backup keys. That covers retail
wallets well. It covers institutions poorly: their critical keys are `BPFLoaderUpgradeable` upgrade authorities,
mint and freeze authorities, DAO executors and treasury signers, which often live in HSMs, MPC stacks or bare
keypair files that are not seed-derived (the registry's Ed25519-PoKoS proof covers seed-derived keys only). Those
keys also cannot simply "move": a program's authority must be handed over in a governed, audited, reversible way.

**Solana PQ Wallet already does that on Devnet**: a persistent hash-based (Merkle-Winternitz / XMSS-style) smart
wallet that verifies in a 1,232-byte transaction with today's `sol_sha256` syscall, that can hold any authority,
that can require an Ed25519 co-signer (hybrid mode), and whose upgrade-authority flow is
[proven by 36 real Devnet transactions](DEVNET.md), including 5 attacks rejected on chain.

### 1.2 The business in one paragraph

We sell **post-quantum control of the keys that matter most**, starting where urgency and budgets already exist.
We **land** with a paid Quantum Readiness Assessment that inventories a protocol's Ed25519 authorities from public
on-chain data, we **migrate** those authorities to a PQ wallet in hybrid mode next to the customer's existing
multisig, and we **expand** into a recurring Treasury Guard subscription (policy, monitoring, upgrade console,
SLA-backed relayer). In parallel, the PQ WaaS & Paymaster API and the PQ Cold Vault apps build distribution among
developers and high-net-worth holders, monetized by metered actions, gas spread and swap-routing basis points.

| | Base case, first 12 months (calendar 2027) |
|---|---|
| Total revenue | **~$626k** (conservative ~$169k, growth ~$1.50M) |
| Exit recurring run-rate (December 2027) | **~$567k ARR** |
| Revenue mix | ~62% services (assessments, migrations), ~38% recurring and usage |
| Gross margin | ~65% services, 80-95% software and paymaster |

### 1.3 Strategic position: complement Squads, do not fight it

Squads is the default Solana multisig and is piloting Falcon-512 and ML-DSA-44 signers, with a production rollout
targeted for early Q1 2027. We do not compete for the multisig seat. We position Solana PQ Wallet as the
**hash-based post-quantum authority layer that sits on top of whatever multisig a team already uses**:

- **Cryptographic diversity.** Our security rests only on SHA-256 (the SLH-DSA-128 assumption). Squads' new
  signers are lattice-based (Falcon, ML-DSA). A protocol that requires an XMSS signature *and* a lattice or
  Ed25519 multisig approval survives a break of either family. Defense in depth is the pitch, not replacement.
- **Hybrid by design.** `SetGuardian` makes an Ed25519 key, or a multisig vault PDA invoking through CPI, a
  mandatory co-signer. A customer keeps its Squads approval flow and adds a PQ signature in front of it. An
  Ed25519 guardian is proven on Devnet ([DEVNET.md](DEVNET.md)); a **Squads v4 vault PDA as guardian** is supported
  by the CPI design and queued for Devnet integration testing, and is not yet part of the published evidence.
- **Works today, in every wallet and RPC.** Every action fits a legacy 1,232-byte transaction and verifies in
  ~43k CU with the native `sol_sha256` syscall. No Falcon syscall is needed (the Falcon proposal, SIMD-0461, was
  closed without merging in June 2026). Lattice schemes are possible but heavier: 4,096-byte v1 transactions
  (SIMD-0385) are active on mainnet and Devnet, and Blueshift's software Falcon-512 verifier runs at ~175k CU,
  about 4× our cost. Blueshift's Vector shows the same hash-based pattern (Winternitz 849 B at 36.2k CU, XMSS
  1,037 B at 37.8k CU) but is undeployed and does not track spent keys on rotation; we are live on Devnet with an
  on-chain spent-leaf bitmask, hybrid co-signing and loader-v3 governance ([references](REFERENCES.md)).
- **Vendor-neutral services.** The Readiness Assessment recommends the PQ Key Registry, Squads PQ signers or our
  wallet per key, whichever fits. Neutrality is what earns the audit-led sale.

### 1.4 Open-core thesis: why Apache-2.0 core + BSL 1.1 commercial layer

| Layer | License | Why |
|---|---|---|
| `crates/pq-xmss` (verifier), `programs/pq-wallet` (on-chain program), SDK core, extension, mobile, hub UI | Apache-2.0 | Custody buyers, auditors, insurers and the Solana Foundation will not trust closed cryptography that guards upgrade authorities. Anyone can verify, reproduce the build and audit it. Open source also qualifies for ecosystem grants and lets other wallets integrate us as a standard rather than a vendor. |
| `/api/relay` route and its policy engine, `@0xcf02/solana-pq/governance`, governance scripts | BSL 1.1 (Change Date 2030-12-16, then Apache-2.0) | This is the operational know-how enterprises pay for: the anti-drain paymaster policy, the upgrade-authority workflow, monitoring and SLAs. BSL keeps the code readable and free on Devnet, Testnet, research, audits and judging, while mainnet production use and third-party relaying or governance services need a commercial license. |

**Why this split captures enterprise value.**

1. **Trust is the product, so the trust anchor must be open.** A buyer handing a program's upgrade authority to a
   PDA must be able to verify, byte for byte, the program that controls the PDA. Closing it would kill the sale.
2. **The money is in operations, not in the verifier.** Enterprises do not want to run a policy-checked paymaster,
   track one-time leaf state across HSMs, rehearse authority hand-offs or monitor ProgramData accounts at 3 a.m.
   That is the BSL layer and the hosted service around it.
3. **BSL blocks the free-rider, not the user.** A cloud or wallet vendor cannot resell our relay and governance
   service on mainnet without a license, but any protocol can read, audit and test it, and the Change Date
   guarantees eventual full openness (precedents: Uniswap v3 core and MariaDB used BSL 1.1 the same way).
4. **No lock-in fear.** A customer's PQ wallet lives in the Apache-2.0 program. If we disappear, the customer still
   signs with the open SDK core and its own fee payer. Exit freedom shortens enterprise procurement.

**Mainnet trust commitment.** The mainnet `pq-wallet` program's own upgrade authority will be a PQ wallet in hybrid
mode with a public timelock (Phase 4), and the program will be frozen (made immutable) after the Solana Audit Skill review
rounds and a bake-in period. Revenue never depends on our ability to upgrade customer-controlling code.

---

## 2. Product and service suite

Four offerings, one codebase. Each maps to code that exists in `v0.3.0` and to the roadmap items it still needs
before mainnet sale.

| # | Offering | Segment | Core job to be done | Built in v0.3.0 | Needed for mainnet sale |
|---|---|---|---|---|---|
| A | **PQ Authority & Treasury Guard** | B2B (protocols, DAOs, funds, validators) | Move upgrade, mint, treasury and DAO-executor authorities behind a PQ signature, hybrid with the existing multisig | Wallet program, `Execute`, hybrid guardian, loader-v3 governance SDK, Devnet lifecycle evidence, `/enterprise` exposure scanner | Solana Audit Skill review rounds, mainnet canary, Squads-vault-guardian Devnet test, console UI, monitoring, timelock (Phase 4) |
| B | **PQ WaaS & Paymaster API** | B2B2C (wallets, consumer apps, games) | Give end users PQ wallets without Ed25519 fee-payer keys or leaf-management complexity | SDK (`PqWalletClient`, `LeafTracker`, `RelayFeePayer`), `/api/relay` with anti-drain policy, API-key tiers and metering headers | Credit ledger, multi-region relayer, npm publish |
| C | **PQ Cold Vault Extension & Mobile** | B2C, prosumers, whales | A quantum-safe cold vault for long-term holdings, with a hardware-key co-signer | MV3 Wallet Standard extension, Expo app, hybrid mode | Store listings, encrypted leaf-state sync, swap routing (v0 + ALT, or v1 with a larger `Execute` account limit) |
| D | **2027 Quantum Readiness Audit & Migration** | Enterprise | Know which keys are exposed, decide what to migrate, execute the migration safely before the deadlines | Solana Quantum Radar scanner ([live](https://solana-quantum-radar.vercel.app)), `/enterprise` scanner, governance scripts, Devnet runbooks | Assessment template, migration runbook, referral partners |

### 2.A PQ Authority & Treasury Guard (B2B)

**What the customer gets.**
- A PQ wallet (persistent PDA address) that becomes the `BPFLoaderUpgradeable` upgrade authority, mint or freeze
  authority, DAO executor or treasury owner. Every action is a PQ-signed `Execute` that covers the program, buffer,
  spill account and new authority byte for byte (1,135-byte upgrade transaction in `docs/benchmarks.json`; the
  live hybrid upgrade on Devnet was 1,136 bytes).
- **Hybrid mode by default**: the customer's current Squads vault or HSM-backed Ed25519 key is the guardian. An
  attacker needs both a hash-based and a classical (or lattice) break. HSM / Ed25519 guardians are demonstrated on
  Devnet; the Squads v4 vault PDA guardian is supported by the CPI design and queued for Devnet integration testing.
- **Upgrade console**: stage a buffer, review its hash, request PQ and guardian signatures, upgrade, verify.
  (Phase 4: public timelocks, M-of-N PQ thresholds, spend policies.)
- **Authority monitoring**: alerts on any ProgramData, mint-authority or treasury change.
- **Key ceremony and leaf accounting**: XMSS trees generated in an HSM or air-gapped device; leaf state persisted
  server-side under the customer's control, so a one-time key is never reused.
- **Validators**: stake and vote-account withdraw authorities held by the wallet PDA via `Execute`
  (supported by the CPI design; not yet demonstrated on Devnet).

### 2.B PQ WaaS & Paymaster API (B2B2C)

**What the customer gets.**
- `@0xcf02/solana-pq` SDK: key generation (64-leaf trees in ~60-70 ms), signing, leaf tracking, rotation, builders
  for SOL, SPL / Token-2022 and arbitrary CPI.
- **Paymaster**: the relayer signs only as fee payer, after simulation with signature verification, under a strict
  policy that refuses the relayer key in any spendable position. The relayer can refuse a transaction, never
  alter one. End users need no SOL and no Ed25519 key.
- Usage dashboard, API keys, per-app spend caps, webhooks; Enterprise can self-host the relay under license.

### 2.C PQ Cold Vault Extension & Mobile (B2C / whales)

**What the customer gets.**
- Chromium MV3 extension (Wallet Standard, works with Solana dApps) and iOS/Android app, seed in the OS keychain.
- A quantum-safe vault address for long-term holdings, with a Ledger or other hardware Ed25519 key as hybrid
  guardian.
- Plus tiers: sponsored gas, encrypted leaf-state backup across devices (client-side encrypted, we never hold
  seeds), rotation reminders, concierge setup, and swap routing once v0 transactions with address lookup tables
  are supported inside `Execute`.

**Strategic role.** Retail urgency is low and the native registry will cover most seed-based wallets for free.
This line is a distribution and brand channel (and a whale funnel), not the revenue core.

### 2.D 2027 Quantum Readiness Audit & Migration Service (Enterprise)

**What the customer gets.**
1. **PQ Exposure Report (free)**: automated scan of the protocol's programs, mints and treasuries with Solana
   Quantum Radar: authority type (single key, multisig, governance, PDA, immutable), activity, value at risk.
2. **Readiness Assessment (paid, 2 weeks)**: full inventory of every Ed25519 authority (upgrade, mint, freeze,
   permanent delegate, fee and admin configs, oracle and keeper keys, stake and vote withdrawers), key provenance
   (seed-derived or not, so registry-eligible or not), blast-radius ranking, and a per-key migration decision:
   PQ Key Registry, Squads PQ signers, Solana PQ Wallet, or freeze.
3. **Migration Package**: a Devnet / mainnet-fork dress rehearsal, the key ceremony, the hybrid hand-off of each
   authority, an independent verification step, runbooks and a signed attestation letter for LPs, insurers and
   users. Includes 3 months of Treasury Guard Business.
4. **Readiness Retainer**: on-call through the registry cutover (March 31, 2027) and the consensus migration
   (end of 2027), including registry bridging (Phase 3) and Falcon / ML-DSA adoption when the runtime allows it.

We are a key-migration specialist, not a code-audit firm. Customers who want a third-party program audit commission
it themselves (client-funded) or through a Foundation grant; we refer them to partner firms (Section 6).

---

## 3. Pricing architecture and unit economics

### 3.1 Competitive benchmarks (checked December 14, 2026)

| Category | Vendor | Published pricing | Source quality |
|---|---|---|---|
| Solana multisig / treasury | **Squads** | Basic $0/month plus a one-time deployment fee (0.1 SOL on the docs page, 0.05 SOL in the December 7, 2026 blog post); Pro / Business **$49/month** (paid in USDC through a vault spending limit); Enterprise custom. No AUM or transaction fee stated. PQ signers (Falcon-512, ML-DSA-44) tested on mainnet, production rollout targeted early Q1 2027. | Official docs and blog |
| Institutional MPC | **Fireblocks** | Essentials **$999/month** with $1M quarterly outbound volume, **0.20%** overage per transaction; custom annual plans reported from $18k to $36k/year; median buyer spend ~$39k/year | Official page plus aggregators |
| Business self-custody MPC | **Bron** | Business **$250/month** or $2,500/year, 5 members, 10 accounts, $50 per extra member; design partner of Silence Laboratories' PQ-MPC (ML-DSA) | Third-party reviews |
| Business self-custody MPC | Utila / MPC Vault / Safe Pro | Utila Starter $799/month (12-month term); MPC Vault $500/month (annual); Safe Pro Business €7,190/year | Third-party reviews |
| Embedded WaaS (per signature) | **Turnkey** | 25 free signatures/month, then **$0.10**/signature; Pro $99/month minimum at **$0.05**; Enterprise as low as **$0.0015**/signature | Official page plus aggregators |
| Embedded WaaS (per MAU) | **Privy** (Stripe) | Free to 499 MAU; Core $299 (to 2,499 MAU); Scale $499 (to 9,999); top plan raised to $2,000/month in February 2026 | Aggregators (conflicting) |
| Embedded WaaS (per MAU) | **Para** | Free to 1,200 MAU; $200/month (2.5k MAU) to $1,000/month (25k MAU), overage $0.06 to $0.04/MAU | Official page |
| Embedded WaaS (per MAU) | **Dynamic** (Fireblocks) | $249/month for 5,000 MAU; no free live plan as of November 2026 | Aggregators |
| Gas paymaster | **Alchemy Gas Manager** | **8%** admin fee on sponsored gas (PAYG); custom on Enterprise; 7% on legacy Scale | Official docs |
| Self-custody swap fees | **Vultisig** | **50 bps** standard swap fee, reduced for VULT holders | Vendor article |
| Swap aggregation | **Jupiter Swap V2** | `/build`: Jupiter takes no fee, integrators add `platformFeeBps`; `/order` with referral: Jupiter keeps **20%** of the integrator fee (50-255 bps) | Official docs |
| PQ custody | **Silence Laboratories** | PQ-MPC (ML-DSA) for design partners since May 2026; no public pricing | Vendor announcement |
| PQ protocol layer | **Solana PQ Key Registry** | Free, protocol-native; targeted for March 31, 2027; seed-derived keys only | Foundation roadmap (secondary reports) |
| Security services | Solana program audits | ~$7k-20k simple, **$60k-130k** standard DeFi, $180k+ complex | Audit-vendor estimates |

**What the benchmarks tell us.**
- Software multisig seats are cheap ($0-49/month at Squads). We must not price per seat; we price per **protected
  authority** and per **outcome** (migration completed, SLA held).
- Institutional custody anchors at **$250-999/month** entry and **$18k-60k/year** for custom plans. Treasury Guard
  sits inside that band.
- Per-signature WaaS ranges from $0.10 down to $0.0015. Our marginal cost per PQ action is ~$0.0015 (Section 3.4)
  because signing is client-side, so we can undercut Turnkey's self-serve rates with 80-90% gross margin.
- Paymasters charge 8% on gas; gas on Solana is tiny, so the paymaster's real margin is the **per-action fee**, not
  the gas spread.
- Security services for Solana programs clear **$60k-130k**. A $15k assessment and a $40k-90k migration are
  inside the budget line a protocol already has.

### 3.2 Pricing tiers

All prices in USD, billed monthly or annually (annual = 2 months free). Payable by card, ACH/wire, Stripe
stablecoin, or USDC on Solana (Section 5).

#### A. PQ Authority & Treasury Guard

| | **Free** | **Pro** | **Business** | **Enterprise** |
|---|---|---|---|---|
| Price | $0 | **$299/month** ($2,990/year) | **$1,499/month** ($14,990/year) | **From $4,000/month** ($48k/year), typical $48k-150k/year |
| Network | Devnet / Testnet (BSL grant) + self-hosted Apache core on mainnet | Mainnet | Mainnet | Mainnet, dedicated relayer |
| Protected authorities (programs, mints, executors) | 1 (Devnet) | 3 | 15 | Unlimited |
| Treasury vaults | 1 (Devnet) | 1 | 5 | Unlimited |
| Hybrid guardian (Squads vault, HSM key) | Yes | Yes | Yes | Yes |
| Upgrade console, authority monitoring | Console only | Yes | Yes + Slack/PagerDuty alerts | Yes + custom integrations |
| Sponsored PQ actions included | 100/month (Devnet) | 500/month | 5,000/month | Custom |
| Timelocks, M-of-N PQ, policy engine (Phase 4) | - | - | Yes, on release | Yes, on release |
| Audit-log export, attestation letters | - | - | Yes | Yes |
| HSM key ceremony | - | - | Remote, 1/year | On-site, unlimited |
| Self-hosted relay / governance license (BSL) | - | - | - | Yes |
| Support / SLA | Community | Email, 2 business days | Shared Slack, 99.9% relayer SLA, 4h P1 | 24/7, 99.95%, 1h P1, named engineer |

#### B. PQ WaaS & Paymaster API

| | **Free** | **Pro** | **Business** | **Enterprise** |
|---|---|---|---|---|
| Platform fee | $0 | **$199/month** | **$999/month** | Custom (from $3,000/month) |
| PQ actions included / month | 1,000 (mainnet), unlimited Devnet | 10,000 | 100,000 | Committed volume |
| Overage per PQ action | Hard cap | **$0.015** | **$0.008** | **$0.002-0.005** |
| Monthly active wallets | 250 | 5,000 | 50,000 | Unlimited |
| Gas and rent sponsorship | Pass-through at cost (capped) | Cost **+10%** | Cost **+8%** | Cost **+3-5%** |
| Wallet creation (state PDA rent, ~0.00066 SOL) | Pass-through | Pass-through +10% | Pass-through +8% | Pass-through |
| Spend caps, webhooks, dashboard | Basic | Yes | Yes + sub-accounts | Yes + SSO, audit logs |
| Self-hosted relay license (BSL) | - | - | - | Yes |
| Support | Community | Email | Slack, 99.9% SLA | 24/7, 99.95% SLA |

A **PQ action** is one PQ-authorized instruction (`TransferSol`, `TransferToken`, `Execute`, `RotateRoot`,
`SetGuardian`) relayed by our paymaster. Root rotations are free: one per tree of **61 regular actions** (leaves
0-60; leaves 61-62 are kept as rotation fallbacks and leaf 63 is reserved for `RotateRoot`, per v0.2.1).

**Positioning against benchmarks.** At 100,000 actions per month, Turnkey Pro costs ~$5,000 in signature fees;
our Business plan costs $999 including gas sponsorship. Against MAU-priced vendors (Privy, Para, Dynamic) we are
comparable at low volume and cheaper for low-activity, high-value wallets, which is exactly the custody profile.

#### C. PQ Cold Vault Extension & Mobile

| | **Free** | **Vault Plus** | **Vault Private** |
|---|---|---|---|
| Price | $0 | **$9.99/month or $99/year** | **$1,999/year** (holders >$250k) |
| PQ wallet, extension + mobile, hybrid with hardware key | Yes | Yes | Yes |
| Gas | Bring your own fee payer, or 20 sponsored actions/month | 200 sponsored actions/month | Unlimited (fair use) |
| Encrypted leaf-state sync across devices | - | Yes | Yes |
| Swap routing fee (from Q2 2027) | **35 bps** | **20 bps** | **10 bps** |
| Concierge setup, annual key-hygiene review, inheritance plan (Phase 4) | - | - | Yes |

Swap fees undercut Vultisig's 50 bps standard rate. Business treasuries swapping through Treasury Guard pay
**10 bps** (Business) or **5 bps** (Enterprise).

#### D. 2027 Quantum Readiness Audit & Migration

| | **PQ Exposure Report** | **Readiness Assessment** | **Migration Package** | **Readiness Retainer** |
|---|---|---|---|---|
| Price | Free | **$15,000** fixed (up to 5 programs; +$2,000 per extra program) | **$40,000-90,000** (scope-based; median plan $60,000) | **$5,000/month**, 3-month minimum |
| Duration | Instant | 2 weeks | 3-6 weeks | Through end of 2027 |
| Deliverable | Authority classification, exposure score, call booking | Authority inventory, key provenance, per-key migration decision, board-ready memo | Rehearsal, ceremony, hybrid hand-off, verification, runbooks, attestation, 3 months of Treasury Guard Business | On-call, registry bridge, scheme upgrades |
| Payment | - | 50% upfront, 50% on delivery | 40% / 40% / 20% milestones | Monthly in advance |

The Assessment fee is credited 100% against a Migration Package signed within 60 days. The anchor is the
$60k-130k a protocol pays for a standard program audit: the migration protects the key that can replace the
audited code.

### 3.3 Revenue mechanics summary

| Stream | Unit | Collected | Where |
|---|---|---|---|
| Subscriptions (A, B, C) | Per month / year | In advance | Off-chain (Stripe) or on-chain USDC invoice |
| Metered PQ actions (B, overage of A) | Per relayed action | Monthly in arrears, or prepaid credits | Off-chain ledger, settled via Stripe or USDC |
| Gas and rent spread (B, C) | % on network cost | With credits | Off-chain ledger |
| Swap routing (C, A) | Basis points of volume | Per swap, atomically | **On-chain**: Jupiter `platformFeeBps` into our fee accounts |
| Services (D) | Fixed fee, milestones | Upfront and milestones | Invoice: wire, USDC |
| Licenses (BSL commercial) | Annual | In advance | Invoice |

### 3.4 Unit economics

**Cost to serve one sponsored PQ action** (assumption: SOL = $80, close to the ~$76 implied by Squads'
"0.05 SOL ≈ $3.79" in November 2026).

| Item | Lamports | USD |
|---|---:|---:|
| Base fee, 1 signature (relayer as fee payer) | 5,000 | $0.00040 |
| Priority fee (assumption: 50k CU × 20,000 micro-lamports/CU) | 1,000 | $0.00008 |
| RPC (Helius Business, $499 for 100M credits; ~10 credits per send + simulate + confirm) | - | $0.00005 |
| Hosting, monitoring, relayer redundancy (allocated at 1M actions/month) | - | ~$0.00100 |
| **Total marginal cost per action** | **~6,000** | **~$0.0015** |
| One-time per new wallet: state PDA rent, 128 bytes (live `getMinimumBalanceForRentExemption`, Dec 15, 2026) | 659,200 | ~$0.05 (pass-through) |
| One-time per new token account (ATA, 165 bytes, same source) | 754,475 | ~$0.06 (pass-through) |

**Gross margin per PQ action.**

| Price point | Price | Cost | Gross margin |
|---|---:|---:|---:|
| WaaS Pro overage | $0.015 | $0.0015 | **90%** |
| WaaS Business overage | $0.008 | $0.0015 | **81%** |
| WaaS Enterprise floor | $0.002 | $0.0015 | 25% (volume-committed, infra cost falls with scale) |
| Sensitivity: SOL at $250 | $0.008 | $0.0026 | 68% |

The gas spread itself (8-10% of ~$0.0005) is worth ~$0.00005 per action. It exists to keep pricing transparent
and cover volatility, not as a profit center. The per-action fee is the paymaster margin.

**Customer lifetime value (assumptions: monthly churn and gross margin as shown).**

| Customer | ARPA / month | Gross margin | Expected life | LTV | Target CAC | LTV : CAC |
|---|---:|---:|---:|---:|---:|---:|
| Treasury Guard Pro | $299 | 85% | 24 months (4% churn) | $6,100 | $1,500 | 4.1x |
| Treasury Guard Business | $1,499 | 85% | 36 months (2.8% churn) | $45,900 | $10,000 | 4.6x |
| Treasury Guard Enterprise | $5,000 | 75% (named engineer) | 48 months | $180,000 | $30,000 | 6.0x |
| WaaS Business (with ~$600 overage) | $1,600 | 82% | 30 months | $39,400 | $8,000 | 4.9x |
| Vault Plus | $8.25 | 95% | 18 months | $141 | $30 | 4.7x |

**Services-led CAC.** The Readiness Assessment is priced to cover its own delivery (~40 engineer-hours at ~65%
gross margin) *and* the cost of acquiring the customer. A Pro or Business subscription that follows an
assessment therefore carries near-zero incremental CAC, which is why the plan leads with services.

### 3.5 Twelve-month revenue projections (January to December 2027)

Assumptions common to all scenarios:
- Solana Audit Skill review rounds and the mainnet canary complete by end of Q1 2027 (no third-party audit is
  budgeted); services sell from January (they do not need mainnet custody to be live); every subscription and
  usage line bills from April; swap routing from Q2.
- Subscriptions, usage and swap volume ramp linearly over the 9 billing months (April-December), so 12-month
  revenue = **5.0 × December MRR** ((1 + 2 + ... + 9) / 9 = 5.0). Swap fees use a blended 25 bps.
- Implied monthly prices: Treasury Guard Pro $299, Business $1,499, Enterprise $5,000; WaaS Pro $199, Business
  $999, Enterprise $4,000; Vault Plus $8.25 (blend of $9.99/month and $99/year); Vault Private $1,999/year.
- Annual upfront plans (Vault Private, annual Vault Plus) are recognized ratably as $1/12 of the annual price per
  month, the same as monthly plans; this is revenue, not cash. Cash collected upfront for Vault Private is
  higher (3 / 10 / 25 subscribers × $1,999 = $5,997 / $19,990 / $49,975 in bookings).
- Services are counted at the number sold × price, with no ramp.

**Driver table.**

| Driver (December 2027 count) | Conservative | Base | Growth |
|---|---:|---:|---:|
| Readiness Assessments sold (year) | 4 | 10 | 20 |
| Migration Packages sold (year, $60k average) | 1 | 4 | 8 |
| Treasury Guard Pro / Business / Enterprise | 8 / 2 / 0 | 20 / 6 / 2 | 40 / 15 / 6 |
| WaaS Pro / Business / Enterprise | 3 / 0 / 0 | 10 / 2 / 0 | 25 / 5 / 1 |
| WaaS usage overage, December MRR | $350 | $2,500 | $10,000 |
| Vault Plus subscribers | 200 | 800 | 2,500 |
| Vault Private subscribers | 3 | 10 | 25 |
| Monthly swap volume routed, December | $0.5M | $3M | $12M |

**Revenue (USD).**

| Stream | Conservative | Base | Growth |
|---|---:|---:|---:|
| Readiness Assessments | 60,000 | 150,000 | 300,000 |
| Migration Packages | 60,000 | 240,000 | 480,000 |
| Treasury Guard subscriptions | 26,950 | 124,870 | 322,225 |
| WaaS platform fees | 2,985 | 19,940 | 69,850 |
| WaaS usage overage | 1,750 | 12,500 | 50,000 |
| Vault Plus | 8,250 | 33,000 | 103,125 |
| Vault Private (ratable) | 2,499 | 8,329 | 20,823 |
| Swap routing fees | 6,250 | 37,500 | 150,000 |
| *Subtotal: services* | *120,000* | *390,000* | *780,000* |
| *Subtotal: recurring and usage* | *48,684* | *236,139* | *716,023* |
| **Total, 12 months** | **168,684 (~$169k)** | **626,139 (~$626k)** | **1,496,023 (~$1.50M)** |
| December 2027 recurring MRR (subscriptions + usage + swaps) | 9,737 (~$9.7k) | 47,228 (~$47.2k) | 143,205 (~$143.2k) |
| **Exit recurring ARR** (12 × December MRR) | **~$117k** | **~$567k** | **~$1.72M** |

Version 1.0 of this plan applied a 12-month ramp (6.5 × December MRR) to lines that only bill from April, which
overstated 12-month revenue (~$184k / ~$695k / ~$1.69M). Exit ARR is unchanged because it depends only on the
December run rate.

Readiness Retainers, BSL commercial licenses and grants are upside and are not counted.

**Operating cost frame (base case, assumptions).**

| Item | 12-month cost |
|---|---:|
| Team: 2 founders, 1 solutions engineer (from Q1), 1 BD lead (from Q2), part-time designer | ~$420k |
| Infrastructure (Helius Business/Professional, Vercel, monitoring, relayer float) | ~$25k |
| Legal (BSL commercial license template, MSA, entity), insurance | ~$40k |
| GTM (events, travel, content, partner referral fees at 10-15%) | ~$60k |
| **Total** | **~$545k** |

No third-party audit is budgeted: assurance runs as Solana Audit Skill review rounds inside the team's time, and
any firm audit is client-funded or Foundation-grant-sponsored. Against ~$545k of costs, the base case (~$626k)
ends year one about $81k ahead, the conservative case (~$169k) about $376k short, and the growth case about $951k
ahead. A pre-seed of $1.0-1.5M would buy 18+ months of runway against the conservative case.

**Bootstrap baseline (no pre-seed, assumption).** Founder-operated, no hires until revenue: founders' draw ~$120k,
infrastructure ~$25k, legal ~$20k (license template and entity, insurance deferred to mainnet custody), GTM ~$15k,
about **$180k** a year. Conservative-case revenue (~$169k) covers most of it, and the first hire follows the
second Migration Package.

---

## 4. Target ICPs and buyer personas

Ordered by priority (urgency × budget × deal speed).

### 4.1 Protocol CTO / Head of Engineering (primary ICP)

| | |
|---|---|
| **Profile** | Solana DeFi protocol, LST, perp DEX, lending market or bridge; TVL $10M-$2B; 3-15 programs on loader-v3 |
| **Current state** | Upgrade authority is a single deployer keypair (worst case), or a Squads vault with Ed25519 members. A single scan of the top 15 Solana DeFi protocols reported 87% of them upgradeable (small sample) |
| **Pain triggers** | The December 3 roadmap and press coverage; an auditor, insurer or LP asking "what is your PQ plan?"; a peer incident involving an upgrade-key compromise; governance pressure from token holders; listing or partnership diligence |
| **What they buy** | Readiness Assessment → Migration Package → Treasury Guard Business |
| **Willingness to pay** | $15k-90k one-time (inside the security budget that already pays $60k-130k audits), then $1,499-5,000/month |
| **Decision process** | CTO + security lead decide; multisig signers or DAO approve spend; 3-8 weeks |
| **Objections** | "It is not third-party audited." → correct; assurance comes from published Solana Audit Skill reviews, a minimal reproducible Apache-2.0 core and live Devnet evidence, and we start in hybrid mode beside their Squads vault or HSM key on a non-critical program, so their existing approval stays mandatory. They may fund a firm audit of their own. "Squads will do PQ." → we are the hash-based layer that complements Squads' lattice signers |

### 4.2 DAO security council member

| | |
|---|---|
| **Profile** | 5-9 signer security council of a Realms / SPL Governance or Squads-governed DAO; treasury $5M-$500M |
| **Pain triggers** | Public forum scrutiny, a governance proposal demanding a quantum plan, delegate pressure, foundation grant requirements |
| **What they buy** | Free Exposure Report (published to the forum) → Readiness Assessment funded by a governance proposal → Treasury Guard Pro/Business |
| **Willingness to pay** | $15k-60k per proposal, $3.6k-18k/year subscription; prefers USDC from the treasury |
| **Decision process** | Forum post → temperature check → on-chain vote; 4-10 weeks. We supply the proposal draft |
| **Objections** | "Adds signer friction." → hybrid mode adds one PQ signature to the existing approval flow and one byte when the guardian is the fee payer |

### 4.3 Crypto fund operations / treasury lead

| | |
|---|---|
| **Profile** | Liquid fund, market maker, or corporate treasury with $20M-$1B in Solana assets; uses Fireblocks, Squads, Bron or Utila |
| **Pain triggers** | LP due-diligence questionnaires adding quantum-risk questions; fund administrator or auditor findings; long-dated cold positions (SOL staking, vested tokens) that cannot be moved quickly |
| **What they buy** | Readiness Assessment (portfolio + custody stack) → Treasury Guard Business for cold vaults, attestation letters for LPs |
| **Willingness to pay** | $15k-30k assessment, $18k-60k/year, consistent with Fireblocks custom plans ($18k-39k median) |
| **Decision process** | COO / CFO with CISO sign-off; vendor security review; 6-12 weeks |
| **Objections** | "Our MPC vendor will handle it." → MPC vendors' PQ path (ML-DSA) needs chain support Solana does not have yet; we work today and coexist with their MPC as guardian |

### 4.4 Validator operators (sub-segment of 4.3)

| | |
|---|---|
| **Profile** | Validator or staking provider with vote-account and stake-account withdraw authorities |
| **Pain triggers** | The end-2027 PQ-consensus plan; withdraw authorities guarding years of commission and delegated stake |
| **What they buy** | Treasury Guard Pro for withdraw authorities; Assessment for large operators |
| **Willingness to pay** | $299-1,499/month; validators are cost-sensitive, so sell through staking-pool partners |

### 4.5 Wallet provider / consumer-app product lead

| | |
|---|---|
| **Profile** | Solana-native wallet, payments app, game or embedded-wallet integrator with 5k-1M users |
| **Pain triggers** | Users asking "is my wallet quantum-safe?" after the roadmap news; competitors marketing PQ; the need to protect users before the registry covers non-seed (embedded, MPC) keys |
| **What they buy** | WaaS Free → Pro → Business; white-label vault module |
| **Willingness to pay** | Benchmarked against Privy ($299-2,000/month), Para ($200-1,000/month) and Turnkey ($0.05-0.10 per signature): $199-999/month plus usage |
| **Decision process** | PM + lead engineer; self-serve trial, then a sales call above 10k actions/month; 2-6 weeks |
| **Objections** | "One-time keys are hard." → `LeafTracker`, automatic rotation and server-side leaf state are built in. "Transactions are big." → every action fits in 1,232 bytes, measured |

### 4.6 High-net-worth holder / whale

| | |
|---|---|
| **Profile** | Individual with >$250k on Solana, long horizon, often holds dormant cold wallets |
| **Pain triggers** | Quantum headlines, the March 31, 2027 deadline, dormant keys that risk being "safe but frozen" after the migration |
| **What they buy** | Vault Plus ($99/year) or Vault Private ($1,999/year) with a Ledger as guardian |
| **Willingness to pay** | Low and news-driven; high for concierge service among the largest holders |
| **Objections** | "The registry will protect me for free." → true for seed-derived keys; we serve holders who want a dedicated cold vault with dual (PQ + hardware) control now |

---

## 5. Operational and revenue flows

**Non-custodial invariants that every flow below respects.**
1. We never hold a customer seed, XMSS secret or guardian key. Signing happens on the customer's device, HSM or
   air-gapped signer.
2. The relayer only ever signs as **fee payer**. Its policy refuses the relayer key in any spendable position,
   and every byte of a PQ action is covered by the customer's signature, so the relayer can refuse but never alter.
3. No standing pull permission over customer funds. Every fee that moves on chain is in bytes the customer signed.
4. Fees are collected by the commercial layer (relay, router, billing), never hard-coded into the Apache-2.0
   verifier program, so the trust anchor stays neutral and forkable.

### 5.1 Flow 1: Treasury Guard onboarding and governance (B2B)

```mermaid
sequenceDiagram
  autonumber
  participant C as Customer (CTO + Squads signers)
  participant S as Our console / SDK
  participant R as Relayer (/api/relay)
  participant P as pq-wallet program
  participant L as BPFLoaderUpgradeable
  C->>S: Key ceremony in HSM / air-gapped device (XMSS tree, seed never leaves)
  C->>P: Initialize {root, pub_seed} (relayer pays rent, billed at cost)
  C->>P: SetGuardian = Squads vault PDA (PQ sig + current + new guardian)
  C->>L: SetAuthority(program -> wallet PDA), signed by the old Ed25519 authority
  Note over C,L: From here the old key is powerless (IncorrectAuthority on chain)
  C->>S: Stage buffer owned by wallet PDA, review hash
  C->>R: PQ-signed Execute(Upgrade) + guardian approval
  R->>R: Policy check + simulation with sig verification
  R->>P: Broadcast as fee payer only
  P->>L: invoke_signed Upgrade (wallet PDA = authority)
  S-->>C: Monitoring alert + audit-log entry + metered action
```

**Money flow.** Annual or monthly subscription invoiced in advance (Flow 5); actions beyond the plan's included
volume are metered (Flow 2). The Migration Package is invoiced by milestone.

### 5.2 Flow 2: Paymaster metering and prepaid credits (B2B2C)

```mermaid
flowchart LR
  U["End user device<br/>(SDK signs PQ action)"] -->|"tx + API key"| R["Relayer"]
  R --> Q{"Policy OK?<br/>credits > 0?<br/>app spend cap?"}
  Q -- no --> X["Refuse (HTTP 4xx)"]
  Q -- yes --> SIM["Simulate exact bytes<br/>(sigVerify)"] --> B["Sign as fee payer<br/>+ broadcast"]
  B --> M["Meter event<br/>{sig, fee, rent, CU, app}"]
  M --> LG["Credit ledger<br/>(Postgres, append-only)"]
  LG --> ST["Stripe metered billing<br/>or USDC top-up"]
  T["Cold treasury<br/>(our own PQ wallet)"] -->|"capped auto top-up"| F["Relayer SOL float"]
  F --> B
```

1. The customer prepays credits (card, Stripe stablecoin, or USDC to its dedicated deposit account, Flow 5) or is
   billed monthly in arrears on Pro and above.
2. Each relayed transaction is checked against the existing anti-drain policy, the customer's API key, credit
   balance and per-app spend caps.
3. After confirmation, the meter records the actual on-chain cost from transaction metadata (fee + any rent the
   relayer paid) and debits: `action fee + network cost × (1 + admin %)`.
4. The relayer's SOL float is topped up from our cold treasury, itself a PQ wallet (we dogfood), with hard float
   caps so a relayer compromise can lose at most one day of float and never customer funds.
5. Enterprise customers can run the relay themselves under the BSL commercial license and pay a flat annual fee.

### 5.3 Flow 3: Swap routing fee, collected on chain (B2C and treasuries)

```mermaid
sequenceDiagram
  autonumber
  participant W as Vault app (extension / mobile)
  participant J as Jupiter Swap V2 /build
  participant P as pq-wallet program
  participant A as Jupiter program + AMMs
  participant F as Our fee token accounts (owned by our PQ treasury)
  W->>J: Quote + build, platformFeeBps = 35 / 20 / 10, feeAccount = F[mint]
  J-->>W: Swap instruction (accounts, data)
  W->>W: PQ-sign Execute(swap ix): fee bps and fee account are signed bytes
  W->>P: Execute via relayer (fee payer only)
  P->>A: invoke_signed swap (wallet PDA = owner)
  A->>F: Platform fee transferred atomically
  A->>W: Output tokens to the wallet PDA's token account
```

- The fee is visible and signed by the user, taken atomically by Jupiter's program, and lands in per-mint fee
  accounts owned by our PQ treasury. No custody, no off-chain trust. On `/build` Jupiter takes no share of
  integrator fees (current docs); on `/order` with referral it keeps 20%.
- **Technical gate (measured in v0.3.0):** `Execute` carries one CPI with at most 16 inner accounts (an on-chain
  limit), and a legacy transaction fits a direct route only with **6 inner accounts or fewer**, while Jupiter's
  `route_v2` alone needs **10** before any pool accounts. Jupiter `/build` has no `onlyDirectRoutes` flag, so the
  single-pool check is client-side. 4,096-byte v1 transactions (SIMD-0385) are active on mainnet and Devnet, but
  they carry no lookup tables and most pools still exceed the 16-account limit, so live swap execution waits for
  v0 + ALT support in `Execute` or verified v1 support with a larger account limit (a program change, planned
  Q2 2027). Today `@0xcf02/solana-pq/swap-fee` previews the fee, validates the route and refuses an oversized
  one before any one-time key is spent.

### 5.4 Flow 4: Readiness Assessment and Migration (Enterprise services)

| Step | Technical action | Money action |
|---|---|---|
| 1. Exposure Report | Quantum Radar scans programs, mints, treasuries from public RPC | Free; lead captured |
| 2. Scoping call | Confirm program list, custody stack, key provenance | Proposal sent within 48h |
| 3. Assessment | Authority inventory, provenance (seed-derived → registry-eligible or not), blast-radius ranking, per-key decision | 50% upfront, 50% on delivery |
| 4. Rehearsal | Full hand-off on Devnet and a mainnet fork (`governance:devnet` lifecycle) | Migration milestone 1 (40%) |
| 5. Ceremony and hand-off | HSM tree generation, `Initialize`, `SetGuardian`, `SetAuthority` per program, independent verification | Milestone 2 (40%) |
| 6. Attestation | Signed letter + on-chain evidence links for LPs, insurers, users | Milestone 3 (20%); Treasury Guard Business starts (3 months included) |
| 7. Retainer | Registry bridge, Falcon / ML-DSA adoption, incident on-call | $5,000/month |

### 5.5 Flow 5: Subscription billing rails

| Rail | Use | Cost to us | Notes |
|---|---|---|---|
| Stripe card / ACH | Self-serve Pro, Vault Plus | ~2.9% + $0.30 card; lower for ACH | Default for teams with a fiat entity |
| Stripe stablecoin payments | USDC invoices and subscriptions | 1.5% | Public preview, US entities, `send_invoice` collection only |
| **Direct USDC on Solana** | DAOs, funds, crypto-native teams | ~$0.0005 network | Each customer gets a **dedicated USDC deposit token account** owned by our billing treasury, so reconciliation is by destination, with no memo needed. The customer pays with a normal PQ-signed `TransferToken` (one leaf) or from any wallet. No spending-limit or pull permission is required |
| Wire | Enterprise, services | Bank fees | Net-30 invoices |

On-chain receipts are swept daily to our cold treasury (a PQ wallet), and revenue is recognized in the billing
system from the confirmed signature. Phase 4's policy engine will allow an *optional*, customer-configured,
capped monthly allowance (similar to Squads' $49 USDC spending limit) for teams that prefer auto-pay.

### 5.6 Flow 6: Vault Plus (B2C)

- Sold on the web hub and inside the extension (Stripe or USDC). Mobile unlocks by account, so subscriptions are
  not sold through in-app purchase until the App Store and Play Store treatment of crypto-wallet subscriptions is
  confirmed.
- Sponsored actions run through Flow 2 with a per-user cap. Leaf-state sync stores only client-side-encrypted
  bitmask and epoch data; losing it is safe (rotate first), leaking it reveals nothing secret.

---

## 6. Go-to-market and sales playbook

### 6.1 Sequencing

| Window | Lead motion | Revenue target (base) |
|---|---|---|
| Weeks 0-4 (Dec 2026-Jan 2027) | Publish SDK to npm, Exposure Report engine, first 50 outbound reports, foundation and Squads conversations | 2 Assessments signed |
| Q1 2027 | Audit-led services before the March 31 registry deadline; Devnet design partners for Treasury Guard; Solana Audit Skill review rounds published | 5 Assessments, 2 Migrations, 5 design partners |
| Q2 2027 | Mainnet canary → paid Treasury Guard; WaaS Pro self-serve; swap routing | 15 paying Guard customers |
| H2 2027 | Phase 4 features (timelocks, M-of-N PQ); consensus-migration retainers; wallet partnerships | Exit ARR ~$567k |

### 6.2 Motion 1: audit-led outbound from public loader-v3 data (start tomorrow)

Every upgradeable Solana program publishes its upgrade authority in its ProgramData account. That is a free,
complete, public lead list with the exact pain already visible.

**Step 1. Pull every ProgramData account and its authority** (layout: `u32` tag = 3, `u64` slot, `Option<Pubkey>`,
so 45 bytes are enough):

```ts
import { Connection, PublicKey } from '@solana/web3.js';

const LOADER_V3 = new PublicKey('BPFLoaderUpgradeab1e11111111111111111111111');
const conn = new Connection(process.env.RPC_URL!); // a paid RPC: getProgramAccounts on loader-v3 is heavy

const accounts = await conn.getProgramAccounts(LOADER_V3, {
  dataSlice: { offset: 0, length: 45 },
  filters: [{ memcmp: { offset: 0, bytes: '4' } }], // base58 of 0x03: ProgramData tag (u32 LE = 3)
});

for (const { pubkey, account } of accounts) {
  const d = account.data;
  const authority = d[12] === 1 ? new PublicKey(d.subarray(13, 45)) : null; // null = immutable
  // next: classify authority (on-curve keypair, Squads vault, SPL Governance PDA, other PDA)
}
```

**Step 2. Classify and rank.** For each authority: on-curve keypair (single Ed25519 key, highest priority),
Squads v3/v4 vault, SPL Governance, other PDA, or immutable. Join with TVL (DefiLlama), program activity
(transaction count) and the program's public team (verified builds, Solana Verify, GitHub, X). Solana Quantum
Radar already implements the classification and scoring rules.

**Step 3. Generate a one-page PQ Exposure Report** per protocol: which authorities are single keys, which are
multisigs of Ed25519 keys, whether their keys are registry-eligible, and what the hybrid hand-off would look
like (with a link to our Devnet evidence).

**Step 4. Outreach cadence.** Weekly: 50 programs scanned and ranked → 25 personalized contacts → 5 calls → 1-2
Assessments per month in the base case. Channels in order of reply rate: warm intro via Superteam or a shared
investor, X DM to the CTO, security@ inbox, Discord / Telegram founder channel, forum post for DAOs.

**Rules.** Reports are private to the protocol unless it chooses to publish. Never publicly shame a protocol's
key setup (responsible disclosure norms; the goal is a customer, not a headline).

### 6.3 Motion 2: ecosystem and partnerships

| Partner | Ask | Give |
|---|---|---|
| **Solana Foundation PQ Working Group** | Participate as a builder; feature in Foundation PQ updates; optionally, a grant-sponsored third-party review | Open-source Apache-2.0 verifier, public benchmarks and Devnet evidence, registry-bridge design (Phase 3) |
| **Superteam** (regional chapters, Superteam Earn) | Intros to protocol founders; listing of bounties ("migrate your Devnet program authority to PQ") | Bounty budget, workshops, chapter talks |
| **Squads** | Validate and co-document "Squads vault as hybrid guardian" | Hash-based diversity for their PQ story; we route multisig needs to Squads |
| **Audit firms** (Solana specialists) | Add "PQ authority migration" as a referral line in their reports | 10-15% referral fee on Migration Packages; we refer client-funded program audits back |
| **RPC and infra** (Helius, Triton) | Co-marketing to their protocol customers; credits | A PQ-ready reference integration |
| **Colosseum and accelerators** | Accelerator application after the Quantum Solana hackathon | Traction from Motion 1 |
| **Insurers and fund administrators** | Add "PQ authority control" to underwriting / DDQ checklists | Attestation letters as evidence |

### 6.4 Motion 3: developer funnel via `@0xcf02/solana-pq`

1. **Publish the SDK to npm** (not yet published as of this plan) with the Apache-2.0 core and the
   `/governance` subpath under BSL, plus `create-pq-wallet` templates.
2. **"PQ upgrade authority in 5 minutes"**: a CLI and a GitHub Action that stage a buffer and request a
   PQ-signed upgrade from CI, so the PQ wallet becomes part of the deploy pipeline.
3. **Playground → Free → Pro.** The hub playground already runs relay-sponsored PQ transactions with no wallet.
   Conversion triggers: first mainnet action, 1,000 actions in a month, a second protected program, a request
   for a timelock or SLA.
4. **Content**: benchmark posts (bytes, CU), "how the 1,232-byte budget works", hybrid-mode explainer, a public
   monthly PQ-readiness index built from Motion 1 data (aggregated, no individual protocol named).
5. **Bounties and hackathon tracks**: sponsor a "PQ-governed program" bounty on Superteam Earn.

### 6.5 Motion 4: prosumer and whale distribution

- Extension in the Chrome Web Store, mobile in TestFlight and Play internal testing, then public stores.
- Launch thread ([LAUNCH_THREAD.md](LAUNCH_THREAD.md)), timed to Foundation PQ updates and the March 31 deadline.
- Concierge onboarding for Vault Private through OTC desks and fund-administrator networks.

### 6.6 Cold outreach templates

**Template 1: Protocol CTO (email or X DM), single-key upgrade authority**

> Subject: `<Protocol>` upgrade authority: quantum exposure check
>
> Hi `<Name>`, we ran a public-data scan of Solana upgrade authorities after the Foundation's December 3
> post-quantum roadmap. `<Program>`'s upgrade authority is currently `<a single Ed25519 key / a Squads vault with N
> Ed25519 members>`, so one recovered key can replace the code for every user.
>
> We built a hash-based (SHA-256 only) PQ wallet that can hold that authority today, in hybrid mode next to your
> current multisig, so nothing you rely on now is removed. The full upgrade lifecycle is live on Devnet with 36
> public transactions, including attacks rejected on chain: `<link to DEVNET.md>`.
>
> I have a one-page exposure report for `<Protocol>` (private to your team). Worth 20 minutes this week?

**Template 2: DAO security council (forum post or council DM)**

> Title: Quantum readiness of `<DAO>` treasury and program authorities (free report)
>
> The Solana Foundation targets post-quantum protection for mainnet assets by March 31, 2027. We prepared a free
> exposure report for `<DAO>`: `<n>` authorities controlled by Ed25519 keys, `<m>` of them not seed-derived (so
> not covered by the planned PQ Key Registry). If the council finds it useful, we can draft a proposal for a
> fixed-price readiness assessment ($15,000, 2 weeks), payable in USDC, with deliverables published to this forum.

**Template 3: Fund operations / treasury lead (email)**

> Subject: Post-quantum control for `<Fund>`'s long-dated Solana positions
>
> Hi `<Name>`, LP questionnaires are starting to ask about quantum risk now that Solana has a public migration
> date. For positions you cannot move quickly (staking, vesting, cold reserves), we put the controlling authority
> behind a hash-based PQ signature, co-signed by your existing `<Fireblocks / Squads / HSM>` key. You keep your
> current controls, and an attacker needs both a quantum and a classical break.
>
> We offer a fixed-fee two-week assessment ending in a board-ready memo and an LP attestation letter. Open to a
> short call?

**Template 4: Wallet provider (X DM)**

> `<Name>`: users will ask whether `<Wallet>` is quantum-safe before March 31. Our SDK gives you PQ wallets that fit
> in normal Solana transactions, with gas sponsored and one-time-key handling built in. Free tier, 1,000 mainnet
> actions per month. Happy to pair on an integration spike.

**Follow-up rule.** Two follow-ups at days 4 and 10, each adding one new fact (a benchmark, a Foundation update,
a peer that migrated with permission), then stop.

### 6.7 Objection handling

| Objection | Answer |
|---|---|
| "It is not audited." | Correct, and we say so: no third-party firm has audited it. Assurance comes from structured Solana Audit Skill reviews with public findings and fixes (v0.2.1 P1-P4 first), a minimal reproducible Apache-2.0 core (34,584-byte Pinocchio program, Rust/TS parity vectors) and 36 live Devnet transactions. Hybrid mode keeps your Squads or HSM key mandatory, and you can fund a firm audit yourself. |
| "The native registry will solve this for free." | For seed-derived keys, yes, and our assessment will tell you which of yours qualify. Upgrade authorities in HSMs, MPC or keypair files may not, and a registry does not give you upgrade policy, timelocks or audit trails. |
| "Squads is adding PQ signers." | Good: use both. Our wallet adds a hash-based signature in front of your Squads approval; two different PQ families must both break. |
| "One-time signatures are operationally risky." | Leaves are burned before broadcast, tracked on chain in a bitmask, and rotation keeps the same address forever. Treasury Guard persists leaf state for you. |
| "What if you disappear?" | The program and SDK core are Apache-2.0. Your wallet keeps working with your own fee payer and the open SDK. |

### 6.8 KPIs

| Funnel stage | Weekly target (base) |
|---|---|
| Programs scanned and ranked | 50 |
| Personalized outreach sent | 25 |
| Calls held | 5 |
| Assessments signed | 0.25-0.5 (1-2 per month) |
| Assessment → Migration conversion | ≥40% |
| Migration → Treasury Guard conversion | ≥80% (3 months included) |
| SDK weekly installs → Free sign-ups → Pro | Tracked from npm publish; Free → Pro target 4% in 90 days |
| Net revenue retention (Guard) | ≥110% by month 12 |

---

## 7. Risks and mitigations

| Risk | Impact | Mitigation |
|---|---|---|
| Code not audited by a third-party firm; a bug in a program that holds authorities | Critical | No mainnet custody before the Phase 2 Solana Audit Skill review rounds and formal bitmask verification; optional client-funded or grant-sponsored firm audit; hybrid mode as default; canary with deposit limits; mainnet program governed by a PQ wallet with timelock, then frozen |
| PQ Key Registry ships on time and covers institutional keys | Shrinks urgency after Q2 2027 | Revenue front-loaded in services; value shifts to governance policy (timelocks, M-of-N, audit exports) and registry bridging; vendor-neutral assessments stay useful |
| Squads PQ signers become the default | Competes for mindshare | Complement positioning (hybrid with Squads), cryptographic-diversity argument, joint documentation |
| Falcon / ML-DSA become cheap on chain and make XMSS less attractive | Product relevance | Today Falcon-512 runs in software at ~175k CU (its syscall proposal, SIMD-0461, was closed) and the Keccak syscall (SIMD-0579) is only an idea; Phase 3 adds Falcon / ML-DSA beside XMSS; the commercial layer (relay, console, policy) is scheme-agnostic |
| Transaction size and account limits block swaps and complex CPIs | Delays swap revenue | v1 transactions (SIMD-0385, 4,096 B) are active; add v1 or v0 + ALT support and a larger account limit to `Execute`; swap revenue is <10% of the base case |
| BSL perceived as "not open source" (e.g., by hackathon or grant rules) | Eligibility, community trust | Verifier and program are Apache-2.0; BSL files have a fixed Change Date; offer free licenses to public-goods projects |
| Relayer compromise | Loss of float, downtime | Fee-payer-only design, capped float, cold treasury top-ups, multi-region failover |
| SOL price spikes | Paymaster margin | Gas billed at cost + %; per-action price reviewed quarterly; sensitivity in Section 3.4 |
| Category-1 parameters (n = 16) questioned by institutions | Enterprise objections | Roadmap to n = 24/32 when 4 KB transactions land; hybrid mode in the meantime |

---

## Appendix A: sources

Accessed December 14, 2026. Third-party aggregator figures should be reconfirmed with each vendor before a
customer-facing quote.

**Solana post-quantum context**
- Solana Foundation PQ update, December 14, 2026: <https://solana.com/news/post-quantum-update-december-14>
- Working group formation (62 members): <https://solanacompass.com/news/solana-foundation-forms-post-quantum-working-group-with-62-members-including-coinbase-mastercard-and-stripe>
- Working group coverage: <https://unchainedcrypto.com/coinbase-tether-and-ledger-sign-on-to-help-move-solana-to-quantum-safe-cryptography/>
- Squads PQ multisig on mainnet: <https://solanacompass.com/news/solana-post-quantum-update-squads-approves-a-mainnet-multisig-transaction-with-ml-dsa-44-and-falcon-512-signers>, <https://cryptobriefing.com/squads-post-quantum-multisig-solana-mainnet/>, <https://www.tokenpost.com/news/technology/74775>
- Altitude / Squads PQ rollout target: <https://solanacompass.com/news/altitude-unveils-asset-defense-framework-for-its-squads-smart-accounts-as-squads-targets-a-post-quantum-rollout-in-early-2027>
- Project Eleven exposure estimate: <https://stablecoin-news.net/latest-news/project-eleven-ethereum-solana-quantum-vulnerable/>
- Roadmap dates and registry: see the README's [section 1](../README.md#1-why-the-threat-and-who-faces-it-first) sources
- Protocol facts verified on December 15, 2026 (SIMD-0385 feature gate on mainnet and Devnet, SIMD-0461 status,
  live rent), Blueshift Falcon-512 and Vector, Anza PoKoS and Quantumglow: [REFERENCES.md](REFERENCES.md)
- Upgradeable-program samples: <https://dev.to/contactn8n410del/87-of-top-solana-defi-protocols-are-upgradeable-a-security-deep-dive-547m>, <https://habr.com/ru/articles/1065006/>

**Treasury, multisig and custody**
- Squads pricing: <https://docs.squads.so/main/getting-started/pricing>, <https://squads.xyz/blog/new-pricing-plan>
- Fireblocks: <https://fireblocks.com/pricing>, <https://markaicode.com/pricing/fireblocks-pricing/>, <https://www.vendr.com/marketplace/fireblocks>
- Bron, Utila, MPC Vault, Safe: <https://crypto.news/bron-wallet-review-2026-features-security-fees-and-limitations/>, <https://blockchainreporter.net/best-non-custodial-crypto-wallets-for-business/>
- Silence Laboratories PQ-MPC: <https://silencelaboratories.com/blog/silence-laboratories-launches-first-quantum-safe-mpc-enterprise-wallet-infrastructure>

**WaaS and paymasters**
- Turnkey: <https://www.turnkey.com/pricing>, <https://markaicode.com/pricing/turnkey-pricing/>
- Privy: <https://privy.io/pricing>, <https://markaicode.com/pricing/privy-pricing/>, <https://costbench.com/changelog/privy-price-increase-2026-02/>
- Para: <https://getpara.com/pricing>
- Dynamic: <https://markaicode.com/pricing/dynamic-wallet-pricing/>
- Alchemy Gas Manager: <https://www.alchemy.com/docs/reference/pricing-plans>, <https://alchemy.com/docs/reference/gas-manager-faqs>

**Fees, infrastructure and services**
- Vultisig swap fees: <https://vultisig.com/articles/crypto-wallet-swap-fees-compared>
- Jupiter integrator fees: <https://dev.jup.ag/docs/swap/v2/fees.md>, <https://developers.jup.ag/docs/ultra/add-fees-to-ultra>
- Helius plans: <https://www.helius.dev/docs/billing/plans>
- Stripe stablecoin payments: <https://docs.stripe.com/crypto/stablecoins>, <https://stripe.com/blog/introducing-stablecoin-payments-for-subscriptions>
- Solana audit pricing: <https://www.zealynx.io/blogs/audit-pricing-2026>, <https://www.quillaudits.com/blog/smart-contract/smart-contract-audit-cost-2026>

**Our own evidence**
- Devnet transactions: [DEVNET.md](DEVNET.md); benchmarks: [benchmarks.json](benchmarks.json)
- Solana Quantum Radar (scanner used in Motion 1): <https://solana-quantum-radar.vercel.app>

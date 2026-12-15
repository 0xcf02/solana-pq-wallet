# Solana PQ Wallet: Hash-Based Post-Quantum Authorization and Authority Governance for Solana

**Technical and Architectural Whitepaper**

| | |
|---|---|
| Document version | 2.1, December 15, 2026 (2.1 records the program's self-governance hand-off; changes in Appendix B) |
| Software release | `v0.4.0` (protocol v3), repository [`0xcf02/solana-pq-wallet`](https://github.com/0xcf02/solana-pq-wallet) |
| Program build measured here | Pinocchio 0.12, SBPFv3, 46,800-byte ELF, SHA-256 `c6f4c2d5758b89e3cc2c6417985ad4ca27be08d34f055d4270047ea4a2688af5` (n = 16); category 3 build 47,656 B, `d64caf24…4f95e47` (n = 24) [R1][R11] |
| Devnet | [`PqV5rUyp4YAwKAwkoezzbZJaM5N4kZ1AkKyB9pW9Hsp`](https://explorer.solana.com/address/PqV5rUyp4YAwKAwkoezzbZJaM5N4kZ1AkKyB9pW9Hsp?cluster=devnet) runs this protocol v3 build since 2026-12-15 21:44 UTC (upgrade `qTdn47EH…`); the on-chain ProgramData hashes to `c6f4c2d5…` [R10]. Since 22:25 UTC its upgrade authority is the PQ + Guardian wallet `E4tpG1EZ…HQoj` of the program itself (hand-off `3tTUu9ft…`, Section 9.3) |
| Licensing | Open core: Apache-2.0 (cryptographic core, program, SDK core including every pre-signing safety check, clients) and Business Source License 1.1 (paymaster, metering, relayer policy, governance workflow and enterprise-onboarding modules) |
| Assurance status | **Experimental. Devnet only. Not audited by a third-party security firm.** |

> **Reading guide.** Every figure is taken from an artifact committed to this repository (`[R#]`), from an
> external source read on the date given in the References (`[#]`), or is marked **Derived** (computed here
> from cited inputs) or **Inference** (our conclusion). Appendix A maps every quantitative claim to its source.
> Where a source was not read, the claim is not made.

---

## Abstract

Every Solana account address is an Ed25519 public key, so a cryptographically relevant quantum computer (CRQC)
running Shor's algorithm [24] could derive the signing key of any address that has ever been seen. The Solana
Foundation targets post-quantum protection of user assets on mainnet by March 31, 2027 [1][4]. The native path is
a registry in which wallets commit, in advance, to post-quantum keys that patched validators would accept after a
cluster halt and a snapshot restore [5]. Since December 11, 2026 that registry also accepts keys generated in HSMs
and wallets without a readable seed [6].

Solana PQ Wallet takes a complementary route that works today with no protocol change. It is a persistent smart
wallet whose every outgoing action is authorized by a stateful hash-based signature (WOTS+ under a height-6 Merkle
tree, $n = 16$ bytes) verified on chain with the `sol_sha256` syscall. Its security rests on SHA-256 alone. A
spent-leaf bitmask, on-chain leaf revocation and two-phase key rotation with proof of possession enforce one-time
use on chain. The wallet's persistent PDA can hold program upgrade authorities, sign as a Squads v4 multisig member,
or be co-signed by a Squads vault, which gives M-of-N post-quantum thresholds with time locks.

A SOL transfer costs 42,180 compute units (CU) on average in a 995-byte legacy transaction; a category 3 variant
($n = 24$) costs 64,095 CU in a 1,727-byte v1 transaction [R1][R11]. Fifty-nine Devnet transactions, ten of them rejected attacks, exercise the deployed v3 build, including the hand-off of the program's own upgrade authority to a PQ + Guardian wallet [R5]. We report
deterministic benchmarks over 568 samples, property tests, fuzzing, mutation testing of every new protection, a feasibility study of HSM-held
LMS/HSS keys (72,522 CU per verification at SHA-256/192, W = 4) [R13], and composition with the real Squads v4
program [R14]. We also state where other designs are better.

---

## Contents

1. [Introduction and positioning](#1-introduction-and-positioning)
2. [Background and platform constraints](#2-background-and-platform-constraints)
3. [Notation and parameter sets](#3-notation-and-parameter-sets)
4. [Cryptographic construction](#4-cryptographic-construction)
5. [Security analysis](#5-security-analysis)
6. [On-chain architecture (protocol v3)](#6-on-chain-architecture-protocol-v3)
7. [Runtime mechanics and transaction formats](#7-runtime-mechanics-and-transaction-formats)
8. [Hybrid mode, guardian escape and Squads guardians](#8-hybrid-mode-guardian-escape-and-squads-guardians)
9. [Authority governance and thresholds](#9-authority-governance-and-thresholds)
10. [Key custody: where the seed lives, and HSMs](#10-key-custody-where-the-seed-lives-and-hsms)
11. [Fee payment and the relayer](#11-fee-payment-and-the-relayer)
12. [Empirical evaluation](#12-empirical-evaluation)
13. [Ecosystem positioning](#13-ecosystem-positioning)
14. [Assurance](#14-assurance)
15. [Threat model, trade-offs and limitations](#15-threat-model-trade-offs-and-limitations)
16. [Open-core architecture](#16-open-core-architecture)
17. [Roadmap, open items and audit scope](#17-roadmap-open-items-and-audit-scope)
18. [Reproducibility](#18-reproducibility)
19. [References](#references)
20. [Appendix A: claim provenance](#appendix-a-claim-provenance)
21. [Appendix B: changes from version 1.0](#appendix-b-changes-from-version-10)

---

## 1. Introduction and positioning

### 1.1 The exposure

A Solana address is the 32-byte encoding of an Ed25519 public key. Ed25519 rests on the elliptic-curve discrete
logarithm problem, which Shor's algorithm solves in polynomial time on a fault-tolerant quantum computer [24].
Because the public key is the address, an adversary can record keys today and attack them later. Anza estimates a
3-5% chance that a CRQC breaks 256-bit ECDLP within five years and cites estimates of fewer than 1,200-1,450
logical qubits [9][10].

### 1.2 What the native path covers (verified December 15, 2026)

The Foundation's plan has two parts: pre-registered recovery keys under several post-quantum schemes, with a
native program "planned to be ready in Q1 2027", and hash-based consensus (Quantumglow) by the end of 2027 [1].
The reference implementation of the registry is `solana-program/pq-key-registry` [5]. Its protocol document,
read at commit `0bf08a2`, states:

- a wallet commits a Merkle root over post-quantum public keys (by default one ML-DSA-44, one FN-DSA-R3-512 and
  one SLH-DSA-SHA2-128s key) and registers it with its Ed25519 signature plus an update lock;
- at Q-day "the cluster halts and restores registry state from a snapshot", and "patched validators then stop
  trusting ed25519 and instead accept a PQ signature from any key in the wallet's registered root";
- the program "has no fixed program ID yet" and nothing "has been audited" (status: demo);
- "any committed key can spend alone, so a tree is 1-of-n over its keys";
- "PDAs may not register, so a PDA stays under the program that derives it";
- the post-Q-day spend is "about 1.8 KB for FN-DSA-R3-512, 3.9 KB for ML-DSA-44 and 8.1 KB for SLH-DSA-128s",
  above today's legacy limit.

Pull request #28, merged on December 11, 2026, added **imported keys** (post-quantum keys generated elsewhere,
"for example in an HSM") and a **passphrase lock** for "a wallet whose client cannot read its ed25519 seed
(hardware wallet, MPC, remote signer)" [6]. Version 1.0 of this paper said that HSM and MPC keys cannot use the
registry. **That is no longer true, and we withdraw it.** The registry protocol does not use the Ed25519 PoKoS
proof [11]; the Foundation separately asks developers to "plan to support backup key registration and
Ed25519-PoKoS proofs" [1].

### 1.3 What this project offers, and when another design is better

**Inference.** Against that baseline, three properties remain distinctive:

1. **Active now, without a halt.** Every action of this wallet is authorized by a hash-based signature that an
   ordinary program verifies today. The registry protects a key only after a coordinated halt, a snapshot
   restore whose slot is "a decision made at the halt", and a validator patch that is "not this repository" [5].
2. **One assumption: SHA-256.** Security reduces to second-preimage resistance of SHA-256 truncated to 128 bits
   (or 192 bits at $n = 24$). The registry can also hold a hash-only key (SLH-DSA-SHA2-128s), but its
   post-quantum spend part alone is about 8.1 KB [5]; **Inference:** with the rest of a transaction that leaves
   little or no room even under the proposed 8,192-byte v1 limit [19]. Our hash-only authorization fits a
   995-byte legacy transaction.
3. **Authority governance.** Upgrade, mint and treasury authorities need thresholds, time locks and auditable
   hand-offs, not only key replacement. Registry roots are 1-of-n per wallet and PDAs cannot register [5]. Our
   wallet PDA holds loader-v3 authorities directly (Section 9), acts as a member of a Squads v4 multisig, and can
   require a Squads vault as co-signer, which gives M-of-N post-quantum control with a time lock [R14].

Where others are better:

- **Coverage.** Once deployed, the registry protects every Ed25519 account in place, including fee payers, with
  no per-action cost and no change of address. This wallet protects only what is moved into it.
- **Stateless schemes.** ML-DSA and Falcon have no one-time-key state to manage. Squads reports Falcon-512
  signing on mainnet and plans "a broader production rollout in early Q1 2027" [12][4].
- **Standards.** Our WOTS+ construction is not FIPS 205 or SP 800-208 conformant (Section 5.8). LMS/HSS, which
  is, is studied in Section 10.3 but not integrated.

### 1.4 Contributions of release v0.4.0

1. A stateful hash-based authorization program with on-chain one-time-key safety: bitmask, **revocation** of
   leaked leaves, **mandatory bounded expiry**, and **two-phase rotation with proof of possession** (Section 6).
2. Composition with Squads v4: PQ wallets as members (M-of-N thresholds, time locks) and a Squads vault as hybrid
   guardian, measured against the real immutable program [R14].
3. A category 3 parameter set ($n = 24$) with measured size and cost [R11].
4. Transaction formats: legacy, v0 with lookup tables and v1 in the SDK and relayer, with the v1 encoder checked
   byte for byte against Rust `solana-message` [R12].
5. An HSS/LMS (RFC 8554, SHA-256/192) verifier prototype with on-chain cost measurements and an HSM
   feasibility study [R13].
6. Deterministic benchmarks, property and model tests, fuzzing, mutation and proof-of-concept checks, and CI that
   regenerates every committed measurement (Section 14).
7. Self-governance on Devnet: the program's own upgrade authority is a PQ + Guardian wallet of the program, and a
   self-upgrade through `Execute` has landed on chain (Section 9.3).

### 1.5 Non-claims

We do **not** claim: FIPS 205, RFC 8391 or SP 800-208 conformance; protection of transaction fee-payer keys;
production readiness; or third-party audit assurance.

---

## 2. Background and platform constraints

### 2.1 Transaction size

Legacy and v0 transactions are limited to 1,232 bytes. SIMD-0385 defines a v1 format with a 4,096-byte limit and
no address lookup tables; its feature gate was read as active on mainnet (slot 447,120,000) and Devnet (slot
492,480,000) [7][R4]. SIMD-0742, merged as a Draft on November 30, 2026, proposes 8,192 bytes [19].

SIMD-0385 also states that in v1 "if bit 2 is not set, the requested compute-unit-limit is 0" and that an unset
loaded-accounts data size is "treated ... as reserving 1 page of loaded account data, or 32KiB" [7]. We confirmed
both effects in LiteSVM: a v1 transaction without them fails with `MaxLoadedAccountsDataSizeExceeded` or "exceeded
CUs meter" [R1]. The SDK therefore always sets both (Section 7.3).

### 2.2 Cryptographic syscalls

| Primitive | Status (read December 15, 2026) | Source |
|---|---|---|
| `sol_sha256` | Available | runtime |
| Falcon verification syscall | SIMD-0461, closed without merging on 2026-06-17 | [8][R4] |
| `sol_keccak_p1600` | SIMD-0579 file status *Idea*, no feature gate; listed by the Foundation as a **Q1 2027** milestone that "reduces the cost of post-quantum signatures by half" | [13][1] |

SIMD-0579 prices one Keccak-p[1600] permutation at 130 CU (24 rounds) or 70 CU (12 rounds), against about 12k or
6k CU in BPF [13]. Section 13.2 discusses what this changes.

### 2.3 Hash-based signatures

Winternitz one-time signatures sign one message per key. XMSS [21] and LMS [16] place $2^h$ one-time keys under a
Merkle tree and must never reuse one, which SP 800-208 treats as a first-class requirement [18]. SLH-DSA removes
the state at a large size cost: 7,856 bytes for SLH-DSA-SHA2-128s [17], against 672 bytes for this scheme's
signature, path and randomizer.

---

## 3. Notation and parameter sets

$a \Vert b$ is concatenation, $\mathrm{Trunc}_n(x)$ the first $n$ bytes of $x$, $\mathrm{le}_k$ and
$\mathrm{be}_k$ little- and big-endian encodings, $H$ = SHA-256 [23].

| Symbol | n = 16 (default) | n = 24 (`n24` build) | Definition |
|---|---:|---:|---|
| $n$ | 16 | 24 | bytes per hash value |
| $w$ | 16 | 16 | Winternitz parameter |
| $\ell_1$ | 32 | 48 | message digits, $8n/4$ |
| $\ell_2$ | 3 | 3 | checksum digits (max checksum 480 / 720 < $16^3$) |
| $h$ | 6 | 6 | tree height, $L = 64$ leaves |
| $\lvert\sigma\rvert$ | 560 B | 1,224 B | $(\ell_1+\ell_2)\,n$ |
| $\lvert\pi\rvert$ | 96 B | 144 B | $h\,n$ |
| auth header | 684 B | 1,020 B | leaf 4 + expiry 8 + $R$ ($n$) + $\sigma$ + $\pi$ |
| state account | 128 B | 160 B | Section 6.2 |
| NIST category | 1 | 3 | [25] |

Every value is a constant in `crates/pq-xmss` and checked by `parameters_are_consistent` under both features [R2].

**The $n = 24$ set.** The program is format agnostic: it verifies instruction data and never sees the transaction
format. The $n = 24$ set is a separate build (a separate program id) because the state layout and the PDA seeds
change: a 48-byte wallet id is passed as two 24-byte seeds, since a seed is at most 32 bytes. Its transactions
need v1 only because of their size: a SOL transfer is 1,727 bytes [R11]. Each chain step hashes 64 bytes, two
SHA-256 blocks instead of one, which is part of the 1.52 times higher cost (**Derived**: 64,095 / 42,180) [R1][R11].

---

## 4. Cryptographic construction

The construction is unchanged from protocol v2, so v2 signatures and trees remain valid under v3.

### 4.1 Tweakable hash, addresses and keys

Every hash is $T(\mathsf{seed}, \mathsf{ADRS}, M) = \mathrm{Trunc}_n(H(\mathsf{seed}\Vert\mathsf{ADRS}\Vert M))$
with a per-tree seed

$$
\mathsf{seed}_e = \mathrm{Trunc}_n\bigl(H(\text{"SOLANA-PQ-WALLET/v2/tweak"} \Vert \mathsf{program\_id} \Vert \mathsf{PK.seed}_0 \Vert \mathsf{PK.seed}_e \Vert \mathrm{le}_4(e))\bigr)
$$

and a 16-byte address $\mathsf{ADRS} = \text{type} \Vert \text{chain} \Vert \text{step} \Vert \text{height} \Vert
\mathrm{be}_4(e) \Vert \mathrm{be}_4(\text{leaf}) \Vert \mathrm{be}_4(\text{index})$ with types `WOTS_HASH`,
`WOTS_PK`, `TREE` and `WOTS_PRF`. At $n = 16$ a chain step hashes $16 + 16 + 16 = 48$ bytes, one SHA-256 block.
Keys derive from a 32-byte master seed $m$: $\mathsf{SK.seed}_e = H(\text{".../sk-seed"} \Vert m \Vert
\mathrm{le}_4(e))$, $\mathsf{PK.seed}_e = \mathrm{Trunc}_n(H(\text{".../pub-seed"} \Vert m \Vert \mathrm{le}_4(e)))$,
chain secrets $T(\mathsf{seed}_e, \mathsf{ADRS}(\texttt{WOTS\_PRF}, i, e, j), \mathsf{SK.seed}_e)$ [R2].

### 4.2 WOTS+ and the Merkle tree

Leaf $j$ compresses the 35 (or 51) chain ends; nodes hash two children under a `TREE` address; the root is
$\rho_e$. A digest is split into base-16 digits followed by the checksum $c = \sum (15 - d_i)$ in three digits.
Signing advances chain $i$ by $d_i$ steps; verification advances by $15 - d_i$, compresses, folds the 6-node path
and compares with $\rho_e$ in constant time [R2].

### 4.3 Randomized, wallet-bound intent digest

$$
\delta = \mathrm{Trunc}_n\Bigl(H\bigl(\text{"SOLANA-PQ-WALLET-v2"} \Vert R \Vert \mathsf{program\_id} \Vert \mathsf{state} \Vert \mathsf{wallet} \Vert \mathrm{le}_4(e) \Vert \mathrm{le}_4(j) \Vert \mathrm{le}_8(\mathrm{expiry}) \Vert \text{tag} \Vert \text{body}\bigr)\Bigr)
$$

with a deterministic randomizer $R = \mathrm{Trunc}_n(H(\text{".../msg-rand"} \Vert \mathsf{SK.seed}_e \Vert
\mathrm{le}_4(j) \Vert \text{message}))$ sent in the instruction. The signed bodies:

| Action (tag) | Signed body |
|---|---|
| `TransferSol` (1) | `destination ‖ lamports` |
| `TransferToken` (2) | `token_program ‖ source ‖ mint ‖ destination ‖ amount ‖ decimals [‖ n ‖ flags] ‖ hook keys` |
| `Execute` (3) | `target ‖ n ‖ (pubkey_i ‖ flags_i)* ‖ data_len ‖ data` |
| `RotateRoot` (4), stage | `new_root ‖ new_pub_seed` |
| `SetGuardian` (5) | `new_guardian` |
| `RevokeLeaves` (6) | `mask` (u64) |
| `ConfirmRotation` (7) | `current_root ‖ current_pub_seed`, signed by the **staged** tree under epoch $e+1$ |
| `GuardianEscape` (8) | `current_guardian` |

Without transfer-hook accounts the `TransferToken` body is byte-identical to protocol v2. The Solana blockhash is
not signed, so an intent can be produced offline and submitted later by any relayer, bounded by its expiry.

### 4.4 Verification algorithm (on chain, protocol v3)

```text
authorize(tag, auth = (j, expiry, R, σ, π), body, tree ∈ {current, pending}):
  1  require j < 64 and (j != 63 or tag == RotateRoot)                       InvalidLeafIndex / ReservedLeaf
  2  if expiry == 0: require tag ∈ {RotateRoot, ConfirmRotation, RevokeLeaves}  ExpiryRequired
     else: require slot <= expiry <= slot + 1,512,000                        SignatureExpired / ExpiryTooFar
  3  require state owned by program, writable, 128 B, disc 0x50, version ∈ {2, 3}
                                                     InvalidStateAccount / UnsupportedStateVersion
  4  if tree == current: require bit j of spent == 0                         LeafAlreadySpent
  5  if guardian set and tag != GuardianEscape: require guardian signed      GuardianSignatureMissing
                                                and clear any escape timer
  6  δ := digest(...); require verify(root(tree), seed(tree), j, δ, σ, π)   InvalidSignature
  7  if tree == current: spent |= 1 << j ;  actions += 1 ; version := 3      (before any CPI)
```

The pure rules of steps 1, 2 and 4 live in `programs/pq-wallet/src/policy.rs`, which property tests and fuzz
targets call directly [R3][R15].

---

## 5. Security analysis

### 5.1 Assumptions

- **A1 (hash).** $T$ under a fixed $(\mathsf{seed}, \mathsf{ADRS})$ behaves as an independent random function to
  $n$-byte outputs for preimage and second-preimage search, the assumption under SLH-DSA [17].
- **A2 (runtime).** The runtime enforces ownership, PDA signing, transaction signatures and the clock.
- **A3 (state).** No leaf signs two different digests. The program enforces this for landed transactions and,
  since v3, can be told to burn any leaf whose signature leaked (Section 6.4).

### 5.2 Forgery bounds

| Attack | Classical work (n = 16) | Quantum (Grover) | n = 24 |
|---|---|---|---|
| Sign a new digest under an unused leaf | $\approx 2^{128}$ | $\approx 2^{64}$ | $2^{192}$ / $2^{96}$ |
| Second preimage of a signed digest, $R$ fixed | $\approx 2^{128}$ | $\approx 2^{64}$ | $2^{192}$ / $2^{96}$ |
| Forge a Merkle node | $\approx 2^{128}$ | $\approx 2^{64}$ | $2^{192}$ / $2^{96}$ |
| Digest collision by the action composer without $R$ | $\approx 2^{64}$ | n/a | closed by $R$ |
| **Forgery after one leaf signs two digests** | median $2^{29.05}$; 1st-99th percentile $2^{14.2}$ to $2^{44.6}$ | n/a | |

**Derivation of the last row** [R16]. After signatures on digests $d$ and $d'$ the forger knows chain $i$ from
$a_i = \min(d_i, d'_i)$ upward for all 35 chains and can sign any digest $m$ with $m_i \ge a_i$ everywhere,
checksum digits included. The verifier accepts any randomizer, so the forger grinds $R$ at one hash per try. The
success probability per try is computed exactly by dynamic programming over the checksum and checked against
direct sampling. Over 20,000 random digest pairs the expected work has median $2^{29.05}$, mean of the exponent
27.85, and quartiles $2^{20.0}$ and $2^{34.3}$. Version 1.0 quoted "$2^{20}$ to $2^{26}$" without a derivation; that
range is roughly the lower quartile, and an independent estimate near $2^{29}$ is confirmed. One leaked second
signature is therefore practically exploitable, which is why A3 is enforced on chain in v3.

### 5.3 Multi-target resistance and the randomizer

Each $(\mathsf{seed}_e, \mathsf{ADRS})$ names a distinct function across chain positions, leaves, trees, wallets
and deployments, so preimage searches do not amortize across targets, the argument used for $n = 16$ in
SLH-DSA-128 [17][21]. Without $R$, whoever composes an `Execute` could search offline for two colliding bodies in
$\approx 2^{64}$ work; with $R$ unpredictable before signing, the attack becomes a second-preimage search.

### 5.4 Replay, binding and expiry

Replay of a landed action fails at step 4; replay across wallets, deployments or trees fails at step 6, because
the digest and the tweak seed differ. Since v3 every non-rotation intent carries an expiry at most 1,512,000 slots
(7 days at 400 ms) ahead, so a signed intent that never landed cannot stay valid indefinitely (SR-10). Rotation
and revocation may use expiry 0 because they are deterministic and only reduce what the keys can do.

### 5.5 What hybrid mode is worth after a quantum break

**Inference.** The Ed25519 guardian adds a second, independent assumption *before* a CRQC exists: an attacker
then needs both a hash-based forgery (or a client bug that reuses a leaf, Section 5.2) and the guardian's key. After
a CRQC can recover Ed25519 keys, the guardian contributes nothing to safety against that attacker, and the wallet
is exactly as strong as its PQ signature. It does not become weaker: an attacker holding only the recovered
guardian key can neither move funds nor start or cancel a guardian escape, because both need the PQ signature
(Section 8.2). The recommended path is to replace an Ed25519 guardian by a post-quantum one before that point: a
Squads vault whose members are PQ wallets, or Squads' own lattice signers [12], both of which this program accepts
as guardian (Section 8.3).

### 5.6 Front-running `Initialize`

`Initialize` takes no PQ signature, but the wallet id is the first root, so a front-runner can only create the
identical state; a zero root is refused in v3; a pre-funded state address is topped up instead of failing [R3].

### 5.7 Proof of possession at rotation

Version 1.0 installed a new root on the old tree's signature alone, so a client bug could rotate to a tree nobody
can sign under and freeze the wallet (SR-11). In v3, `RotateRoot` only *stages* the tree; `ConfirmRotation` must be
signed by a leaf of the staged tree under epoch $e+1$ over the replaced root. Until then the current tree keeps
working, and a spare leaf can restage. The mutation that authenticates `ConfirmRotation` with the current tree is
caught by the tests [R15].

### 5.8 Comparison with NIST SP 800-208 and conformance

| | SP 800-208 LMS/HSS, XMSS [18] | This scheme |
|---|---|---|
| Hash outputs | $n = 24$ or 32 (SHA-256/192, SHA-256, SHAKE256 variants) | $n = 16$ (or 24) |
| Key generation and signing | "shall only be validated for use within hardware cryptographic modules", FIPS 140 Level 3 or higher, no export of private keys (§8.1) | software, from a 32-byte seed |
| State | the module increments and persists the leaf index before releasing a signature (§8.1) | bitmask on chain; client reserves leaves; on-chain revocation |
| Validation | CAVP/CMVP | none |

The construction follows the WOTS+ and Merkle structure of SLH-DSA and RFC 8391's tweakable hashing, but it is not
byte-compatible with either and uses $n = 16$, below SP 800-208's minimum. Rust and TypeScript implementations agree
bit for bit through committed vectors [R2]. The standard-conformant path is Section 10.3.

---

## 6. On-chain architecture (protocol v3)

### 6.1 Accounts

```mermaid
flowchart LR
  subgraph Client["Client: SDK in web, extension, mobile, CLI"]
    Seed["32-byte master seed"] -->|"PRF per epoch e"| Tree["64 WOTS+ keys<br/>Merkle tree, h = 6"]
    Tree -->|"R, sign leaf j"| Auth["684-byte auth header"]
  end
  FeePayer["Fee payer (no authority)"]
  subgraph Chain["Solana"]
    Prog["pq-wallet program"]
    State["State PDA, 128 B"]
    Pending["Pending PDA, 40 B<br/>(between stage and confirm)"]
    Wallet["Wallet PDA (persistent address)"]
    Targets["System, SPL Token, Token-2022,<br/>loader-v3, Squads v4, any program"]
  end
  Auth --> Tx["legacy / v0 / v1 transaction"]
  FeePayer --> Tx
  Tx --> Prog
  Prog --> State
  Prog --> Pending
  Prog -->|"invoke_signed"| Targets
  Wallet -. "signer / authority / Squads member" .-> Targets
```

All PDAs are seeded with $\mathsf{vault\_id} = \rho_0 \Vert \mathsf{PK.seed}_0$: state (`pq-state`, program-owned),
wallet (`pq-wallet`, system-owned, the user's address) and pending (`pq-pending`, program-owned, only while a
rotation is staged).

### 6.2 State layout and version dispatch (SR-26)

| Offset | Size | Field |
|---:|---:|---|
| 0 | 1 | discriminator `0x50` |
| 1 | 1 | version (3; a 2 is read and relabeled on the first action) |
| 2-3 | 2 | state and wallet bumps |
| 4 | 4 | epoch |
| 8 | 8 | spent bitmask |
| 16 | 8 | actions |
| 24 | 32 | vault id |
| 56 | 16 | root |
| 72 | 16 | public seed |
| 88 | 32 | guardian (zero = PQ only) |
| 120 | 8 | `escape_after` slot (zero = none); reserved and zero in v2 |

The v3 layout is byte-compatible with v2, so the in-place upgrade from the v0.3.1 build keeps every Devnet wallet
usable, unlike the v1 → v2 upgrade (SR-26). Protocol v1 and unknown versions are refused with
`UnsupportedStateVersion` rather than misread [R3]. A later layout change must add an account, as the pending
rotation does, because Pinocchio 0.12 exposes no safe account-resize call.

### 6.3 Instruction set

| Tag | Instruction | Expiry 0 allowed | Ix data (B) | Legacy tx (B) | Mean CU [R1] |
|---:|---|---|---:|---:|---:|
| 0 | `Initialize { root, pub_seed }` | n/a | 33 | 269 | 7,539 |
| 1 | `TransferSol` | no | 693 | 995 | 42,180 |
| 2 | `TransferToken` (`TransferChecked`, SPL Token and Token-2022, up to 8 hook accounts) | no | 694 (698 with 3 hooks) | 1,062 (1,165) | 41,142 (52,407) |
| 3 | `Execute` (≤ 16 inner accounts) | no | 702 (system transfer) | 1,005 | 42,193 |
| 4 | `RotateRoot` (stage) | yes | 717 | 1,019 | 43,524 |
| 5 | `SetGuardian` | no | 717 | 1,018 | 41,576 |
| 6 | `RevokeLeaves { mask }` | yes | 693 | 896 | 41,223 |
| 7 | `ConfirmRotation` | yes | 685 | 954 | 42,778 |
| 8 | `GuardianEscape` | no | 685 | 888 | 41,947 (start), 39,037 (complete) |

Errors 16-24 are new in v3 (`ExpiryRequired`, `ExpiryTooFar`, `InvalidRevocation`, `InvalidPendingRotation`,
`InvalidRotation`, `NoGuardian`, `EscapeNotReady`, `UnsupportedStateVersion`, `TooManyHookAccounts`). Every key
management transition emits a `sol_log_data` event for monitoring (SR-47) [R3].

### 6.4 One-time-key lifecycle

```mermaid
stateDiagram-v2
  [*] --> Free
  Free --> Reserved: SDK reserves leaf j (lock or compare-and-set)
  Reserved --> Spent: transaction lands, bit j set before any CPI
  Reserved --> Exposed: signature public, transaction failed or dropped
  Exposed --> Spent: RevokeLeaves burns j on chain (v3)
  Exposed --> [*]: expiry passes (v3: at most 7 days)
  Spent --> [*]: ConfirmRotation starts tree e+1
```

Program invariants, each checked by property tests over the exact functions the program runs [R15]: (I1) within a
tree a bit only goes from 0 to 1; (I2) a set bit never authorizes again; (I3) leaf 63 is spent only by
`RotateRoot` and can never be revoked, so every tree keeps a path to a successor; (I4) `ConfirmRotation` is the
only reset and leaves exactly the confirming leaf set; (I5) non-rotation actions carry a bounded expiry. A
stateful test drives random sequences of transfers, revocations, stages, confirmations and replays through the
real program and compares the bitmask, epoch and pending account with a model after every step [R15].

The SDK keeps leaves 61 and 62 free as rotation fallbacks, so regular actions per tree are 60 in v3 (leaf 0 of
every tree after the first confirms the rotation).

---

## 7. Runtime mechanics and transaction formats

### 7.1 Byte accounting of the 995-byte SOL transfer

| Component | Bytes |
|---|---:|
| Signature count + fee-payer signature | 1 + 64 |
| Header | 3 |
| Account keys (fee payer, state, wallet, destination, System, program) | 1 + 192 |
| Blockhash | 32 |
| Instruction header and 4 account indices | 3 + 4 |
| Data length + data ($1 + 684 + 8$) | 2 + 693 |
| **Total** | **995** |

This reproduces the measured value exactly (**Derived** from [R1]).

### 7.2 Formats

| Format | Limit | Lookup tables | Built by | Used for |
|---|---:|---|---|---|
| legacy | 1,232 B | no | web3.js | default; every n = 16 action |
| v0 | 1,232 B | yes | web3.js `MessageV0` | many-account `Execute` (DeFi routes) |
| v1 | 4,096 B | no | `src/tx-format.ts`, from SIMD-0385 | n = 24, 16-account `Execute`, atomic rotation, Squads proposals |

The same SOL transfer is 1,007 bytes in v1 (12 bytes of config values and headers more than legacy) at the same
cost [R1]. A rotation's two steps fit one v1 transaction (1,723 B, 90,200 CU), so v1 clients rotate atomically.
A 16-account `Execute` needs v1 (1,493 B) [R1].

### 7.3 v1 configuration

Every v1 transaction built by the SDK sets a compute-unit limit (default 400,000) and a loaded-accounts data
limit (default 256 KiB; the integration tests use 4 MiB because Token-2022 is large). The v1 encoder reproduces
the messages of Rust `solana-message` 4.6 byte for byte, and LiteSVM executes the vector [R12].

---

## 8. Hybrid mode, guardian escape and Squads guardians

### 8.1 Hybrid mode

`SetGuardian` stores an account that must sign every PQ-authorized instruction (except `GuardianEscape`). Enabling
or changing it requires the PQ signature, the current guardian and the new guardian (proof of possession).
Guardian = fee payer costs 1 byte (996 B); a separate guardian costs 97 bytes (1,092 B) [R1].

### 8.2 Timelocked escape from a lost guardian (gap 10)

A lost guardian used to freeze a hybrid wallet. `GuardianEscape`, signed by the PQ key alone, starts a timer of
1,512,000 slots (about 7 days); a second call after it removes the guardian. Any action co-signed by the guardian
in between, including `SetGuardian`, cancels the timer. An attacker with only the PQ key must therefore stay
undetected for 7 days while the guardian is reachable; an attacker with only the guardian key can neither start
nor cancel an escape [R3][R15].

### 8.3 A Squads vault as guardian

The guardian may be any signer, including a program PDA. In LiteSVM, a 2-of-2 Ed25519 Squads v4 multisig's vault
was set as guardian through `vault_transaction_execute`; afterwards a PQ transfer needed both the PQ signature and
the Squads approval, and a forged PQ signature with Squads approval failed [R14]. The Squads-executed PQ transfer
costs 70,540 CU in a 584-byte v1 transaction (the PQ signature travels in the stored Squads transaction).

---

## 9. Authority governance and thresholds

### 9.1 Loader-v3 authority held by the wallet

A program's upgrade authority can be the wallet PDA; upgrades and hand-offs are loader-v3 instructions wrapped in
`Execute`, signed byte for byte. Before signing an upgrade the SDK requires the buffer's authority to be the wallet
and its SHA-256 to match the expected ELF (SR-05), in the Apache-2.0 core (`loader-v3.ts`). A PQ-signed upgrade
costs 46,154 CU mean in 1,135 bytes [R1].

### 9.2 M-of-N post-quantum thresholds and time locks through Squads (gaps 2, 10)

Squads v4 checks a member as a `Signer` and does not distinguish wallets from PDAs (`proposal_vote.rs`, read via
[14]). In LiteSVM, three PQ wallet PDAs formed a 2-of-3 Squads multisig with a one-hour time lock whose vault held a
program's upgrade authority. Every Squads call was a PQ-signed `Execute` [R14]:

| Step | CU | Bytes (v1) |
|---|---:|---:|
| `multisig_create_v2` (3 PQ members) | 21,078 | 532 |
| PQ `Execute` → `vault_transaction_create` (upgrade) | 76,894 | 1,367 |
| PQ `Execute` → `proposal_create` | 50,450 | 1,092 |
| PQ `Execute` → `proposal_approve` | 49,462 | 1,048 |
| PQ `Execute` → `vault_transaction_execute` → loader-v3 `Upgrade` | 71,308 | 1,321 |

One approval was refused (`InvalidProposalStatus`), two approvals inside the time lock were refused
(`TimeLockNotReleased`), and after one hour the upgrade landed. The Squads v4 mainnet program has no upgrade
authority (read on chain) [R14]. **Inference:** we do not implement thresholds in the wallet program, because
Squads v4 is audited and immutable, and an in-program threshold would add state, signatures (684 B each) and
unaudited code to the trust anchor.

### 9.3 Governance of this program (SR-06)

Since December 15, 2026, 22:25 UTC, the Devnet program's upgrade authority is no longer an Ed25519 key. It is
`E4tpG1EZotPCcgyz4wPtjRBwG5iexi9TZaLsDcMmHQoj`, a PQ wallet PDA of the program itself (state
`Dj5jrYTVxXXiMV9gj2hTKQGpFCYgruyHTk8M7rsuD5dS`) in hybrid mode, with the former deployer key
`EHdhi7STMCx9yirKrfGYWnoh2938ki8gbbVWdGh4NYrB` as guardian. The order was `Initialize`, `SetGuardian`, then the
deployer's loader-v3 `SetAuthority` (`3tTUu9ftLs4bCRqAioMrrgUeymhChoFBMFDqNozt4hTCeFXFZEkHjmLAgTRBNenrDJuyxcVVtPXbKacosR5W7W3y`),
so the PDA never held the authority without the guardian [R5].

An upgrade now needs a Merkle-Winternitz signature and the guardian's co-signature. On chain, an upgrade signed
by the former Ed25519 authority failed (`IncorrectAuthority`), and so did a valid PQ signature without the
guardian (`GuardianSignatureMissing`). A PQ + guardian `Execute` of loader-v3 `Upgrade` then redeployed the identical
ELF (40,194 CU, 1,104 B); the hash is still `c6f4c2d5…`. A wallet governing the program that verifies its
signatures had not been tested before, so the whole sequence first ran on a throwaway copy of the same ELF. That run
also showed that `ExtendProgram` stays permissionless after the hand-off and that PQ + guardian can hand the
authority back to an Ed25519 key, the emergency path if a future build must be rolled back by hand. The copy was
closed afterwards [R5].

What this does and does not give. A stolen Ed25519 key, or a CRQC that recovers it, can no longer change the
program, because the PQ signature is required. One maintainer still holds both factors, and there is no time lock.
`docs/GOVERNANCE.md` [R17] keeps the next step: a 2-of-3 Squads multisig of PQ wallets with a 24-hour time lock,
scripted in `self-governance-devnet.ts`, then a freeze after review and bake-in. It also states the circular
dependency (the members sign through the program they govern) and its mitigations. The build is verifiable: `scripts/verify-build.sh`
rebuilds any tag from a clean archive with the pinned toolchain; v0.3.1 rebuilds to the hash Devnet serves, and CI
rebuilds the release on a clean runner [R17].

---

## 10. Key custody: where the seed lives, and HSMs

### 10.1 Where the seed lives today

All one-time keys of all trees derive from one 32-byte master seed. Whoever reads it controls the wallet.

| Client | Storage of the master seed | Source |
|---|---|---|
| Browser extension | encrypted with AES-256-GCM under PBKDF2-HMAC-SHA256 (600,000 iterations) from the user's password; decrypted copy held in session storage until the browser closes (SR-12, open) | `apps/extension/src/crypto-store.ts` |
| Mobile (Expo) | platform secure storage, `WHEN_UNLOCKED_THIS_DEVICE_ONLY` | `apps/mobile/App.tsx` |
| Web Playground | plaintext `localStorage` (Devnet demo only, SR-19) | `apps/web/src/components/Playground.tsx` |
| SDK | supplied by the integrator | `packages/sdk/src/wallet.ts` |

The leaf record must follow the seed: restoring a seed on a second device without the record is the scenario of
SR-01. Since v3 the on-chain revocation and the history scan bound that risk, and a `compareAndSet` store makes
reservation safe across hosts (SR-16).

### 10.2 Why no HSM signs this scheme

No HSM implements this nonstandard WOTS+. SP 800-208 requires stateful hash-based key generation and signing in a
FIPS 140 Level 3 module that never exports private keys and persists the leaf index before releasing a signature
[18]. Thales reports LMS and HSS in Luna T-Series HSMs from firmware 7.13.0 (June 2023) [20]; we did not verify
which parameter sets it supports.

### 10.3 Feasibility of HSM-held LMS/HSS keys (gap 8)

We implemented an allocation-free HSS/LMS verifier (RFC 8554 [16] with the SHA-256/192 sets of RFC 9858 [15]),
checked against the four SHA-256 vectors of both RFCs; its reference signer regenerates two published signatures
byte for byte from their seeds. On-chain cost in LiteSVM [R13]:

| Parameter set | Signature (B) | Mean CU | Format |
|---|---:|---:|---|
| HSS L=1, LMS_SHA256_M24_H10 / LMOTS_SHA256_N24_W4 | 1,504 | 72,522 | v1 |
| HSS L=1, M24_H20 / N24_W4 (RFC 9858 A.4) | 1,744 | 83,032 | v1 |
| HSS L=1, M24_H10 / N24_W8 | 904 | 516,177 | legacy size, raised CU limit |
| HSS L=2, M24_H10 both levels, W4 | 3,052 | 147,966 | v1 |
| HSS L=2, M32_H10 W4 over H5 W8 (RFC 8554 TC2) | 3,860 | does not fit v1 | |

**Inference.** HSM custody is feasible on v1 transactions at about 1.7 times the cost of today's action (W = 4).
An integration would store an HSS public key and the last accepted leaf index $q$, require a strictly increasing
$q$ (matching the HSM's monotone counter), and keep the same intent digest. It is designed in
`docs/LMS_HSS_FEASIBILITY.md` but not implemented, and no HSM was exercised.

---

## 11. Fee payment and the relayer

Solana requires an Ed25519 fee payer, which remains quantum-exposed without protocol changes [9]; SIMD-0759,
"Typed Transaction Signers", proposed by Blueshift and Anza, would allow post-quantum fee payment and is an open
pull request [4][R4]. Here the fee payer has no authority over the wallet. The Devnet relayer (`/api/relay`)
sponsors fees under a policy (BSL), now for legacy, v0 (lookup tables resolved on chain, at most two) and v1
transactions, holding the v1 config mask to the same caps as Compute Budget instructions (compute-unit limit
≤ 400,000, priority fee ≤ 400 lamports). Budgets (per IP, per wallet, global, sponsored rent) are reserved
atomically before simulation and released if it fails; with a Redis REST store they are shared across serverless
instances, and `GET /api/relay` reports whether they are (SR-09) [R8].

---

## 12. Empirical evaluation

### 12.1 Methodology

LiteSVM 0.18.4 (Agave 4.3 SVM) runs the SBPFv3 builds. WOTS+ cost depends on the digest, so each action is sampled
over many leaves. Every key, mint, buffer and destination is seeded and the clock is pinned, so a rerun against the
same ELF gives byte-identical results; each file records the ELF's SHA-256, and CI regenerates and compares them
[R1][R11]. (The v0.3.1 benchmark used random destinations, so its means were one random draw: a rerun of the same
ELF moved the SOL-transfer mean from 42,728 to 41,089 CU.)

### 12.2 n = 16 (304 samples) [R1]

| Action | Format | Samples | CU min | CU mean | CU max | Tx (B) |
|---|---|---:|---:|---:|---:|---:|
| `Initialize` | legacy | 10 | 4,539 | 7,539 | 13,539 | 269 |
| SOL transfer | legacy | 62 | 34,414 | **42,180** | 50,398 | **995** |
| SOL transfer | v1 | 30 | 32,432 | 42,604 | 52,383 | 1,007 |
| SPL transfer | legacy | 30 | 38,739 | 41,142 | 48,731 | 1,062 |
| Token-2022 transfer with hook | legacy | 10 | 46,423 | 52,407 | 60,398 | 1,165 |
| `Execute` (system transfer) | legacy | 30 | 36,868 | 42,193 | 50,846 | 1,005 |
| `RotateRoot` (stage) | legacy | 10 | 36,534 | 43,524 | 48,514 | 1,019 |
| `ConfirmRotation` | legacy | 10 | 37,181 | 42,778 | 51,151 | 954 |
| Stage + confirm, one transaction | v1 | 10 | 80,210 | 90,200 | 98,190 | 1,723 |
| `RevokeLeaves` | legacy | 9 | 33,460 | 41,223 | 47,430 | 896 |
| Hybrid transfer, guardian = fee payer | legacy | 30 | 36,487 | 41,623 | 46,490 | 996 |
| Hybrid transfer, separate guardian | legacy | 30 | 34,499 | 41,558 | 48,486 | 1,092 |
| `SetGuardian` | legacy | 2 | 41,533 | 41,576 | 41,619 | 1,018 |
| `GuardianEscape` start / complete | legacy | 10 / 10 | 35,768 / 33,640 | 41,947 / 39,037 | 47,738 / 45,635 | 888 |
| `Execute` + loader-v3 `Upgrade` | legacy | 10 | 39,761 | **46,154** | 51,747 | **1,135** |
| `Execute` + loader-v3 `SetAuthority` | legacy | 1 | 43,231 | 43,231 | 43,231 | 1,031 |

### 12.3 n = 24, v1 only (264 samples) [R11]

| Action | CU mean | Tx (B) |
|---|---:|---:|
| SOL transfer | 64,095 | 1,727 |
| SPL transfer | 66,028 | 1,794 |
| `Execute` (system transfer) | 63,787 | 1,737 |
| `RotateRoot` / `ConfirmRotation` | 69,762 / 62,661 | 1,767 / 1,686 |
| Stage + confirm, one transaction | 134,790 | 3,179 |
| Hybrid transfer, separate guardian | 64,559 | 1,824 |
| `Execute` + loader-v3 `Upgrade` | 64,751 | 1,867 |

### 12.4 Composition and HSS/LMS

See Sections 9.2 [R14] and 10.3 [R13].

### 12.5 Devnet evidence (protocol v3 build)

On December 15, 2026 the Devnet program was upgraded in place to the build measured here: `ExtendProgram` by
12,216 bytes (`5zrcKeDE…`), then `Upgrade` (`qTdn47EH…`). The on-chain ProgramData hashes to `c6f4c2d5…`
[R10]. Wallets created under protocol v2 keep working (Section 6.2). `npm run e2e:devnet` and
`npm run governance:devnet` then recorded 40 transactions, and `npm run pq-governance:devnet` 17 more for the
program's self-governance (Section 9.3) [R5]:

| Lifecycle | Transactions | Rejected attacks |
|---|---:|---:|
| Program upgrade (extend + upgrade) | 2 | 0 |
| Core wallet (funding, initialize, transfers, SPL, CPI, two-phase rotation) | 14 | 2 |
| Protocol v3 (leak, revocation, replay of the revoked leak, v1 transfer) | 4 | 1 |
| Hybrid Ed25519 + XMSS | 5 | 1 |
| Gas relayer (`/api/relay`, local instance with the Devnet relayer key) | 4 | 0 |
| Program governance (PQ upgrade authority of a demo program) | 13 | 2 |
| Self-governance rehearsal (copy of the same ELF, closed afterwards) | 11 | 2 |
| Self-governance of `PqV5…` (PQ + Guardian hand-off, self-upgrade) | 6 | 2 |
| **Total** | **59** | **10** |

The protocol v3 section contains one deliberate failure besides the attacks: a transfer for more than the wallet
holds, which publishes leaf 2's signature without landing. `RevokeLeaves` then burned leaf 2 (896 B, 45,289 CU),
and resubmitting the leaked signature failed with `LeafAlreadySpent`. A PQ transfer sent as a v1 transaction
landed in 1,007 bytes (42,401 CU), the same size as in LiteSVM.

| Action | Devnet | LiteSVM [R1] |
|---|---|---|
| PQ SOL transfer (7 runs, legacy) | 34,411-48,391 CU, 995 B | 34,414-50,398 CU, 995 B |
| `RotateRoot` stage / `ConfirmRotation` | 42,524 / 41,176 CU; 1,019 / 954 B | 36,534-48,514 / 37,181-51,151 CU; 1,019 / 954 B |
| `RevokeLeaves` | 45,289 CU, 896 B | 33,460-47,430 CU, 896 B |
| v1 SOL transfer | 42,401 CU, 1,007 B | 32,432-52,383 CU, 1,007 B |
| Hybrid transfer, separate guardian | 46,475 CU, 1,092 B | 34,499-48,486 CU, 1,092 B |
| PQ program upgrade (hybrid) | 51,871 CU, 1,136 B | 39,761-51,747 CU (non-hybrid), 1,135 B |

Sizes match exactly where the transaction shape matches. CU values come from different digests, so they are
compared as ranges; the Devnet minimum transfer cost (34,411) lies 3 CU below the LiteSVM sample minimum, and the
hybrid upgrade (51,871) lies 124 CU above the non-hybrid LiteSVM maximum, as expected from different samples and
the guardian check. Heavier CPI targets cost more: SPL Memo through `Execute` reached 80,309 CU, and an SPL
transfer that also creates the recipient's token account reached 1,168 B, 64 B under the legacy limit [R5].
Not exercised on Devnet: Squads composition, guardian escape (its 7-day delay), transfer hooks and the $n = 24$
build; those rest on LiteSVM evidence.

---

## 13. Ecosystem positioning

### 13.1 Comparison (sources read December 15, 2026)

| | **Solana PQ Wallet v0.4.0** | PQ Key Registry [5][6] | Squads / Altitude [12][4][14] | Blueshift Vector [R4] | Blueshift `solana-falcon512` [R4] | Anza Quantumglow [9] |
|---|---|---|---|---|---|---|
| Purpose | PQ smart wallet + authority governance | pre-commit PQ keys for every Ed25519 wallet | PQ signers for multisig smart accounts | PDA accounts with offline signing, per-scheme verifiers | Falcon-512 verifier crate | PQ consensus |
| Family | hash-based (WOTS+/Merkle, SHA-256) | ML-DSA, FN-DSA-R3, SLH-DSA (key set chosen by the wallet) | Falcon-512 on mainnet; ML-DSA being added; target "lattice-based and hash-based" | Winternitz, XMSS (Keccak), ML-DSA-44 | lattice | hash-based "Ax" |
| When it protects | now | after a halt, snapshot restore and validator patch | now (per account) | now | n/a | 2027 target |
| Spend / auth size | 672 B (n = 16), 1,392 B (n = 24) | 1.8 KB (FN-DSA) to 8.1 KB (SLH-DSA) | not published in sources read | Winternitz 849 B, XMSS 1,037 B | 666 B sig + 897 B key | n/a |
| Cost | 42,180 CU (complete transfer) | none per action (runtime check) | not published | Winternitz 36.2k, XMSS 37.8k CU (verify + advance); ML-DSA-44 ~264k CU | 174,931 CU (SHAKE256), 132,742 (TurboSHAKE) | n/a |
| Thresholds / time locks | via Squads v4 (shown) | 1-of-n per wallet | native multisig | no | no | n/a |
| PDAs / program authorities | wallet PDA holds them | "PDAs may not register" | vault PDAs | PDA accounts | n/a | n/a |
| Status | LiteSVM; Devnet runs protocol v2 | demo, no program id, unaudited | Falcon on mainnet; broader rollout "early Q1 2027" | (per PR #13) | not audited | proposal |

**Comparability caveat.** Vector and Falcon figures cover verification only; ours cover a complete action
(verification, state update and CPI).

### 13.2 If SIMD-0579 lands

SIMD-0579 replaces a BPF Keccak-p[1600] permutation of about 12,000 CU by a 130-CU syscall [13], and the Foundation
expects it to halve the cost of post-quantum signatures [1]. Our cost does not change: we already use a
syscall-backed hash. **Inference** (a projection from the Foundation's "by half", not a measurement): Falcon-512
verification would fall from 174,931 to roughly 87,000 CU, and ML-DSA-44 from about 264,000 to roughly 132,000 CU.
Against our complete 42,180-CU transfer the ratio would fall from 4.1× to about 2.1× for Falcon and from 6.3× to
about 3.1× for ML-DSA-44. Compute cost would then be a minor argument; the case for this design rests on the
SHA-256-only assumption, on being active without a halt, and on governance.

### 13.3 Complementarity

**Inference.** A wallet can register its Ed25519 key in the registry and keep high-value authorities in a PQ
wallet or a Squads multisig of PQ wallets. A Squads multisig can mix members of different families (a PQ wallet,
a Falcon signer), so a break of one family does not open it. The registry remains the only mechanism that protects
fee payers and ordinary accounts in place.

---

## 14. Assurance

### 14.1 Structured review and v0.4.0 status

A Solana Audit Skill review examined commit `921c1ad` [R7] (not a third-party audit). Its five Medium findings
were fixed in v0.3.1; v0.4.0 adds executable proofs: `scripts/poc-check.mjs` reverts each fix and requires the
exploit-replaying test to fail, and all are killed, as is the SR-09 mutant [R15]. Re-rated and closed in this
release (details in `docs/SECURITY_REVIEW.md`, v0.4.0 addendum):

| ID | v0.3.1 rating | Re-rated | v0.4.0 |
|---|---|---|---|
| SR-10 expiry 0 never expires | Low 3 | Medium 5: a leaked intent could land at any later time | fixed on chain |
| SR-11 rotation without proof of possession | Low 3 | Medium 6: total loss of access on a client bug | fixed on chain |
| SR-56 (new) failed transactions leave landable signatures | n/a | Medium 6 | fixed: `RevokeLeaves` + bounded expiry |
| SR-14 rotation without a lock | Low 3 | Medium 5: leaf reuse leads to a $\sim 2^{29}$ forgery | fixed in SDK |
| SR-16 reservation not atomic across hosts | Low 3 | Medium 6: same consequence | fixed with `compareAndSet`; bounded by revocation |
| SR-09 relayer counters per instance | Low 4 | Low 4 | fixed |
| SR-21, SR-24, SR-26, SR-45, SR-47, SR-50 | Low / Info | unchanged | fixed |
| SR-06 single Ed25519 program authority | Low 4 (acknowledged) | Medium 6 on Devnet; Critical on mainnet | mitigated on Devnet: PQ + Guardian authority, self-upgrade proven; no time lock yet (Section 9.3) |

### 14.2 Tests and checks

| Check | Count / result | Artifact |
|---|---|---|
| Rust: crypto unit tests (both $n$), LMS RFC vectors, policy unit and property tests, LiteSVM integration and model tests | 67 distinct tests, all passing | `cargo test` (CI) |
| TypeScript: SDK and web | 70 + 36 = 106, all passing | `npm test` (CI) |
| Property tests of the policy | 6 properties × 4,096 cases | `programs/pq-wallet/tests/policy_props.rs` |
| Stateful model test against the program | 64 random sequences in CI | `tests/integration/tests/bitmask_model.rs` |
| Fuzzing (parsers + policy; verify differential) | 43.5 M and 464 k executions, no finding | [R15] `docs/assurance/fuzz.txt` |
| Program mutation check | 6 of 6 mutants killed | [R15] `docs/assurance/mutants.txt` |
| SDK / relayer PoC check | 6 of 6 killed | [R15] `docs/assurance/pocs.txt` |
| Cross-language vectors | WOTS+ (Rust ↔ TS), v1 messages, Squads instructions | [R2][R12][R14] |
| CI | build, reproducible hash, clippy, all suites, regenerated artifacts, fuzz, mutation, audits | `.github/workflows/ci.yml` |

---

## 15. Threat model, trade-offs and limitations

### 15.1 Adversaries

| Adversary | Outcome |
|---|---|
| Quantum (Shor) | No Ed25519 key controls funds in PQ-only mode; hybrid guardian then adds nothing (5.5); fee payers are drainable |
| Quantum (Grover) | about $2^{64}$ sequential queries at $n = 16$, $2^{96}$ at $n = 24$ |
| Malicious relayer or RPC | cannot change signed bytes; can censor or delay; fake replies rejected for every format (SR-02) |
| Malicious dApp | collisions defeated by $R$; hostile CPIs are a client-side review, not a program guarantee |
| Leaked signature (failed transaction) | landable only until revoked or expired (≤ 7 days) |
| Compromised guardian | cannot move funds; cannot start or cancel an escape |
| Lost guardian | escape after 7 days with the PQ key |

### 15.2 Limitations

- **Stateful keys.** Leaf safety still depends on the client reserving leaves before signing. The program now
  enforces bounded expiry and lets any device revoke leaked leaves, but a client that signs two digests on one
  leaf before either reaches the chain is not protected.
- **Category.** $n = 16$ is category 1; category 3 needs the separate $n = 24$ build and v1 transactions.
- **Fee payers** remain Ed25519 until SIMD-0759 or similar lands.
- **Single action per transaction** (684-byte header) in legacy; v1 fits two.
- **`Execute` is a general CPI**: hostile-instruction protection is client-side.
- **Program authority** on Devnet is a PQ + Guardian wallet (SR-06 mitigated), but one maintainer holds both
  factors and there is no time lock or threshold yet.
- **Squads dependence** for thresholds: Squads v4 is audited and immutable, but its members' PQ property comes from
  this program, which governs itself through the same members (Section 9.3).
- **Assurance**: Devnet only; no third-party audit. Squads composition, guardian escape, transfer hooks and $n = 24$
  have LiteSVM evidence only.

---

## 16. Open-core architecture

| Layer | License |
|---|---|
| `crates/pq-xmss`, `crates/lms-verify`, `programs/*`, SDK core (wallet, client, formats, relay client, loader-v3, swap checks, Squads builders), extension, mobile, hub UI | Apache-2.0 |
| relayer route and policy, metering, `governance.ts` and `swap-fee.ts` workflows, paymaster, enterprise scanner | BSL 1.1, Change Date 2030-12-16 |

Every check that protects the wallet owner before something is signed is defined in an Apache-2.0 file;
`test/license-boundary.test.ts` reads `LICENSE-BSL` and fails otherwise (gap 5). Key rotation (both steps) is
never billed by the metering layer.

---

## 17. Roadmap, open items and audit scope

### 17.1 Roadmap

| Item | Status | Tracking |
|---|---|---|
| Deploy protocol v3 to Devnet and regenerate Devnet evidence | **done** 2026-12-15 (Section 12.5) | `docs/DEVNET.md` |
| Program self-governance by a PQ + Guardian wallet of the program | **done** 2026-12-15 (Section 9.3) | `docs/DEVNET.md` |
| Threshold and time lock (2-of-3 PQ Squads, 24 h), then freeze | scripted; next step | `docs/GOVERNANCE.md` |
| Independent PQ path for program governance (non-circular member, e.g. Squads lattice signer) | deferred: no lattice signer program to test against | roadmap |
| LMS/HSS authorization with an on-chain monotone $q$ (HSM custody) | designed and measured; not integrated | `docs/LMS_HSS_FEASIBILITY.md` |
| SDK and clients for $n = 24$ (TypeScript signer) | deferred: Rust signer and program exist; no deployment | roadmap |
| `solana-verify` registry submission | deferred: needs a Docker image with platform-tools v1.58 (not verified to exist) | `scripts/verify-build.sh` meanwhile |
| Native in-program thresholds | not planned (Squads composition) | Section 9.2 |
| Registry bridge (register the PQ wallet's owner keys) | research | |
| Formal verification of I1-I5 | planned; property tests today | |
| Third-party audit | optional, client- or grant-funded | 17.2 |

### 17.2 What a third-party audit should cover

1. `programs/pq-wallet`: `authorize` ordering, the pending-account lifecycle (creation from the wallet PDA,
   pre-funded addresses, close and refund), `ConfirmRotation` binding, revocation mask rules, escape timer and its
   cancellation, `TransferToken` hook forwarding and privilege handling, `Execute` CPI construction, version
   dispatch.
2. `crates/pq-xmss`: WOTS+ checksum and chain bounds, tweak and ADRS uniqueness, constant-time comparison, $n = 24$.
3. SDK: leaf reservation (lock and compare-and-set), history scan, rotation resume paths, v1 encoder and decoder,
   relay reply verification, Squads builders, loader-v3 buffer checks.
4. Relayer: format decoding, v0 lookup-table resolution, v1 config caps, atomic budgets.
5. Squads composition assumptions, the self-governance circularity, and the freeze procedure.
6. `crates/lms-verify` if HSS authorization is integrated.

### 17.3 Devnet commands awaiting approval

The program upgrade, the evidence runs and the PQ + Guardian hand-off of this program's upgrade authority were
approved and executed on 2026-12-15. The Squads threshold and time lock (`docs/GOVERNANCE.md`) and the freeze
still await approval.

---

## 18. Reproducibility

```bash
bash scripts/build-program.sh            # all SBF programs; prints SHA-256 of each
bash scripts/test-program.sh             # Rust suites; regenerates docs/benchmarks.json
cargo +1.97.1 test -p pq-wallet-tests --release --features n24 --test benchmarks   # docs/benchmarks-n24.json
node scripts/fetch-squads-fixture.mjs    # Squads v4 ELF for squads.rs (read-only mainnet RPC)
npm ci && npm run build:sdk && npm test && npm run typecheck
bash scripts/fuzz.sh 120 ; bash scripts/mutation-check.sh ; node scripts/poc-check.mjs
python3 scripts/forgery-after-reuse.py 20000 20261215
scripts/verify-build.sh v0.4.0 c6f4c2d5758b89e3cc2c6417985ad4ca27be08d34f055d4270047ea4a2688af5
```

---

## References

Access date for every external source: December 15, 2026.

### Repository artifacts

- **[R1]** `docs/benchmarks.json`: deterministic LiteSVM benchmarks, n = 16, ELF `c6f4c2d5…`.
- **[R2]** `crates/pq-xmss`: parameters, construction, unit tests; `packages/sdk/test/vectors.json`.
- **[R3]** `programs/pq-wallet/src`: handlers, `policy.rs`, state, errors.
- **[R4]** `docs/REFERENCES.md`: notes on SIMD-0385, SIMD-0461, SIMD-0759, Blueshift Vector and Falcon-512, PoKoS,
  Quantumglow.
- **[R5]** `docs/DEVNET.md`, `docs/devnet-evidence.json`, `docs/governance-evidence.json`, `docs/pq-governance-evidence.json`: Devnet evidence of the
  protocol v3 build (2026-12-15).
- **[R7]** `docs/SECURITY_REVIEW.md`, with the v0.4.0 addendum.
- **[R10]** `docs/deployment.json`: program id, ELF size and SHA-256, extend and upgrade transactions; check with
  `scripts/onchain-program-hash.mjs`.
- **[R8]** `apps/web/src/app/api/relay/route.ts`, `apps/web/src/lib/relay-policy.ts`, `rate-store.ts`.
- **[R11]** `docs/benchmarks-n24.json`: n = 24, ELF `d64caf24…`.
- **[R12]** `packages/sdk/src/tx-format.ts`, `packages/sdk/test/tx-v1-vectors.json`, `tests/integration/tests/tx_v1_vectors.rs`.
- **[R13]** `docs/LMS_HSS_FEASIBILITY.md`, `docs/lms-benchmarks.json`, `crates/lms-verify`.
- **[R14]** `tests/integration/tests/squads.rs`, `docs/squads-benchmarks.json`, `scripts/fetch-squads-fixture.mjs`.
- **[R15]** `programs/pq-wallet/tests/policy_props.rs`, `tests/integration/tests/{protocol_v3,bitmask_model,transfer_hook}.rs`,
  `fuzz/`, `docs/assurance/{fuzz,mutants,pocs}.txt`.
- **[R16]** `scripts/forgery-after-reuse.py`, `docs/assurance/forgery-after-reuse.json`.
- **[R17]** `docs/GOVERNANCE.md`, `scripts/verify-build.sh`, `packages/sdk/scripts/self-governance-devnet.ts`,
  `packages/sdk/scripts/pq-governance-devnet.ts`.

### Solana Foundation, Anza and ecosystem (primary sources)

1. Solana Foundation, "Solana Is Going Post-Quantum: Lands on Mainnet by March 2027", published 2026-12-03.
   <https://solana.com/news/solana-is-going-post-quantum>. Read from its source,
   `solana-foundation/solana-com/apps/media/content/posts/solana-is-going-post-quantum.mdx` (the web page
   rate-limits automated reads).
2. *(withdrawn: news report, replaced by [1])*
3. *(withdrawn: news report, replaced by [1], [5])*
4. Solana Foundation, "Post-Quantum Update: December 14", published 2026-12-14.
   <https://solana.com/news/post-quantum-update-december-14>, read from
   `solana-com/apps/media/content/posts/post-quantum-update-december-14.mdx`.
5. `solana-program/pq-key-registry`, README and `docs/PROTOCOL.md` at commit `0bf08a2` (2026-12-15).
   <https://github.com/solana-program/pq-key-registry>
6. `solana-program/pq-key-registry` pull request #28, "Support imported keys, passphrase locks and offline
   signing", merged 2026-12-11T23:58:05Z. <https://github.com/solana-program/pq-key-registry/pull/28>
7. *SIMD-0385: Transaction V1 Format*, including "Transaction Config" defaults.
   <https://github.com/solana-foundation/solana-improvement-documents/blob/main/proposals/0385-transaction-v1.md>
8. *SIMD-0461* pull request, closed without merging 2026-06-17.
   <https://github.com/solana-foundation/solana-improvement-documents/pull/461>
9. Anza, "Quantumglow: Will Solana's performance survive quantum computing?", 2026-07-30.
   <https://www.anza.xyz/blog/quantumglow-will-solana%E2%80%99s-performance-survive-quantum-computing> (notes in [R4]).
10. Anza, "Securing Solana against a powerful quantum adversary", 2026-04-27, linked from [9] (notes in [R4]).
11. Anza, Ed25519 PoKoS. <https://github.com/solana-program/ed25519-pokos-program> (notes in [R4]).
12. Altitude (Squads), "Introducing the Altitude Asset Defense Framework", updated 2026-12-07.
    <https://altitude.xyz/blog/asset-defense-framework>
13. *SIMD-0579: Keccak-p[1600] Syscall* (status Idea).
    <https://github.com/solana-foundation/solana-improvement-documents/blob/main/proposals/0579-keccak-p1600-syscall.md>
14. Squads Protocol v4, README and `programs/squads_multisig_program/src/instructions/proposal_vote.rs`,
    `vault_transaction_execute.rs`, IDL. <https://github.com/Squads-Protocol/v4>

### Standards and cryptography

15. S. Fluhrer, Q. Dang, *RFC 9858: Additional Parameter Sets for HSS/LMS Hash-Based Signatures*, October 2025,
    with errata 8749 (verified) and 8896 (reported). <https://www.rfc-editor.org/rfc/rfc9858>
16. D. McGrew, M. Curcio, S. Fluhrer, *RFC 8554: Leighton-Micali Hash-Based Signatures*, April 2019.
    <https://www.rfc-editor.org/rfc/rfc8554>
17. NIST, *FIPS 205: SLH-DSA*, August 2024. <https://doi.org/10.6028/NIST.FIPS.205>
18. NIST, *SP 800-208: Recommendation for Stateful Hash-Based Signature Schemes*, October 2020, §8.1-8.2.
    <https://doi.org/10.6028/NIST.SP.800-208>
19. *SIMD-0742: Increase TxV1 Size Limit to 8192 Bytes* (status Draft, merged 2026-11-30).
    <https://github.com/solana-foundation/solana-improvement-documents/blob/main/proposals/0742-increase-txv1-size-limit.md>
20. Thales TCT, "Quantum-Resistant Code Signing Secured by Hardware Security Modules", white paper, January 2024.
    <https://www.thalestct.com/wp-content/uploads/2024/01/quantum-resistant-code-signing-wp-1-18-24.pdf>
21. A. Hülsing et al., *RFC 8391: XMSS*, May 2018. <https://www.rfc-editor.org/rfc/rfc8391>
22. A. Hülsing, "W-OTS+", AFRICACRYPT 2013. <https://eprint.iacr.org/2017/965>
23. NIST, *FIPS 180-4: Secure Hash Standard*. <https://doi.org/10.6028/NIST.FIPS.180-4>
24. P. W. Shor, SIAM J. Comput. 26(5), 1997. <https://arxiv.org/abs/quant-ph/9508027>
25. NIST, PQC call for proposals, security categories, 2016.
    <https://csrc.nist.gov/CSRC/media/Projects/Post-Quantum-Cryptography/documents/call-for-proposals-final-dec-2016.pdf>

Version 1.0 cited news reports and an IACR ePrint that was not read (it returned HTTP 403); they are no longer
relied on.

---

## Appendix A: claim provenance

| Claim | Value | Source |
|---|---|---|
| Program ELF (n = 16 / 24) | 46,800 B `c6f4c2d5…` / 47,656 B `d64caf24…` | [R1] `programSha256`, [R11] |
| Devnet program build | protocol v3, `c6f4c2d5…` (since 21:44 UTC; before: v0.3.1 `54c04daa…`) | [R10]; `scripts/onchain-program-hash.mjs` |
| Devnet upgrade authority | PQ + Guardian wallet `E4tpG1EZ…`, guardian `EHdhi7ST…`, hand-off `3tTUu9ft…`, self-upgrade `3mCpiXEY…` | [R5] `docs/pq-governance-evidence.json` |
| Parameters, sizes (560 / 96 / 684; 1,224 / 144 / 1,020) | as stated | [R2] `parameters_are_consistent` |
| State 128 B v2-compatible; pending 40 B | as stated | [R3] `state.rs` |
| Instruction sizes and mean CU (Section 6.3, 12.2) | as stated | [R1] |
| n = 24 sizes and CU (12.3) | as stated | [R11] |
| 1.52× n = 24 / n = 16 transfer cost | 64,095 / 42,180 | **Derived** [R1][R11] |
| Benchmark samples | 304 + 264 = 568 | [R1][R11] `totalSamples` |
| v0.3.1 benchmark drift | 42,728 → 41,089 CU | commit `27d7c9d` message (rerun of the unchanged ELF) |
| Expiry horizon, escape delay | 1,512,000 slots each | [R3] `policy.rs` |
| Forgery after reuse | median 2^29.05; p1 2^14.17; p99 2^44.61 | [R16] |
| v1 defaults (CU limit 0, data 32 KiB) | as stated | [7]; LiteSVM confirmation in [R1] harness |
| v1 SOL transfer 1,007 B; atomic rotation 1,723 B; 16-account Execute 1,493 B | as stated | [R1]; `protocol_v3.rs` output |
| Squads steps (9.2), guardian (8.3) | as stated | [R14] |
| Squads v4 immutable | `upgradeAuthority: null` | [R14] fetch metadata |
| LMS/HSS costs | as stated | [R13] |
| Registry facts (halt, demo, 1-of-n, PDAs, spend sizes) | quoted | [5] |
| HSM / MPC support in registry | merged 2026-12-11 | [6] |
| SIMD-0579 Q1 2027 milestone, "by half" | quoted | [1] |
| SIMD-0579 130 / 70 CU, BPF 12k / 6k | as stated | [13] |
| Falcon 174,931 / 132,742 CU; Vector 849 B / 36.2k, 1,037 B / 37.8k, ML-DSA-44 ~264k | as stated | [R4] |
| Post-SIMD-0579 projections (87k, 132k; 2.1×, 3.1×) | **Inference** | [1] and the figures above |
| Squads Falcon on mainnet, rollout "early Q1 2027" | quoted | [12], [4] |
| SP 800-208 §8.1 requirements | quoted | [18] |
| Thales Luna 7.13.0 LMS/HSS | quoted | [20] |
| Seed storage per client | as stated | source files in Section 10.1 |
| Test counts | 67 Rust, 70 SDK, 36 web | CI; runs of 2026-12-15 |
| Fuzz executions | 43,467,297 / 464,541 | [R15] `fuzz.txt` |
| Mutants / PoCs killed | 6 / 6, 6 / 6 | [R15] |
| Devnet transactions (v3 build) | 42, 6 rejected attacks | [R5] (40 recorded steps) + [R10] (extend, upgrade) |
| Devnet CU and sizes (12.5) | as stated | [R5] |

## Appendix B: changes from version 1.0

- **Withdrawn:** "HSM and MPC keys cannot use the PQ Key Registry" (false since [6]); "the registry's proof of
  eligibility is PoKoS" (not in [5]); SIMD-0579 as only "Idea" without the Foundation's Q1 2027 milestone; the
  unsupported "$2^{20}$ to $2^{26}$" forgery range; "n = 24 needs v1 in the program build"; news-site references
  and the unread ePrint.
- **Corrected:** benchmark figures now deterministic and from the v3 build; the Squads row of the comparison.
- **Added:** protocol v3 (revocation, expiry rules, two-phase rotation, guardian escape, transfer hooks, version
  dispatch, events), Squads composition, n = 24, transaction formats, HSS/LMS study, custody section, hybrid
  value after a break, SP 800-208 comparison, derivations and assurance artifacts.

**Version 2.1 (same day).** Records the PQ + Guardian hand-off of the Devnet program's upgrade authority, its
rehearsal and the on-chain self-upgrade (Sections 9.3, 12.5, 17), and moves the release to `v0.4.0`. Nothing
measured in 2.0 changed.

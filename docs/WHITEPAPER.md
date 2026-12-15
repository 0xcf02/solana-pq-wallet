# Solana PQ Wallet: Hash-Based Post-Quantum Custody and Program Governance in a 1,232-Byte Transaction

**Technical and Architectural Whitepaper**

| | |
|---|---|
| Document version | 1.0, December 15, 2026 |
| Software release | `v0.3.1` (protocol v2), repository [`0xcf02/solana-pq-wallet`](https://github.com/0xcf02/solana-pq-wallet) |
| On-chain program | [`PqV5rUyp4YAwKAwkoezzbZJaM5N4kZ1AkKyB9pW9Hsp`](https://explorer.solana.com/address/PqV5rUyp4YAwKAwkoezzbZJaM5N4kZ1AkKyB9pW9Hsp?cluster=devnet) (Devnet), Pinocchio 0.12, SBPFv3, 34,584-byte ELF, SHA-256 `54c04daa117769a9e4d3a292a91079333ac83661f06e825dc6a6d51f10ca3bf1` |
| Licensing | Open core: Apache-2.0 (cryptographic core, program, SDK core, clients) and Business Source License 1.1 (paymaster, metering, governance and enterprise-onboarding modules) |
| Assurance status | **Experimental. Devnet only. Not audited by a third-party security firm.** Assurance comes from a structured Solana Audit Skill review ([`docs/SECURITY_REVIEW.md`](SECURITY_REVIEW.md)), 114 automated tests and 36 public Devnet transactions |

> **Reading guide.** Every figure in this paper is taken from an artifact committed to this repository, cited
> inline as `[R#]` (see [References](#references)), or from a primary external source cited as `[#]`. Statements
> that are our own conclusions rather than measurements are marked **Inference**. Appendix A maps each
> quantitative claim to its source file.

---

## Abstract

Every Solana account address is an Ed25519 public key. A cryptographically relevant quantum computer running
Shor's algorithm [24] would recover the private key behind any address from the address alone, and addresses
are public by construction. The Solana Foundation has set March 31, 2027 as the target for post-quantum
protection of user assets on mainnet [1][2]. The planned protocol-native path, a PQ Key Registry backed by a
proof of knowledge of the Ed25519 seed (PoKoS) [11], covers keys that are derived from a seed. It does not cover
the keys with the largest blast radius: `BPFLoaderUpgradeable` upgrade authorities, mint authorities and treasury
signers held in HSMs, MPC stacks or raw keypair files.

Solana PQ Wallet is a persistent smart wallet whose every outgoing action is authorized by a stateful hash-based
signature: WOTS+ one-time keys under a height-6 Merkle tree, with the security parameter of SLH-DSA-128
($n = 16$ bytes, $w = 16$). The program verifies signatures on chain with the native `sol_sha256` syscall. It
records spent one-time keys in a 64-bit on-chain bitmask and signs cross-program invocations (CPIs) as a
program-derived address (PDA) whose address never changes across key rotations. The authorization payload is
656 bytes (560-byte signature plus 96-byte authentication path) inside a 684-byte header. Every measured action
fits a legacy 1,232-byte transaction: 995 B for a SOL transfer, 1,062 B for an SPL transfer, 1,135 B for a
program upgrade. Measured mean cost in LiteSVM is 39,935 to 43,567 compute units (CU) across all PQ-authorized actions, and
41,813 to 43,567 CU for the three headline actions.
Thirty-six Devnet transactions, five of them rejected attacks, show the wallet and program-governance lifecycles
working end to end. An optional hybrid mode additionally requires a classical Ed25519 co-signature, so an
attacker must break both a hash function and the classical scheme.

We state the construction formally, give exact byte and hash-count models, report empirical results, compare the
design with Blueshift Vector, Blueshift's Falcon-512 verifier, Anza PoKoS, Anza Quantumglow and Squads' lattice
signers, and disclose the limitations: NIST category 1 only, stateful key management, fee-payer exposure and a
Devnet-only assurance level.

---

## Contents

1. [Introduction](#1-introduction)
2. [Background and platform constraints](#2-background-and-platform-constraints)
3. [Notation and parameters](#3-notation-and-parameters)
4. [Cryptographic construction](#4-cryptographic-construction)
5. [Security analysis](#5-security-analysis)
6. [On-chain architecture](#6-on-chain-architecture)
7. [Runtime execution mechanics](#7-runtime-execution-mechanics)
8. [Hybrid mode](#8-hybrid-mode)
9. [Post-quantum program governance](#9-post-quantum-program-governance)
10. [Fee payment and the relayer](#10-fee-payment-and-the-relayer)
11. [Empirical evaluation](#11-empirical-evaluation)
12. [Ecosystem positioning](#12-ecosystem-positioning)
13. [Assurance](#13-assurance)
14. [Threat model, trade-offs and limitations](#14-threat-model-trade-offs-and-limitations)
15. [Product architecture and open-core model](#15-product-architecture-and-open-core-model)
16. [Roadmap](#16-roadmap)
17. [Reproducibility](#17-reproducibility)
18. [References](#references)
19. [Appendix A: claim provenance](#appendix-a-claim-provenance)

---

## 1. Introduction

### 1.1 The exposure

A Solana address is the 32-byte encoding of an Ed25519 public key. Ed25519's security rests on the hardness of
the elliptic-curve discrete logarithm problem, which Shor's algorithm [24] solves in polynomial time on a
sufficiently large fault-tolerant quantum computer. Unlike hash-committed address schemes, Solana exposes the
public key the moment an address exists, so an adversary can record keys today and attack them later.

Anza puts the probability that a cryptographically relevant quantum computer (CRQC) breaks 256-bit ECDLP within
five years at **3-5%** [9][10]. It cites Google's 2026 estimate of fewer than 1,200-1,450 logical qubits and fewer
than 500,000 physical qubits [10]. A low-probability, catastrophic and irreversible event that can only be defended
against in advance is a standard case for early migration.

### 1.2 The institutional gap

The Solana Foundation's December 3, 2026 roadmap targets post-quantum protection for user assets on mainnet by
**March 31, 2027** and post-quantum consensus by the end of 2027 [1][2]. Secondary reports describe a native
**PQ Key Registry** that links an existing Ed25519 key to backup post-quantum keys without moving the address
[2][3]. Its proof of eligibility is Anza's Ed25519 PoKoS: a STARK proof that the prover knows the 32-byte seed
$s$ with $\mathsf{pk} = \mathrm{clamp}(\mathrm{SHA\text{-}512}(s)[0..32]) \cdot B$ [11].

That statement holds only for keys derived from a seed known to the holder. Three classes of high-value keys do
not satisfy it:

1. keys generated inside **HSMs** that never expose an RFC 8032 seed;
2. **MPC** keys, where no party holds a seed;
3. keys whose seed is lost or was never recorded (bare keypair files, legacy tooling).

These classes include most `BPFLoaderUpgradeable` upgrade authorities, mint and freeze authorities, DAO executors
and treasury signers. A key of this kind cannot rely on the registry. It needs custody that is post-quantum
secure now and that can hold, exercise and hand over an authority under governance.

### 1.3 Contributions

1. **A concrete stateful hash-based authorization scheme for the SVM.** WOTS+ with an XMSS-style Merkle tree,
   RFC 8391 / FIPS 205-style tweakable hashing with per-tree seeds and 16-byte addresses, and an SLH-DSA-style
   message randomizer. Every measured action fits in a legacy 1,232-byte transaction (Sections 3-4).
2. **On-chain stateful-key enforcement.** A `u64` spent-leaf bitmask set before any CPI, a program-reserved
   rotation leaf, and root rotation behind a persistent PDA address (Section 6).
3. **Post-quantum program governance.** The wallet PDA holds a program's loader-v3 upgrade authority and
   exercises it only through PQ-signed `Execute`, with an optional Ed25519 guardian. The full lifecycle is shown
   on Devnet, including two rejected attacks (Section 9).
4. **Empirical evidence.** LiteSVM benchmarks over 215 samples and 36 Devnet transactions (Section 11).
5. **An open-core product architecture** that keeps the trust anchor (verifier and program) under Apache-2.0
   (Section 15).

### 1.4 Non-claims

We do **not** claim: FIPS 205 or RFC 8391 byte compatibility (Section 5.7); security beyond NIST category 1;
protection of transaction fee-payer keys (Section 14.4); production readiness; or third-party audit assurance.

---

## 2. Background and platform constraints

### 2.1 Transaction size

Legacy and v0 Solana transactions are limited to **1,232 bytes** [R1]. SIMD-0385 defines a v1 transaction
format with a **4,096-byte** limit. Its feature gate `txv1aq4pp281K9um3tnPgkfX8UqtFT6wcVW3hNezGLL` was read as
active at mainnet-beta slot **447,120,000** (epoch 1035) and at Devnet slot **492,480,000** (epoch 1140) on
December 15, 2026 [5][R4]. v1 transactions do not support address lookup tables [5]. Wallets, RPC providers and
relayers handle 1,232-byte legacy transactions universally, and Solana PQ Wallet's program, SDK and relayer
build legacy transactions only. That universality is a deliberate design target (Section 14.2).

### 2.2 Cryptographic syscalls

| Primitive | Status on Solana (December 15, 2026) | Source |
|---|---|---|
| `sol_sha256` | Available (native syscall) | runtime |
| Falcon verification syscall / precompile | **SIMD-0461**, closed without merging on 2026-06-17 | [6][R4] |
| `sol_keccak_p1600` (Keccak-p[1600], 130 CU at 24 rounds, 70 CU at 12 rounds) | **SIMD-0579**, status *Idea*, no feature gate | [7][R4] |

Without a Falcon or Keccak syscall, lattice verifiers must run SHAKE in BPF. Blueshift's Falcon-512 verifier costs
**174,931 CU** with SHAKE256 and **132,742 CU** with nonstandard TurboSHAKE256 [12][R4]. SHA-256, the hash under
SLH-DSA-SHA2 [17], is the only standardized post-quantum-relevant primitive that the runtime exposes natively
today.

### 2.3 Hash-based signatures

Hash-based signatures rely only on the preimage and second-preimage resistance of a hash function, and they are
the most conservative post-quantum family. Winternitz one-time signatures (WOTS, and WOTS+ [22]) sign one
message per key. XMSS [19] and LMS combine $2^h$ one-time keys under a Merkle tree and must track which keys have
been used (they are *stateful*), which NIST SP 800-208 [20] treats as a first-class operational requirement.
SLH-DSA [17] removes the state at a large size cost: 7,856 bytes for an SLH-DSA-SHA2-128s signature, against 672
bytes for this scheme's signature, path and randomizer. A blockchain is a natural place to hold the state: the
spent-key set is public, consensus orders it, and the verifying program enforces it.

---

## 3. Notation and parameters

$a \Vert b$ is concatenation. $\mathrm{Trunc}_n(x)$ is the first $n$ bytes of $x$. $\mathrm{le}_k(v)$ and
$\mathrm{be}_k(v)$ are the $k$-byte little- and big-endian encodings of the integer $v$. $H$ is SHA-256 [21].

| Symbol | Value | Definition |
|---|---|---|
| $n$ | 16 bytes | security parameter; every hash output is truncated to $n$ bytes |
| $w$ | 16 | Winternitz parameter, $\log_2 w = 4$ bits per digit |
| $\ell_1$ | 32 | message digits, $\ell_1 = \lceil 8n / \log_2 w \rceil$ |
| $\ell_2$ | 3 | checksum digits, $\ell_2 = \lfloor \log_2(\ell_1 (w-1)) / \log_2 w \rfloor + 1 = \lfloor \log_2 480 / 4 \rfloor + 1$ |
| $\ell$ | 35 | chains per one-time key, $\ell = \ell_1 + \ell_2$ |
| $h$ | 6 | Merkle tree height |
| $L$ | 64 | one-time keys per tree, $L = 2^h$ |
| $\lvert\sigma\rvert$ | 560 B | WOTS+ signature, $\ell \cdot n$ |
| $\lvert\pi\rvert$ | 96 B | authentication path, $h \cdot n$ |
| $\lvert R\rvert$ | 16 B | message randomizer, $n$ |
| ADRS | 16 B | hash address (Section 4.2) |

Every parameter is a constant in `crates/pq-xmss/src/lib.rs` and is checked by the unit test
`parameters_are_consistent` [R2]. The PQ authorization payload is $\lvert\sigma\rvert + \lvert\pi\rvert = 656$
bytes. On the wire it travels in a 684-byte header:

$$
\mathsf{auth} = \mathrm{le}_4(\text{leaf}) \Vert \mathrm{le}_8(\mathrm{expiry}) \Vert R \Vert \sigma \Vert \pi,
\qquad 4 + 8 + 16 + 560 + 96 = 684 \text{ bytes.}
$$

**Why $n = 16$.** With $w = 16$, signature size is $(\ell_1 + \ell_2) \cdot n$ with $\ell_1 = 2n$ and
$\ell_2 = 3$ for every $n$ below:

| $n$ | NIST category | $\lvert\sigma\rvert$ | $\lvert\sigma\rvert + \lvert\pi\rvert + \lvert R\rvert$ | Derived SOL-transfer size (legacy format) |
|---:|---|---:|---:|---:|
| 16 | 1 | 560 | 672 | **995 B** (measured) |
| 20 | between 1 and 3 | 860 | 1,000 | ≈ 1,323 B > 1,232 |
| 24 | 3 | 1,224 | 1,392 | ≈ 1,715 B > 1,232 |
| 32 | 5 | 2,144 | 2,368 | ≈ 2,691 B (needs v1, 4,096 B) |

The last column is **derived**: the measured 995-byte transaction with $\sigma$, $\pi$ and $R$ scaled to $n$.
$n = 16$ is the largest parameter set for which a SOL transfer, and also an SPL transfer with its eight accounts,
fits the legacy limit.

**Why $h = 6$.** 64 leaves fill exactly one `u64` bitmask word, so replay protection is a single 8-byte field.
The path costs 6 hashes. Capacity per address is unbounded because `RotateRoot` chains trees behind the same PDA.

---

## 4. Cryptographic construction

### 4.1 Tweakable hash

Every hash call is a tweakable hash in the style of RFC 8391 [19] and FIPS 205 [17]:

$$
T(\mathsf{seed}, \mathsf{ADRS}, M) = \mathrm{Trunc}_{16}\bigl(H(\mathsf{seed} \Vert \mathsf{ADRS} \Vert M)\bigr).
$$

The per-tree seed is computed once per verification:

$$
\mathsf{seed}_e = \mathrm{Trunc}_{16}\bigl(H(\text{"SOLANA-PQ-WALLET/v2/tweak"} \Vert \mathsf{program\_id} \Vert \mathsf{PK.seed}_0 \Vert \mathsf{PK.seed}_e \Vert \mathrm{le}_4(e))\bigr),
$$

where $e$ is the tree generation (epoch), $\mathsf{PK.seed}_e$ the public seed of tree $e$, and
$\mathsf{PK.seed}_0$ the *genesis* public seed. $\mathsf{PK.seed}_0$ is permanent and forms half of the wallet's
PDA seed, so it binds every tree generation to one wallet.

The wallet PDA cannot appear in the tree hashes, because the PDA is derived from the first root, and making the
first root depend on the PDA would be circular. The genesis public seed is the half of the PDA seed that exists
before the tree does. The full wallet and state PDAs are bound in the signed digest instead (Section 4.5).

For a chain step, $\mathsf{seed} \Vert \mathsf{ADRS} \Vert x$ is $16 + 16 + 16 = 48$ bytes, which fits one
SHA-256 compression block. Domain separation therefore adds no compression calls per chain step.

### 4.2 Hash address (ADRS)

$$
\mathsf{ADRS} = \text{type} \Vert \text{chain} \Vert \text{step} \Vert \text{height} \Vert \mathrm{be}_4(e) \Vert \mathrm{be}_4(\text{leaf}) \Vert \mathrm{be}_4(\text{index}) \quad (16 \text{ bytes})
$$

| type | Name | Role | Fields set |
|---:|---|---|---|
| 0 | `WOTS_HASH` | one step of a hash chain | chain, step, epoch, leaf |
| 1 | `WOTS_PK` | compress the 35 chain ends into a leaf | epoch, leaf |
| 2 | `TREE` | internal Merkle node | height $\in [1, 6]$, epoch, index |
| 3 | `WOTS_PRF` | derive a secret chain start (signer only) | chain, epoch, leaf |

Each $(\mathsf{seed}, \mathsf{ADRS})$ pair names a distinct function across chain positions, leaves, tree nodes,
epochs, wallets and program deployments. The unit tests `every_position_is_a_distinct_function` and
`tweak_seed_binds_program_wallet_tree_and_epoch` check that changing any field changes the output [R2].

### 4.3 Key derivation

From a 32-byte master seed $m$, for tree generation $e$ [R2, `signer.rs`]:

$$
\begin{aligned}
\mathsf{SK.seed}_e &= H(\text{"SOLANA-PQ-WALLET/v2/sk-seed"} \Vert m \Vert \mathrm{le}_4(e)) \\
\mathsf{PK.seed}_e &= \mathrm{Trunc}_{16}\bigl(H(\text{"SOLANA-PQ-WALLET/v2/pub-seed"} \Vert m \Vert \mathrm{le}_4(e))\bigr) \\
\mathsf{sk}_{j,i} &= T\bigl(\mathsf{seed}_e,\ \mathsf{ADRS}(\texttt{WOTS\_PRF}, \text{chain}=i, e, \text{leaf}=j),\ \mathsf{SK.seed}_e\bigr)
\end{aligned}
$$

The PRF has the same shape as the SLH-DSA SHA-2 PRF [17]. Distinct epochs never share chain secrets.

### 4.4 WOTS+ one-time keys and the Merkle tree

Let $F^{k}_{j,i,s}(x)$ denote $k$ successive applications of the chain function, where step $t$ computes
$x \leftarrow T(\mathsf{seed}_e, \mathsf{ADRS}(\texttt{WOTS\_HASH}, i, s+t, e, j), x)$.

- **Public key of leaf $j$:** $\mathsf{pk}_{j,i} = F^{15}_{j,i,0}(\mathsf{sk}_{j,i})$ for $i \in [0, 35)$.
- **Leaf:** $\lambda_j = T\bigl(\mathsf{seed}_e, \mathsf{ADRS}(\texttt{WOTS\_PK}, e, j), \mathsf{pk}_{j,0} \Vert \cdots \Vert \mathsf{pk}_{j,34}\bigr)$.
- **Node** at height $t \in [1, 6]$ and index $k$: $N_{t,k} = T\bigl(\mathsf{seed}_e, \mathsf{ADRS}(\texttt{TREE}, t, e, k), N_{t-1,2k} \Vert N_{t-1,2k+1}\bigr)$, with $N_{0,j} = \lambda_j$.
- **Root:** $\rho_e = N_{6,0}$.

**Encoding.** A 16-byte digest $\delta$ is split into 32 base-16 digits $d_0, \dots, d_{31}$ (high nibble first),
followed by the checksum

$$
c = \sum_{i=0}^{31} (15 - d_i) \in [0, 480], \qquad (d_{32}, d_{33}, d_{34}) = \text{base-16 digits of } c \text{ (most significant first)}.
$$

Because $480 < 16^3$, three digits suffice.

**Signing** leaf $j$: $\sigma_i = F^{d_i}_{j,i,0}(\mathsf{sk}_{j,i})$.
**Verification** recomputes $\mathsf{pk}'_i = F^{15-d_i}_{j,i,d_i}(\sigma_i)$, then $\lambda'_j$, then folds the
authentication path $\pi = (\pi_0, \dots, \pi_5)$ upward, using bit $t$ of $j$ to order left and right. The
signature is accepted iff the result equals $\rho_e$. The final comparison is constant-time [R2].

The checksum is what makes WOTS+ one-time secure. Raising any message digit $d_i$ (which an adversary can do by
hashing forward) lowers $c$, so at least one checksum digit must decrease, which requires inverting a chain.
A unit test tries every single-digit forgery [R8].

### 4.5 Randomized, wallet-bound intent digest

The message signed by leaf $j$ of tree $e$ is the 16-byte digest

$$
\delta = \mathrm{Trunc}_{16}\Bigl(H\bigl(\text{"SOLANA-PQ-WALLET-v2"} \Vert R \Vert \mathsf{program\_id} \Vert \mathsf{state} \Vert \mathsf{wallet} \Vert \mathrm{le}_4(e) \Vert \mathrm{le}_4(j) \Vert \mathrm{le}_8(\text{expiry}) \Vert \text{tag} \Vert \text{body}\bigr)\Bigr)
$$

with a deterministic, secret-dependent randomizer (the role of SLH-DSA's $\mathrm{PRF}_{msg}$):

$$
R = \mathrm{Trunc}_{16}\bigl(H(\text{"SOLANA-PQ-WALLET/v2/msg-rand"} \Vert \mathsf{SK.seed}_e \Vert \mathrm{le}_4(j) \Vert \text{message parts})\bigr).
$$

$R$ is sent in the instruction. Because it is derived from the secret seed, it is unpredictable to whoever
composes the action, and because it is deterministic per (leaf, message), retries produce byte-identical
signatures.

| Signed field | Attack it closes |
|---|---|
| $R$ | offline digest-collision search by the party that composes an action (Section 5.4) |
| `program_id` | cross-deployment replay |
| `state`, `wallet` | cross-wallet replay |
| $e$ (epoch) | replay into a later tree |
| $j$ (leaf) | one-time nonce, enforced by the bitmask |
| `expiry_slot` | late submission of a signed but unlanded intent (0 = no expiry) |
| `tag`, `body` | any change to the action: amount, destination, accounts, privilege bits, CPI data |

| Action (tag) | Signed body |
|---|---|
| `TransferSol` (1) | `destination ‖ lamports` |
| `TransferToken` (2) | `token_program ‖ source ‖ mint ‖ destination ‖ amount ‖ decimals` |
| `Execute` (3) | `target_program ‖ n ‖ (pubkey_i ‖ flags_i)* ‖ data_len ‖ data` |
| `RotateRoot` (4) | `new_root ‖ new_pub_seed` |
| `SetGuardian` (5) | `new_guardian` (32 zero bytes disable hybrid mode) |

Every body has a fixed-width or length-prefixed layout per tag, so the concatenation is unambiguous [R7].

The Solana recent blockhash is **not** signed. A PQ intent can be produced on an air-gapped device and submitted
later by any relayer, with no durable nonce, bounded only by its expiry slot.

### 4.6 Verification algorithm (on chain)

```text
authorize(program_id, accounts, state, tag, auth = (j, expiry, R, σ, π), body):
  1  require state.owner == program_id and state.is_writable           else InvalidStateAccount
  2  require j < 64                                                    else InvalidLeafIndex
  3  require j != 63 or tag == RotateRoot                              else ReservedLeaf
  4  require expiry == 0 or Clock.slot <= expiry                       else SignatureExpired
  5  require len(state) == 128, disc == 0x50, version == 2             else InvalidStateAccount
  6  require bit j of state.spent == 0                                 else LeafAlreadySpent
  7  if state.guardian != 0: require guardian signed the transaction   else GuardianSignatureMissing
  8  wallet := PDA(["pq-wallet", vault_id], wallet_bump)
  9  δ := digest(R, program_id, state, wallet, epoch, j, expiry, tag, body)
 10  seed_e := tweak_seed(program_id, genesis_pub_seed(vault_id), pub_seed, epoch)
 11  require verify(root, seed_e, j, δ, σ, π)                          else InvalidSignature
 12  state.spent |= 1 << j ; state.actions += 1                        (before any CPI)
```

Source: `programs/pq-wallet/src/instructions/mod.rs` [R3]. The spent bit is written before the instruction
handler performs its CPI (checks-effects-interactions), and the state borrow is released before the CPI [R7].

### 4.7 Verification cost model

**Exact hash count.** Let $V$ be the number of chain steps the verifier computes:

$$
V = \sum_{i=0}^{34} (15 - d_i) = c + \sum_{k=32}^{34} (15 - d_k),
$$

since the first 32 terms sum to the checksum $c$ by definition. One verification then issues
$V + 9$ `sol_sha256` calls: $V$ chain steps of 48 bytes, one leaf compression of $16 + 16 + 560 = 592$ bytes,
six node hashes of 64 bytes, one tweak-seed hash and one digest hash. Wallet-PDA re-derivation is extra.

For a uniformly random digest, we computed the exact distribution of $V$ by enumerating the distribution of the
32 message digits:

| Statistic | Value |
|---|---|
| Range | $V \in [45, 510]$ (all-`0xff` digest: $c = 0$; all-zero digest: $c = 480$) |
| Mean | $\mathbb{E}[V] = 267.12$ ($\mathbb{E}[c] = 240$) |
| Standard deviation | $30.25$ ($\sigma_c = \sqrt{32 \cdot 255/12} \approx 26.08$) |
| 1st / 50th / 99th percentile | 210 / 270 / 330 |

The signer computes the complementary $\sum d_i = 525 - V$ steps, so signer and verifier together always perform
$35 \times 15 = 525$ chain steps.

**Inference.** The digest is pseudo-random, so CU varies with $V$. This matches the measured spread: 34,230 to
52,192 CU over 62 SOL-transfer samples [R1]. The order of magnitude, about 40k CU for roughly 270 short hashes plus
a CPI, means one chain step costs on the order of $10^2$ CU including loop overhead. We have not measured per-step
cost in isolation.

---

## 5. Security analysis

### 5.1 Assumptions

- **A1 (hash).** $T$ with a fixed $(\mathsf{seed}, \mathsf{ADRS})$ behaves as an independent random function to
  16-byte outputs for preimage and second-preimage search. This is the assumption under SLH-DSA-SHA2-128 [17].
- **A2 (runtime).** The Solana runtime correctly enforces account ownership, PDA signing (`invoke_signed`),
  transaction-signature verification and the clock sysvar.
- **A3 (state).** Each one-time key signs at most one digest. The program enforces this for landed transactions
  (bitmask). The client must also enforce it for signatures that become public without landing (Section 14.3).

### 5.2 Forgery bounds at $n = 16$

| Attack | Classical work | Quantum work | Notes |
|---|---|---|---|
| Sign a new digest under an unused leaf (chain preimage) | $\approx 2^{128}$ | $\approx 2^{64}$ (Grover [23]) | NIST category 1 [25] |
| Reuse a signature on a second body (digest second preimage, $R$ fixed) | $\approx 2^{128}$ | $\approx 2^{64}$ | requires A3 |
| Forge a Merkle leaf or path (node second preimage) | $\approx 2^{128}$ | $\approx 2^{64}$ | per-node tweak |
| Digest collision by the action composer, **without** $R$ | $\approx 2^{64}$ (birthday) | n/a | closed by $R$ (Section 5.4) |
| Forgery after one leaf signs **two** different digests | $\approx 2^{20}$ to $2^{26}$ hashes | n/a | the reason A3 is critical [R7, SR-01] |

Grover search is inherently sequential. With $P$ parallel machines it gains only a $\sqrt{P}$ speed-up, which is
why category 1 is defined relative to AES-128 key search rather than $2^{64}$ abstract queries [25].

### 5.3 Multi-target resistance

Truncation to 128 bits is sound only if an adversary facing $\tau$ targets gains no $\tau$-fold advantage. A
single signature exposes about 270 intermediate chain values, a tree holds 64 leaves, and the ecosystem holds many
wallets. Because each $(\mathsf{seed}_e, \mathsf{ADRS})$ pair defines a different function, a preimage search
against one position gives no information about any other. The per-tree seed binds the program deployment, the
wallet's genesis seed and the epoch, and ADRS distinguishes the type, chain, step, height, leaf and node index.
This is the same argument that justifies $n = 16$ in SLH-DSA-128 [17][19].

### 5.4 Why the randomizer is required

WOTS+ signs a 128-bit digest. Without $R$, a party that composes an action, such as a dApp proposing an
`Execute`, could search offline for two bodies $b \neq b'$ with equal digests in about $2^{64}$ classical work,
obtain a signature on the benign $b$, and replay it on the malicious $b'$. With $R$ fixed only at signing time and
unpredictable without $\mathsf{SK.seed}_e$, the composer must instead find a second preimage of a fixed digest:
$2^{128}$ classically, $2^{64}$ with Grover. Quantum collision algorithms (Brassard-Høyer-Tapp, about $2^{43}$
queries at this size [26]) become irrelevant for third parties for the same reason. The signer can still create
two colliding messages under its own key: the scheme does not claim non-repudiation against its own owner.

### 5.5 Replay and binding

On-chain replay of a landed signature fails at step 6 (`LeafAlreadySpent`), which is shown on Devnet [R5].
Cross-wallet, cross-deployment and cross-epoch replays fail at step 11, because the digest and the tweak seed
differ. A tampered amount or leaf fails at step 11 (`InvalidSignature`), also shown on Devnet [R5]. A relayer
cannot change destinations, accounts, privilege bits or CPI data, because every byte is signed. It can only
censor or delay.

### 5.6 Front-running `Initialize`

`Initialize` takes no PQ signature. The wallet identifier is $\mathsf{vault\_id} = \rho_0 \Vert \mathsf{PK.seed}_0$
and both PDAs derive from it, so whoever initializes a given identifier can only bind it to that root:
front-running produces the identical state. A pre-funded (griefed) state PDA is topped up, allocated and assigned
instead of failing. A guardian cannot be set at `Initialize`, because an unauthenticated initializer could
otherwise install its own guardian and freeze the wallet [R3].

### 5.7 Conformance statement

The construction follows the WOTS+ and Merkle structure of SLH-DSA and the tweakable-hash discipline of
RFC 8391, but it is **not byte-compatible** with either standard. FIPS 205 pads $\mathsf{PK.seed}$ to a full
64-byte block and uses a 22-byte compressed address; RFC 8391 uses keyed hashes with bitmasks. This scheme uses a
16-byte seed and a 16-byte ADRS so that a chain step fits one 48-byte block. It has no NIST CAVP/ACVP validation.
Its security argument rests on the generic tweakable-hash model (A1), not on standard conformance. Rust and
TypeScript implementations agree bit for bit on tweak seeds, ADRS, randomizers, roots, digests, signatures and
paths through committed cross-language vectors [R2].

---

## 6. On-chain architecture

### 6.1 Accounts

```mermaid
flowchart LR
  subgraph Client["Client: SDK in web, extension, mobile, CLI"]
    Seed["32-byte master seed"] -->|"PRF per epoch e"| Tree["64 WOTS+ keys<br/>Merkle tree, h = 6"]
    Tree -->|"R, sign leaf j"| Auth["684-byte auth header<br/>R 16 + sig 560 + path 96"]
    Guardian["Ed25519 guardian<br/>(optional, hybrid mode)"]
  end
  FeePayer["Fee payer<br/>relayer or gas burner<br/>(no authority)"]
  subgraph Chain["Solana"]
    Prog["pq-wallet program<br/>PqV5rUyp..."]
    State["State PDA, 128 B<br/>root, pub_seed, epoch,<br/>u64 spent bitmask, guardian"]
    Wallet["Wallet PDA<br/>persistent address"]
    Targets["System, SPL Token,<br/>Token-2022, loader-v3,<br/>any program"]
  end
  Auth --> Tx["Legacy transaction ≤ 1,232 B"]
  Guardian -->|"co-signature"| Tx
  FeePayer -->|"fee-payer signature"| Tx
  Tx --> Prog
  Prog -->|"verify via sol_sha256,<br/>check guardian, burn leaf"| State
  Prog -->|"invoke_signed"| Targets
  Wallet -. "signer / authority" .-> Targets
```

Each wallet has two PDAs, both seeded with $\mathsf{vault\_id} = \rho_0 \Vert \mathsf{PK.seed}_0$:

- **State** $= \mathrm{PDA}(\text{"pq-state"}, \mathsf{vault\_id})$: program-owned, 128 bytes.
- **Wallet** $= \mathrm{PDA}(\text{"pq-wallet"}, \mathsf{vault\_id})$: system-owned and data-less. This is the
  user-facing address. It holds SOL, owns token accounts, holds authorities and signs every CPI.

Because both addresses depend only on the *first* tree, `RotateRoot` can replace the tree any number of times
while balances, token accounts and authorities stay where they are.

### 6.2 State layout (128 bytes, version 2)

| Offset | Size | Field | Semantics |
|---:|---:|---|---|
| 0 | 1 | discriminator | `0x50` |
| 1 | 1 | version | `2` |
| 2 | 1 | state_bump | canonical bump |
| 3 | 1 | wallet_bump | canonical bump |
| 4 | 4 | epoch | tree generation; `checked_add(1)` on rotation |
| 8 | 8 | spent | bit $j$ = leaf $j$ used in the current tree |
| 16 | 8 | actions | PQ-authorized actions executed (`saturating_add`) |
| 24 | 32 | vault_id | $\rho_0 \Vert \mathsf{PK.seed}_0$ |
| 56 | 16 | root | current $\rho_e$ |
| 72 | 16 | pub_seed | current $\mathsf{PK.seed}_e$ |
| 88 | 32 | guardian | Ed25519 co-signer; all-zero = PQ only |
| 120 | 8 | reserved | zero (earmarked for a guardian escape-hatch timer) |

**Rent.** The live rent-exempt minimum for 128 bytes is **659,200 lamports** on both mainnet and Devnet [R4]. The
live values for 128 B (659,200) and 165 B (754,475) are both consistent with $(\text{size} + 128) \times 2{,}575$
lamports, where 128 is the per-account overhead. **Derived** from [R4].

### 6.3 Instruction set

| Tag | Instruction | Accounts | Data bytes (measured) |
|---:|---|---|---:|
| 0 | `Initialize { root, pub_seed }` | payer (s, w), state (w), system | 33 |
| 1 | `TransferSol { auth, lamports }` | state (w), wallet (w), destination (w), system, [guardian (s)] | 693 |
| 2 | `TransferToken { auth, amount, decimals }` (`TransferChecked`, SPL Token and Token-2022) | state (w), wallet, source (w), mint, destination (w), token program, [guardian (s)] | 694 |
| 3 | `Execute { auth, n, flags[n], data_len, data }` | state (w), wallet, target, $n \le 16$ accounts, [guardian (s)] | 702 (system transfer) |
| 4 | `RotateRoot { auth, new_root, new_pub_seed }` | state (w), [guardian (s)] | 717 |
| 5 | `SetGuardian { auth, new_guardian }` | state (w), current guardian (s), new guardian (s) | 717 |

Data sizes: $1 + 684 + 8 = 693$; $1 + 684 + 8 + 1 = 694$; $1 + 684 + 32 = 717$. `Execute` forbids self-CPI,
caps inner accounts at 16 and allows only flag bits 0 (writable) and 1 (signer) [R3]. Error codes 0-15 are
listed in the README [R8].

### 6.4 Leaf lifecycle and the rotation reserve

```text
leaf index   0 ................................. 60 | 61     62 | 63
policy       regular actions (61 one-time keys)     | SDK rotation | RotateRoot only
enforced by  program bitmask                        | fallbacks    | program (ReservedLeaf)
                                                    | (SDK only)   |
```

- **Program-enforced:** leaf 63 can only be spent by `RotateRoot` (`ReservedLeaf`, error 5). A tree can therefore
  never be exhausted without a successor.
- **SDK convention (`ROTATION_FALLBACK_LEAVES = 2`):** regular actions stop at leaf 60, keeping leaves 61 and 62
  free. If leaf 63 already carries a different signature (for example a rotation intent from an older client that
  expired), a rotation can still be signed on a fresh leaf without reusing a key [R6]. The program would accept a
  regular action on 61 or 62. The reserve is client policy, not consensus.
- Regular actions per tree are therefore $64 - 1 - 2 = 61$ (`REGULAR_ACTIONS_PER_TREE`).

```mermaid
stateDiagram-v2
  [*] --> Free
  Free --> Reserved: SDK reserves leaf j under a lock
  Reserved --> Spent: transaction lands, bit j set before any CPI
  Reserved --> Exposed: signature public but transaction failed or dropped
  Exposed --> Exposed: never re-signed, found by history scan SR-01
  Spent --> [*]: RotateRoot resets the bitmask for epoch e+1
  Exposed --> [*]: RotateRoot resets the bitmask for epoch e+1
```

`RotateRoot` is signed with expiry 0, so a retry re-signs byte-identical bytes on any device. The SDK clears a
pending rotation only after an independent read shows that the epoch has advanced (SR-01, SR-02) [R7].

---

## 7. Runtime execution mechanics

### 7.1 Sequence of one PQ-authorized action

```mermaid
sequenceDiagram
  autonumber
  participant C as Client SDK
  participant LT as LeafTracker
  participant FP as Fee payer (relayer)
  participant P as pq-wallet program
  participant S as State PDA
  participant X as Target program
  C->>S: read epoch, root, spent bitmask, guardian
  C->>C: first signature in this tree: scan state PDA history for exposed leaves
  C->>LT: reserve leaf j (locked, write verified, never reissued)
  C->>C: R := PRF_msg, δ := digest, σ := WOTS+ sign, π := auth path
  C->>FP: transaction with PQ instruction (no Ed25519 authority)
  FP->>FP: policy check and simulation (relayer only)
  FP->>P: fee-payer-signed legacy transaction (≤ 1,232 B)
  P->>S: owner, size, discriminator, version
  P->>P: leaf range, reserved leaf, expiry, spent bit, guardian
  P->>P: recompute ρ' with V + 9 sol_sha256 calls, accept iff ρ' = ρ_e
  P->>S: set spent bit j, actions += 1
  P->>X: invoke_signed as wallet PDA
```

### 7.2 Byte accounting of the 995-byte SOL transfer

| Component | Bytes |
|---|---:|
| Signature count + one Ed25519 fee-payer signature | 1 + 64 |
| Message header | 3 |
| Account keys: count + 6 × 32 (fee payer, state, wallet, destination, System, pq-wallet) | 1 + 192 |
| Recent blockhash | 32 |
| Instruction count, program index, account-index count + 4 indices | 1 + 1 + 1 + 4 |
| Data length (compact-u16) + instruction data ($1 + 684 + 8$) | 2 + 693 |
| **Total** | **995** |

This derivation reproduces the measured value exactly [R1]. Headroom under 1,232 bytes is 237 B for a SOL
transfer, 170 B for an SPL transfer (1,062 B) and 97 B for a PQ program upgrade (1,135 B).

### 7.3 Compute

Every benchmarked action stays under 53k CU, below the default 200k-CU per-instruction budget, so no Compute
Budget instruction is needed [R1][R8]. Protocol v2 added the 16-byte $R$ and costs 6% more CU on a SOL transfer
than v1 (40,181 to 42,728 mean), from the 16-byte ADRS and the per-verification tweak seed [R8].

---

## 8. Hybrid mode

`SetGuardian` stores a 32-byte Ed25519 key. From then on, every PQ-authorized instruction, including
`RotateRoot` and `SetGuardian` itself, must list the guardian as a signer somewhere in its account list
(`GuardianSignatureMissing`, error 14). Theft then requires **both** a hash-based forgery and a classical break.

| Property | Mechanism |
|---|---|
| Enable or change | PQ signature + current guardian + **new** guardian (proof of possession, so a typo cannot freeze the wallet) |
| Disable | PQ signature + current guardian; `new_guardian` = 32 zero bytes |
| Forbidden guardians | wallet PDA, state PDA, program id (`InvalidGuardian`, error 15) |
| Cost, guardian = fee payer | **+1 byte** (one account index): 995 → 996 B |
| Cost, separate guardian | **+97 bytes** (32-byte key + 64-byte signature + 1 index): 995 → 1,092 B |
| CU | unchanged within sampling noise (42,223 / 41,889 vs 42,728 mean) [R1] |
| Eligible guardians | any account that can sign: an HSM-backed Ed25519 key, or a multisig vault PDA invoking through CPI |

An Ed25519 guardian is shown on Devnet [R5]. A Squads v4 vault PDA as guardian is supported by the CPI design but
is **not** yet part of the published Devnet evidence [R9].

---

## 9. Post-quantum program governance

The wallet PDA can hold a program's `BPFLoaderUpgradeable` upgrade authority. Upgrades and authority hand-offs are
then loader-v3 instructions wrapped in `Execute`, so the PQ signature covers the program, the buffer, the spill
account and the new authority byte for byte. Since v0.3.1 the SDK also requires the buffer's authority to be the
wallet PDA and checks the buffer's SHA-256 against an expected value before signing. The signature covers the
buffer's *address*, not its *contents*, so this client-side check closes the gap (SR-05) [R7].

```mermaid
sequenceDiagram
  autonumber
  participant I as Institution Ed25519 key (deployer, later fee payer and guardian)
  participant W as PQ governance wallet (PDA)
  participant L as BPFLoaderUpgradeable
  participant G as Governed program
  I->>L: deploy v1 (authority = I)
  I->>W: Initialize PQ wallet
  I->>L: SetAuthority(G, new = W)  [last Ed25519 act]
  W->>W: SetGuardian(I)  [hybrid: XMSS + Ed25519]
  I->>L: stage v2 buffer, buffer authority = W
  I--xL: Upgrade signed by I only → IncorrectAuthority
  W--xL: Execute(Upgrade) without guardian → GuardianSignatureMissing
  W->>L: Execute(Upgrade v1 → v2), XMSS + guardian, 1,136 B
  G-->>G: logs v2
  W->>L: Execute(SetAuthority → successor PQ wallet), 1,032 B
```

Every step is a recorded Devnet transaction in [R5]: 13 transactions, including funding and the v1 / v2 invocations (governed program
`BTtmBaPS3KmEFvdgYwuA2ofqnApYfbnkPjpjcj1Q7Djr`). The measured upgrade costs 43,815 CU on Devnet, and LiteSVM
gives a mean of 43,567 CU over 10 samples [R1][R5].

---

## 10. Fee payment and the relayer

Solana requires one Ed25519 fee-payer signature per transaction. A vault program cannot pay fees, so **fee payers
remain quantum-exposed without protocol changes**, as Anza's Quantumglow analysis notes [9]. Solana PQ Wallet
gives the fee payer zero authority over the wallet: it can only sponsor fees. The Devnet relayer (`/api/relay`)
lets a user hold no Ed25519 key at all, and the relayer's own key remains exposed, with its loss bounded by
policy.

| Bound | Value [R8] |
|---|---|
| Relayer key position | refused in every spendable position; allowed only as the fee payer and as the rent payer of `Initialize` and of sponsored buffers / token accounts bound to a PQ wallet |
| Priority fee | CU limit ≤ 400,000 and CU price ≤ 1,000 micro-lamports ⇒ ≤ 400 lamports per transaction |
| Simulated balance drop | ≤ fee + listed rent (0.01 SOL at most), simulated with signature verification on the exact signed bytes |
| Per IP | 40 requests / 10 min; 3 sponsored `Initialize` / h; 0.02 SOL sponsored rent / h |
| Per PQ wallet | 20 sponsored transactions / 10 min, charged only after simulation passes |
| Global | 60 `Initialize` / h; 0.25 SOL sponsored rent / h; 600 sponsored transactions / h |
| Platform | Vercel Firewall: 60 `POST /api/relay` per IP per 600 s, across instances |

**Residual cost.** Simulation cannot prove on-chain success. A transaction that passes simulation and reverts
costs the relayer its base fee plus at most 400 lamports, and burns no leaf. The in-process counters are per
serverless instance (SR-09, open) [R7].

---

## 11. Empirical evaluation

### 11.1 Methodology

Benchmarks run in LiteSVM 0.18.4 (Agave 4.3 SVM) against the SBPFv3 build, protocol v2, generated by
`tests/integration/tests/benchmarks.rs` and committed as `docs/benchmarks.json` [R1]. WOTS+ verification cost
depends on the digest (Section 4.7), so each action is sampled over many leaves. Devnet figures come from
`npm run e2e:devnet` and `npm run governance:devnet` on December 15, 2026 [R5].

### 11.2 LiteSVM benchmarks

| Action | Samples | CU min | CU mean | CU max | Ix data (B) | Tx (B) |
|---|---:|---:|---:|---:|---:|---:|
| `Initialize` (no PQ signature) | 10 | 4,530 | 7,530 | 13,530 | 33 | 269 |
| PQ SOL transfer | 62 | 34,230 | **42,728** | 52,192 | 693 | **995** |
| PQ SPL transfer (`TransferChecked`) | 30 | 30,361 | **41,813** | 48,339 | 694 | **1,062** |
| `Execute` (system transfer) | 30 | 36,664 | 43,065 | 50,656 | 702 | 1,005 |
| `RotateRoot` | 10 | 32,945 | 39,935 | 44,925 | 717 | 920 |
| Hybrid SOL transfer, guardian = fee payer | 30 | 36,306 | 42,223 | 50,275 | 693 | 996 |
| Hybrid SOL transfer, separate guardian | 30 | 36,289 | 41,889 | 48,281 | 693 | 1,092 |
| `SetGuardian` | 2 | 38,965 | 42,999 | 47,033 | 717 | 1,018 |
| `Execute` + loader-v3 `Upgrade` | 10 | 39,586 | **43,567** | 49,557 | 699 | **1,135** |
| `Execute` + loader-v3 `SetAuthority` | 1 | 43,041 | 43,041 | 43,041 | 695 | 1,031 |

Total samples: 215. Mean CU across PQ-authorized actions lies between 39,935 (`RotateRoot`) and 43,567 (upgrade).
For the three headline actions (SOL transfer, SPL transfer, upgrade) the mean spans **41,813 to 43,567 CU**,
which we round to "about 42k-43k CU". Off chain, generating a 64-leaf tree took 69 ms in Node.js during the
Devnet run [R5].

### 11.3 Devnet evidence

Program `PqV5rUyp4YAwKAwkoezzbZJaM5N4kZ1AkKyB9pW9Hsp` was upgraded to protocol v2 in transaction `5ZDAxJab…`.
The on-chain ProgramData bytes hash to `54c04daa…3bf1`, identical to the local build [R5][R10].

| Lifecycle | Transactions | Of which rejected attacks |
|---|---:|---:|
| Program upgrade to protocol v2 | 1 | 0 |
| Core wallet (funding, initialize, transfers, SPL, CPI, rotation) | 13 | 2 |
| Hybrid Ed25519 + XMSS | 5 | 1 |
| Gas relayer (`/api/relay`) | 4 | 0 |
| Program governance (PQ upgrade authority) | 13 | 2 |
| **Total** | **36** | **5** |

| Attack | Expected and observed result |
|---|---|
| Replay of a landed PQ transfer | `LeafAlreadySpent` (0x2) |
| Forged leaf index and amount | `InvalidSignature` (0x3) |
| Valid PQ signature without the guardian (wallet) | `GuardianSignatureMissing` (0xe) |
| Former Ed25519 upgrade authority attempts an upgrade | loader-v3 `IncorrectAuthority` |
| Valid PQ-signed upgrade without the guardian | `GuardianSignatureMissing` (0xe), 778 CU consumed |

All attacks were sent with preflight disabled so that the failures are recorded on chain [R5]. After the run, the
primary wallet was at epoch 1 with 11 PQ actions executed and 58 unspent leaves among 0-62 in its current tree [R5].

### 11.4 Consistency between LiteSVM and Devnet

| Action | Devnet CU | LiteSVM range | Consistent |
|---|---|---|---|
| PQ SOL transfer (6 runs) | 36,350 to 46,346 | 34,230 to 52,192 | yes |
| `RotateRoot` | 39,077 | 32,945 to 44,925 | yes |
| Hybrid transfer, separate guardian | 36,416 | 36,289 to 48,281 | yes |
| PQ upgrade (hybrid) | 43,815 | 39,586 to 49,557 | yes |
| PQ `SetAuthority` (hybrid) | 45,249 | 43,041 (1 sample, non-hybrid) | n/a (one sample) |

Byte sizes match exactly where the transaction shape matches: 995 B (SOL transfer), 920 B (rotation),
1,092 B (separate guardian). On Devnet, transactions with heavier CPI targets reach 79,951 CU (SPL Memo through
`Execute`), and an SPL transfer that also creates the recipient's associated token account reaches 1,168 B: the
largest Devnet transaction, 64 B under the limit [R5].

---

## 12. Ecosystem positioning

### 12.1 Comparison

| | **Solana PQ Wallet** | Blueshift Vector [13] | Blueshift `solana-falcon512` [12] | Anza PoKoS [11] | Anza Quantumglow [9] | Squads PQ signers [15][16] |
|---|---|---|---|---|---|---|
| Purpose | PQ smart wallet + authority governance | offline signing for PDA accounts, per-scheme verifiers | Falcon-512 verifier crate | prove knowledge of an Ed25519 seed (registry path) | PQ consensus (Alpenglow variant) | PQ multisig signers |
| Family | hash-based (WOTS+/XMSS, SHA-256) | hash-based (DKKW25 Winternitz/XMSS, Keccak-256), plus lattice | lattice (NTRU) | STARK (hash-based) | hash-based "Ax" (XMSS-style) | lattice (Falcon-512, ML-DSA-44) |
| Authorization bytes | 672 (σ + π + R); 684-B header | Winternitz 849; XMSS 1,037 | 666 sig + 897-B key | ~66 KB proof | n/a | 666 / 2,420 sig |
| Verify cost | 42,728 CU mean, full SOL transfer | 36.2k / 37.8k CU (Verify + Advance only) | 174,931 CU (SHAKE256); 132,742 (TurboSHAKE) | 25 `Verify` steps at a 1.4M-CU budget each (planned) | no CU figures | not published in our sources |
| Transaction format | legacy 1,232 B | legacy | v1 for runtime wire keys | v1 (4,096 B) assumed | n/a | not stated in our sources (a 2,420-B ML-DSA-44 signature exceeds 1,232 B) |
| Spent-key tracking | on-chain `u64` bitmask | no (rotation does not track spent keys) | stateless scheme | n/a | one-time keys exchanged in advance | stateless schemes |
| Program governance | loader-v3 via `Execute`, shown on Devnet | no | no | no | n/a | multisig-native |
| Status | live on Devnet; 36 txs; not third-party audited | v2.0 not deployed; audit incomplete | not audited | on-chain verifier is a placeholder | research proposal | tested on mainnet; rollout targeted early Q1 2027 |

Sources: [R4] for Blueshift, Anza and SIMD figures; [R9] for Squads (secondary reports, December 2026).
**Comparability caveat.** Vector's CU figures cover verification and nonce advance only, while ours cover a
complete action (verification, state update and CPI). The cost ratio to Falcon-512 is
$174{,}931 / 42{,}728 \approx 4.1$.

### 12.2 Complementarity

**Inference.** Solana PQ Wallet does not compete with the PQ Key Registry, PoKoS or Squads; it fills the
categories they leave open:

- **Registry / PoKoS:** these keep an address for seed-derived keys. Our wallet serves keys that are not seed-derived
  (HSM, MPC, lost seed) and authorities that must be governed rather than merely re-keyed. A registry bridge is on
  the roadmap (Section 16).
- **Squads lattice signers:** a protocol that requires an XMSS signature *and* a lattice or Ed25519 multisig
  approval survives a break of either family. Hybrid mode is designed to sit in front of an existing multisig.
- **Quantumglow:** Anza's consensus proposal also chose stateful hash-based signatures. Quantumglow explicitly
  leaves user accounts and fee payers to other mechanisms [9].

---

## 13. Assurance

### 13.1 Structured security review

A structured review with the Solana Audit Skill (`solanabr/auditor-skill` v7.6.1 [27]) examined commit `921c1ad`
across five layers: program, cryptographic core, SDK, relayer and extension [R7]. **It is not an audit by an
independent third-party security firm.**

| Severity | Total | Mitigated | Acknowledged | Open |
|---|---:|---:|---:|---:|
| Critical (9-10) | 0 | 0 | 0 | 0 |
| High (7-8) | 0 | 0 | 0 | 0 |
| Medium (5-6) | 5 | 5 | 0 | 0 |
| Low (3-4) | 21 | 0 | 3 | 18 |
| Informational (1-2) | 29 | 0 | 1 | 28 |

The on-chain program and the cryptographic core have no finding above severity 3. All five Medium findings were
off-chain and are mitigated in `v0.3.1` with no on-chain change, so the deployed program and the 36 Devnet
transactions still apply:

| ID | Layer | Finding | v0.3.1 remediation |
|---|---|---|---|
| SR-01 | SDK | Leaf history was device-local; a restore could re-sign a publicly failed leaf | On-chain history scan before the first signature in a tree; deterministic (expiry 0) rotations resumed from the chain |
| SR-02 | SDK | The relay's reply was trusted; a fake confirmation could lock a wallet out of rotation | Replies verified against the submitted message and the relayer signature; pending rotation cleared only after the epoch advances |
| SR-03 | Relayer | Sponsored rent was recoverable by the requester | Sponsored buffers and token accounts bound to a PQ wallet; rent budgets; balance-drop cap |
| SR-04 | Extension | Setup instructions could use the gas burner as a signer | Any dApp instruction that lists the burner is refused; setup instructions are listed for review |
| SR-05 | Governance SDK | A PQ-signed upgrade covered the buffer's address, not its contents | Buffer authority must be the wallet PDA; buffer SHA-256 checked and returned |

Each remediation has regression tests that replay the exploit path, and each test fails with its fix reverted.
The review rates repository risk at **4/10 (Low)** after v0.3.1, against 6/10 at the reviewed commit [R7].

### 13.2 Tests

| Suite | Tests | Content |
|---|---:|---|
| Rust | 34 | 12 cryptographic unit tests (`crates/pq-xmss`) + 15 vault + 6 hybrid/governance LiteSVM integration tests + 1 benchmark run |
| SDK (TypeScript) | 52 | includes Rust ↔ TypeScript parity vectors and 13 security-regression tests |
| Web | 28 | relay policy, metering, authority scanner; includes 5 SR-03 regression tests |
| **Total** | **114** | |

The review lists its own coverage limits: the review pass was source-level, Medium findings were analysed in
prose rather than reproduced as executable PoCs, and the Rust suite was not re-run for v0.3.1 because `programs/`
and `crates/` were unchanged [R7].

---

## 14. Threat model, trade-offs and limitations

### 14.1 Adversaries

| Adversary | Capability | Outcome |
|---|---|---|
| Quantum adversary (Shor) | recovers any Ed25519 private key | No Ed25519 key controls funds or authorities in PQ-only mode. In hybrid mode, the guardian key alone is insufficient. Fee-payer keys are drainable (14.4) |
| Quantum adversary (Grover) | quadratic speed-up on preimage search | about $2^{64}$ sequential queries per target at $n = 16$ (14.2) |
| Malicious relayer or RPC | reorders, delays, censors, rewraps | cannot alter signed bytes; censorship and delay remain; a fake confirmation is rejected since v0.3.1 (SR-02) |
| Malicious dApp | composes `Execute` bodies | collision search defeated by $R$; hostile CPIs are mitigated by client-side decoding and acknowledgment, not by the program |
| Front-runner | races `Initialize` | produces the identical state |
| Compromised guardian | classical signing power | cannot move funds alone; can refuse to co-sign (liveness, not safety) |
| Former Ed25519 upgrade authority | old deployer key | rejected on chain (`IncorrectAuthority`) after the hand-off |

**Out of scope:** client-device side channels, seed-backup hygiene, relayer availability, and third-party
programs reached through `Execute`.

### 14.2 Boundaries of $n = 16$ truncation

1. **Category 1 only.** Every hash output is 128 bits. Generic quantum preimage search costs about $2^{64}$
   sequential Grover iterations, the SLH-DSA-128 / AES-128 bar [17][25]. Institutions that require category 3 or
   5 are not served by this parameter set.
2. **Security depends on domain separation.** The 128-bit argument requires the per-call tweak (Section 5.3) and
   the randomizer (Section 5.4). A variant that removes either of them would drop to multi-target or birthday
   bounds.
3. **No standard conformance.** The construction is FIPS 205- and RFC 8391-*style* but not byte-compatible, and
   it has no validated implementation (Section 5.7).
4. **Upgrade path.** $n = 24$ or $32$ (category 3 or 5) does not fit a legacy transaction (Section 3) and needs v1
   transactions in the program build, SDK and relayer. It would be a new program version with a new state
   layout, not a flag.

### 14.3 Stateful leaf management

The scheme is secure only if no leaf ever signs two different digests. The program guarantees this for
transactions that **land**. The client must guarantee it for signatures that become **public without landing**
(dropped, failed, or withheld by a relayer). After two such signatures, a classical forgery costs about $2^{20}$
to $2^{26}$ hashes [R7].

| Control | Layer | Residual |
|---|---|---|
| `u64` bitmask, bit set before CPI | program | none for landed transactions |
| Leaf reserved and recorded under a lock (in-process and Web Locks), write read back, failure aborts | SDK | one runtime / origin per lock (SR-16, open) |
| History scan of the state PDA (failed transactions included) before the first signature in a tree | SDK (SR-01) | cannot see signatures that never reached the chain |
| Deterministic rotation (expiry 0), resent byte for byte | SDK | `RotateRoot` takes no client-side lock yet (SR-14, partly open) |
| One active device per seed | operational | encrypted leaf-state sync is roadmap work |

Two more state-related limitations are open in the review:

- **SR-10:** `expiry_slot = 0` never expires, so an unlanded intent remains valid until its leaf is spent or the
  tree rotates.
- **SR-11:** `RotateRoot` installs a new root without proof that the owner can sign under it, so a client bug
  could rotate to an unusable tree.

### 14.4 Fee-payer bounds

A legacy Solana transaction needs an Ed25519 fee payer, and that key is exposed to a quantum adversary. In this
design the fee payer has **no authority** over the wallet, so compromising it costs at most the fee payer's own
balance. For the Devnet relayer this is the float, bounded by the budgets in Section 10. Users of `/api/relay`
hold no fee-payer key at all. A protocol change (for example typed transaction signers, SIMD-0759, an open
proposal [R4]) is needed to remove Ed25519 from fee payment entirely.

### 14.5 Assurance status

- **Devnet only.** No mainnet deployment exists.
- **Not audited by a third-party firm.** Assurance consists of one structured Solana Audit Skill review, 114
  automated tests and 36 Devnet transactions. A firm audit is optional and would be client-funded or
  grant-sponsored [R9].
- **The program's own upgrade authority is a single Ed25519 key on Devnet** (SR-06, acknowledged). This avoids a
  circular lock-out during iteration. Before mainnet, it must move behind PQ governance with a timelock, and the
  program must then be frozen.
- **Maturity gaps** rated 1/4 by the review: fuzzing and property tests, upgradeability and governance, and
  monitoring and incident response. There is no CI yet (SR-21) [R7].
- **Migration precedent.** The in-place v1 → v2 upgrade rejects v1 state, stranding v1 Devnet wallets (SR-26,
  acknowledged). A mainnet program needs version dispatch or a `Migrate` instruction.

### 14.6 Other trade-offs

| Trade-off | Consequence |
|---|---|
| One PQ-authorized action per transaction (684-byte header) | batching needs multiple transactions |
| `Execute` limited by legacy size | a Jupiter swap fits only with ≤ 6 inner accounts; `route_v2` needs 10, so swap routing waits for v0 + ALT or v1 support [R8] |
| `TransferToken` passes no transfer-hook accounts | hooked mints fail closed; use `Execute` |
| Lost guardian freezes a hybrid wallet | dual control by design; a timelocked PQ-only escape hatch is on the roadmap |
| `Execute` is a fully general CPI | hostile-instruction protection is client-side; the program enforces only that every byte is signed and that there is no self-CPI |

---

## 15. Product architecture and open-core model

### 15.1 Product suite

One codebase supports four offerings [R9]:

| # | Offering | Segment | Built in the repository | Needed before a mainnet sale |
|---|---|---|---|---|
| A | PQ Authority & Treasury Guard | protocols, DAOs, funds, validators | program, `Execute`, hybrid guardian, loader-v3 governance SDK, Devnet lifecycle evidence, `/enterprise` exposure scanner | further review rounds, mainnet canary, Squads-vault guardian test, console, monitoring, timelock |
| B | PQ WaaS & Paymaster API | wallets, consumer apps | SDK (`PqWalletClient`, `LeafTracker`, `RelayFeePayer`), `/api/relay`, API-key tiers and metering | credit ledger, multi-region relayer, npm publication |
| C | PQ Cold Vault extension and mobile | prosumers, high-net-worth holders | MV3 Wallet Standard extension, Expo app, hybrid mode | store listings, encrypted leaf sync, swap routing |
| D | 2027 Quantum Readiness Audit & Migration | enterprises | authority scanner, governance scripts, Devnet runbooks | assessment template, migration runbook |

### 15.2 License split

| Layer | License | Rationale |
|---|---|---|
| `crates/pq-xmss`, `programs/pq-wallet`, SDK core, extension, mobile, hub UI | Apache-2.0 [29] | A buyer handing an upgrade authority to a PDA must be able to verify, byte for byte, the program that controls it. The trust anchor must be open |
| `/api/relay` and its policy engine, metering, `@0xcf02/solana-pq/governance`, `/paymaster`, `/swap-fee`, enterprise onboarding | BSL 1.1 [28], Change Date 2030-12-16, then Apache-2.0 | Operational know-how: anti-drain sponsorship, authority workflows, monitoring. Free on Devnet and Testnet and for research, review and judging; mainnet production and third-party services need a commercial license |

Fees are collected only by the commercial layer, never hard-coded into the Apache-2.0 program. A customer's
wallet keeps working with the open SDK and its own fee payer even if the vendor disappears [R9]. The mainnet
program's own upgrade authority is committed to be a PQ wallet in hybrid mode with a public timelock, and the
program is to be frozen after review and a bake-in period [R9]. Financial projections are in
`docs/BUSINESS_PLAN.md` and are labeled there as assumptions.

---

## 16. Roadmap

| Phase | Window | Scope [R8] |
|---|---|---|
| 1 | December 2026 (now) | Protocol v2 on Devnet; hybrid mode; PQ upgrade-authority governance; relayer; SDK, extension, mobile; public benchmarks |
| 2: Assurance | Q1 2027 | Further Solana Audit Skill rounds; formal verification of the bitmask transitions (a bit only goes 0 → 1 within an epoch, it is set before any CPI, rotation is the only reset, and leaf 63 is reachable only by `RotateRoot`); air-gapped signing; PQ governance of this program's own authority; mainnet canary with deposit limits; encrypted leaf-state sync; timelocked guardian escape hatch in the 8 reserved state bytes |
| 3: Native bridge | Q2 2027 | Bridge to the PQ Key Registry; Falcon-512 / ML-DSA-44 beside XMSS (software today, cheaper if SIMD-0579 lands); $n = 24/32$ parameter sets on v1 transactions |
| 4: Institutional custody | H2 2027 | On-chain timelocks; M-of-N PQ thresholds; HSM-resident signing and leaf accounting; policy engines and audit exports |

---

## 17. Reproducibility

```bash
# Rust: SBPFv3 build + 12 crypto unit tests + 21 LiteSVM integration tests + benchmark run (writes docs/benchmarks.json)
bash scripts/test-program.sh

# TypeScript: SDK (52) + web (28) tests, builds and typecheck
npm install && npm test && npm run build && npm run typecheck

# Devnet: deploy (loader-v3 via web3.js; Devnet requires SBPFv3), governance lifecycle, end-to-end evidence
PAYER_KEYPAIR=~/.config/solana/id.json PROGRAM_ID=PqV5rUyp4YAwKAwkoezzbZJaM5N4kZ1AkKyB9pW9Hsp npm run deploy:devnet
PAYER_KEYPAIR=~/.config/solana/id.json npm run governance:devnet
PAYER_KEYPAIR=~/.config/solana/id.json RELAY_URL=http://localhost:3000/api/relay npm run e2e:devnet
```

To check the deployment, dump the on-chain ProgramData and compare its SHA-256 with
`54c04daa117769a9e4d3a292a91079333ac83661f06e825dc6a6d51f10ca3bf1` (`docs/deployment.json`) [R10]. Cross-language
vectors are regenerated with `cargo run -p pq-xmss --features signer --example vectors` and checked against
`packages/sdk/test/vectors.json`.

---

## References

### Repository artifacts (release `v0.3.1`)

- **[R1]** `docs/benchmarks.json`: LiteSVM 0.18.4 benchmarks, protocol v2.
- **[R2]** `crates/pq-xmss/src/lib.rs`, `crates/pq-xmss/src/signer.rs`: parameters, tweakable hash, ADRS, WOTS+,
  Merkle, digest, key derivation, unit tests.
- **[R3]** `programs/pq-wallet/src/`: entrypoint, state layout, errors, instruction handlers, `authorize`.
- **[R4]** `docs/REFERENCES.md`: verified ecosystem notes (SIMD-0385 feature-gate slots, SIMD-0461 and SIMD-0579
  status, Blueshift Vector and Falcon-512, Anza PoKoS and Quantumglow, live rent), read on 2026-12-15.
- **[R5]** `docs/DEVNET.md` (with `docs/devnet-evidence.json` and `docs/governance-evidence.json`): 36 Devnet
  transactions.
- **[R6]** `packages/sdk/src/constants.ts`, `client.ts`, `paymaster.ts`: rotation leaf and fallback leaves,
  regular actions per tree.
- **[R7]** `docs/SECURITY_REVIEW.md`: Solana Audit Skill structured review of commit `921c1ad`, with v0.3.1
  remediation.
- **[R8]** `README.md`: specification, relayer policy, benchmarks, limitations, roadmap.
- **[R9]** `docs/BUSINESS_PLAN.md` v1.1: roadmap context, registry eligibility, Squads positioning, product suite,
  licensing rationale.
- **[R10]** `docs/deployment.json`: program id, ELF size and SHA-256, SBPF version, deploy transaction.

### Solana Foundation, Anza and ecosystem

1. Solana Foundation, "Solana is going post-quantum," December 3, 2026.
   <https://solana.com/news/solana-is-going-post-quantum>. The page rate-limited automated fetches (HTTP 429)
   during development, so its dates were corroborated through [2][3].
2. crypto.news, "Solana post-quantum asset protection by March 2027."
   <https://crypto.news/solana-post-quantum-asset-protection-march-2027/>
3. Solana Compass, "Anza details Solana's post-quantum key registry and a Falcon-512 prototype."
   <https://solanacompass.com/news/anza-details-solanas-post-quantum-key-registry-and-a-falcon-512-prototype-that-averaged-18400-tps>
4. Solana Foundation, "Post-quantum update," December 14, 2026.
   <https://solana.com/news/post-quantum-update-december-14>
5. J. Creech, A. Fitzgerald, *SIMD-0385: Transaction V1 Format* (status: Activated).
   <https://github.com/solana-foundation/solana-improvement-documents/blob/main/proposals/0385-transaction-v1.md>
6. *SIMD-0461: Enabling Falcon signature verification as a syscall* (closed without merging, 2026-06-17).
   <https://github.com/solana-foundation/solana-improvement-documents/pull/461>
7. D. Rubin et al., *SIMD-0579: Keccak-p[1600] syscall* (status: Idea).
   <https://github.com/solana-foundation/solana-improvement-documents/blob/main/proposals/0579-keccak-p1600-syscall.md>
8. Unchained, "Anza's plan to kill Solana's durable nonces puts custodians on a six-month clock" (SIMD-0723).
   <https://unchainedcrypto.com/anzas-plan-to-kill-solanas-durable-nonces-puts-custodians-on-a-six-month-clock/>
9. R. Kniep, J. Sliwinski, R. Wattenhofer (Anza), "Quantumglow: Will Solana's performance survive quantum
   computing?", July 30, 2026. <https://www.anza.xyz/blog/quantumglow-will-solana%E2%80%99s-performance-survive-quantum-computing>
10. Anza, "Securing Solana against a powerful quantum adversary," April 27, 2026 (linked from [9]).
11. Anza / Solana Program Library, *ed25519-pokos-program* (Apache-2.0, not audited).
    <https://github.com/solana-program/ed25519-pokos-program>; prototype history in
    <https://github.com/anza-xyz/cryptography/tree/master/experimental/ed25519-pokos>
12. Blueshift, *solana-falcon512* (MIT, crate 0.2.1, not audited). <https://github.com/blueshift-gg/solana-falcon512>
13. Blueshift, *Vector* and PR #13 "Add Winternitz/XMSS rotation and ML-DSA-44."
    <https://github.com/blueshift-gg/vector>, <https://github.com/blueshift-gg/vector/pull/13>
14. D. Rubin, E. Cesena, "Falcon Verify on AVX-512: Speed Records," IACR ePrint 2026/1539.
    <https://eprint.iacr.org/2026/1539>
15. Solana Compass, "Squads approves a mainnet multisig transaction with ML-DSA-44 and Falcon-512 signers."
    <https://solanacompass.com/news/solana-post-quantum-update-squads-approves-a-mainnet-multisig-transaction-with-ml-dsa-44-and-falcon-512-signers>;
    Crypto Briefing, <https://cryptobriefing.com/squads-post-quantum-multisig-solana-mainnet/>
16. Solana Compass, "Altitude unveils asset defense framework for its Squads smart accounts as Squads targets a
    post-quantum rollout in early 2027."
    <https://solanacompass.com/news/altitude-unveils-asset-defense-framework-for-its-squads-smart-accounts-as-squads-targets-a-post-quantum-rollout-in-early-2027>

### Standards and cryptography

17. NIST, *FIPS 205: Stateless Hash-Based Digital Signature Standard (SLH-DSA)*, August 2024.
    <https://doi.org/10.6028/NIST.FIPS.205>
18. NIST, *FIPS 204: Module-Lattice-Based Digital Signature Standard (ML-DSA)*, August 2024.
    <https://doi.org/10.6028/NIST.FIPS.204>
19. A. Hülsing, D. Butin, S. Gazdag, J. Rijneveld, A. Mohaisen, *RFC 8391: XMSS: eXtended Merkle Signature
    Scheme*, IRTF CFRG, May 2018. <https://www.rfc-editor.org/rfc/rfc8391>
20. NIST, *SP 800-208: Recommendation for Stateful Hash-Based Signature Schemes*, October 2020.
    <https://doi.org/10.6028/NIST.SP.800-208>
21. NIST, *FIPS 180-4: Secure Hash Standard (SHS)*, August 2015. <https://doi.org/10.6028/NIST.FIPS.180-4>
22. A. Hülsing, "W-OTS+: Shorter Signatures for Hash-Based Signature Schemes," AFRICACRYPT 2013.
    <https://eprint.iacr.org/2017/965>
23. L. K. Grover, "A fast quantum mechanical algorithm for database search," STOC 1996.
    <https://arxiv.org/abs/quant-ph/9605043>
24. P. W. Shor, "Polynomial-time algorithms for prime factorization and discrete logarithms on a quantum
    computer," SIAM J. Comput. 26(5), 1997. <https://arxiv.org/abs/quant-ph/9508027>
25. NIST, *Submission Requirements and Evaluation Criteria for the Post-Quantum Cryptography Standardization
    Process* (security categories), December 2016.
    <https://csrc.nist.gov/CSRC/media/Projects/Post-Quantum-Cryptography/documents/call-for-proposals-final-dec-2016.pdf>
26. G. Brassard, P. Høyer, A. Tapp, "Quantum cryptanalysis of hash and claw-free functions," LATIN 1998.
    <https://arxiv.org/abs/quant-ph/9705002>

### Tooling and licenses

27. Solana Audit Skill, `solanabr/auditor-skill` v7.6.1. <https://github.com/solanabr/auditor-skill>
28. Business Source License 1.1. <https://mariadb.com/bsl11/>
29. Apache License 2.0. <https://www.apache.org/licenses/LICENSE-2.0>
30. Anza, *Pinocchio*. <https://github.com/anza-xyz/pinocchio>; *LiteSVM*. <https://github.com/LiteSVM/litesvm>

---

## Appendix A: claim provenance

| Claim in this paper | Value | Source |
|---|---|---|
| $n, w, \ell_1, \ell_2, \ell, h, L$ | 16, 16, 32, 3, 35, 6, 64 | [R2] constants + `parameters_are_consistent` |
| Signature / path / payload / header | 560 / 96 / 656 / 684 B | [R2], [R3] `AUTH_HEADER_LEN` |
| ADRS size; tweak and digest domains | 16 B; `SOLANA-PQ-WALLET/v2/tweak`, `SOLANA-PQ-WALLET-v2` | [R2] |
| Leaf 63 program-reserved; leaves 61-62 SDK fallbacks; 61 regular actions | as stated | [R3] `mod.rs`; [R6] `ROTATION_FALLBACK_LEAVES = 2`, `REGULAR_ACTIONS_PER_TREE` |
| State size and layout | 128 B, version 2 | [R3] `state.rs` |
| Rent (128 B) | 659,200 lamports | [R4] |
| Program size and hash | 34,584 B; `54c04daa…3bf1` | [R5], [R10] |
| Transaction sizes | 995 / 1,062 / 1,135 B (and others) | [R1] |
| Mean CU, headline actions | 42,728 / 41,813 / 43,567 | [R1] |
| Benchmark samples | 215 (sum of `samples`) | [R1] |
| Devnet transactions / rejected attacks | 36 / 5 | [R5] (36 unique explorer links, 5 rows "rejected as expected") |
| SIMD-0385 activation slots | 447,120,000 mainnet; 492,480,000 Devnet | [R4] |
| SIMD-0461 status | closed unmerged, 2026-06-17 | [R4] |
| Falcon-512 software CU | 174,931 (SHAKE256); 132,742 (TurboSHAKE256) | [R4] |
| Vector Winternitz / XMSS | 849 B, 36.2k CU / 1,037 B, 37.8k CU | [R4] |
| PoKoS | ~66 KB proof, ~1.8 s, ~5.6 GB, 25 `Verify` steps | [R4] |
| Roadmap dates | December 3, 2026; March 31, 2027 | [R8], [R9], [1]-[3] |
| Review: Critical / High / Medium | 0 / 0 / 5 (all mitigated in v0.3.1) | [R7] |
| Tests | 34 Rust + 52 SDK + 28 web = 114 | [R7] Appendix A |
| $V$ distribution | range [45, 510], mean 267.12, sd 30.25 | **Derived** (exact enumeration over the digit distribution, Section 4.7) |
| Byte accounting of the 995-B transfer; $n > 16$ size table; rent per byte | as stated | **Derived** from [R1], [R2], [R4] |

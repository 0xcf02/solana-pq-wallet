# Reference notes: Solana post-quantum ecosystem

Research notes from the links in [`references-links.md`](../references-links.md), read on 2026-12-15. They record
what each source says, with numbers, and what it means for this project. "Inference" marks conclusions that are
ours, not the source's. Sources change: verify a figure against its source before quoting it in user-facing docs.

## Summary for this project

| Topic | Source says | Impact on Solana PQ Wallet |
|---|---|---|
| Transaction size | SIMD-0385 (v1 format) frontmatter: **Activated**, max transaction **4,096 B** (was 1,232); feature gate active on mainnet and Devnet (verified below) | README, plan and hub copy updated: lattice signatures fit v1; n = 24/32 needs v1 support in the program, SDK and relayer, which are legacy-only today |
| Falcon-512 on chain | Blueshift `solana-falcon512`: pure-BPF verifier, **~175k CU** (SHAKE256), **~133k CU** (TurboSHAKE256), with no syscall | Falcon is verifiable today without a syscall. Only the transaction size limit blocked it, and v1 lifts that. |
| Hash-based competitor | Blueshift Vector: Winternitz 849 B / 36.2k CU, XMSS (256 sigs) 1,037 B / 37.8k CU, Keccak-256, DKKW25 target-sum | Closest prior art. Our WOTS+/XMSS: ~693 B ix data, ~43k CU mean, SHA-256, 64 leaves |
| Account migration | Anza PoKoS: STARK proof of knowledge of the Ed25519 seed, ~66 KB, ~1.8 s to prove, on-chain verifier **not written yet** | Complementary: PoKoS binds a PQ key to an existing address. Our wallet moves funds to a new PQ-controlled PDA |
| Keccak syscall | SIMD-0579 `sol_keccak_p1600`: 130 CU (24 rounds), 70 CU (12 rounds), status **Idea** | Would cut SHAKE cost for Falcon and ML-DSA by about two orders of magnitude. Not available yet. |
| Consensus | Anza Quantumglow: Alpenglow with hash-based "Ax" (XMSS-style) votes, same latency | Shows that Anza itself trusts stateful hash-based signatures |
| Falcon off-chain speed | ePrint 2026/1539 (Jump): Falcon-512 verify in 3.6 µs on Zen5 with AVX-512 | Validator-side cost argument for a Falcon precompile |

**Verified on 2026-12-15 (primary sources).**
- **SIMD-0385 v1 transactions (4,096 B) are active on both clusters.** Feature account
  `txv1aq4pp281K9um3tnPgkfX8UqtFT6wcVW3hNezGLL` (owner `Feature111111111111111111111111111111111111`) is activated
  at slot **447,120,000** on mainnet-beta (epoch 1035) and at slot **492,480,000** on Devnet (epoch 1140), read
  with `getAccountInfo`. The SIMD-0385 frontmatter says `Activated`. SIMD-0296 ("Larger Transaction Size", which
  first proposed 4,096 B) is still in `Review`, so cite SIMD-0385 for the live limit.
- **The Falcon proposal is SIMD-0461** ("enabling falcon signature verification as a syscall", PR #461 by zz-sol,
  first a precompile, retitled to a syscall). It was **closed without merging on 2026-06-17**. SIMD-0416 is not a
  Falcon proposal (PR #416 adds a feature key for SIMD-0387), so every "SIMD-0416" reference is wrong.
- SIMD-0759 ("Typed Transaction Signers") exists as an **open, unmerged** PR.
- Live rent (`getMinimumBalanceForRentExemption`, mainnet and Devnet): 128 B = **659,200** lamports, 165 B (token
  account) = **754,475** lamports.

**Second pass, 2026-12-15 (v0.4.0; primary sources only).**
- **Foundation posts** were read from their sources in `solana-foundation/solana-com`
  (`apps/media/content/posts/solana-is-going-post-quantum.mdx`, published 2026-12-03, and
  `post-quantum-update-december-14.mdx`, 2026-12-14), because solana.com returns HTTP 429 to automated reads.
  Milestones table: "Recovery-key native program | Q1 2027", "SIMD-0579 Keccak-p1600 syscall | Q1 2027",
  "Quantumglow mainnet activation | End of 2027"; "SIMD-0579 reduces the cost of post-quantum signatures by
  half"; "For keys imported without a seed, a separate migration path will be detailed soon". December 14: Squads
  "has a working Falcon-512 signing implementation on Solana mainnet", ML-DSA "currently in devnet"; SIMD-0759
  (typed transaction signers, PQ fee payment), SIMD-0742 (8,192-byte v1), SIMD-0714.
- **SIMD-0579** file still says `status: Idea`, no feature key (last commit 2026-11-27).
- **SIMD-0742** merged 2026-11-30 as `status: Draft`; **SIMD-0759** and **SIMD-0714** are open pull requests.
- **PQ Key Registry** (`solana-program/pq-key-registry`, README and `docs/PROTOCOL.md` at `0bf08a2`): status demo,
  no program id, not audited; default key set ML-DSA-44 + FN-DSA-R3-512 + SLH-DSA-SHA2-128s; Q-day = halt,
  snapshot restore, patched validators (not in the repository); a tree is 1-of-n; "PDAs may not register";
  post-Q-day spend 1.8 KB (FN-DSA) to 8.1 KB (SLH-DSA); no PoKoS in protocol v1. **PR #28** (merged
  2026-12-11T23:58:05Z): imported keys (HSM) and passphrase locks for wallets without a readable seed.
- **Altitude / Squads** (`altitude.xyz/blog/asset-defense-framework`, updated 2026-12-07): Falcon-512 working on
  mainnet, ML-DSA being added, "target design combines lattice-based and hash-based cryptography across member
  authentication and recovery", "broader production rollout in early Q1 2027".
- **Squads v4** (GitHub README, `proposal_vote.rs`, `vault_transaction_execute.rs`, IDL): members are checked as
  `Signer`s (no PDA restriction); time lock in seconds enforced at execution; mainnet program
  `SQDS4ep65T869zMMBKyuUq6aD6EgTu8psMjkvj52pCf` has **no upgrade authority** (read on chain); AGPL-3.0.
- **RFC 8554** (Appendix F vectors), **RFC 9858** (SHA-256/192 sets; errata 8749 verified, 8896 reported),
  **NIST SP 800-208** §8.1 (HSM-only key generation and signing at FIPS 140 Level 3, no key export, persist the
  leaf index before releasing a signature), **Thales TCT white paper** (January 2024; Luna T-Series 7.13.0 LMS and
  HSS, June 2023).
- Not read and not relied on: IACR ePrint 2026/1539 (HTTP 403), the x.com post, news-site articles.

---

## 1. SIMD-0385: Transaction V1 format

Source: <https://github.com/solana-foundation/solana-improvement-documents/blob/main/proposals/0385-transaction-v1.md>
(authors jacobcreech, apfitzge; created 2025-10-24; status `Activated`; the `feature:` field is still the template
placeholder).

- Version byte `129` (`0x81`). Layout: `VersionByte u8 | LegacyHeader 3×u8 | TransactionConfigMask u32 |
  LifetimeSpecifier [32] | NumInstructions u8 (≤64) | NumAddresses u8 (≤64) | Addresses N×32 |
  ConfigValues popcount(mask)×4 | InstructionHeaders N×4 | InstructionPayloads | Signatures N×64`.
- Instruction header: `ProgramAccountIndex u8, NumInstructionAccounts u8, NumInstructionDataBytes u16`.
- Signatures come last. `Signatures[i]` signs everything before the signature field. They are still 64-byte
  Ed25519, with no algorithm tag.
- Config mask replaces Compute Budget instructions: bits 0+1 priority fee (u64 lamports, both bits required), bit 2
  CU limit (u32), bit 3 loaded-accounts-data-size limit (u32), bit 4 heap size (u32, a multiple of 1 KiB in
  32-256 KiB). In v1, ComputeBudget instructions are ignored for configuration but still run as no-ops.
- **Max size 4,096 B** (was 1,232). Signatures ≤12, accounts ≤64, instructions ≤64.
- **No address lookup tables** in v1.
- Behavior change: when bit 3 is unset, the loaded-accounts-data-size limit defaults to 0, which the cost model
  treats as 32 KiB (it was 64 MiB).
- Size formula (derived): `42 + 32·addresses + 4·popcount(mask) + 4·instructions + Σ(accounts+data) + 64·signers`.

Inference for this project:
- ML-DSA-44 (2,420 B) and Falcon-512 (666 B) signatures fit in v1 instruction data. Falcon wire public keys
  (897 B) need to be stored in an account or sent by hash.
- Larger WOTS+/XMSS parameters (n = 24/32, taller trees) fit in v1.
- v1 has no ALTs, so the Jupiter-in-one-Execute limit (≤6 inner accounts) changes shape: more bytes, but every
  account costs a full 32 B.
- The PoKoS interface source states that v1 transactions are "active on mainnet since epoch 1035" (it cites
  SIMD-0296). Verified on chain on 2026-12-15: the feature gate is active at mainnet slot 447,120,000 (epoch 1035)
  and Devnet slot 492,480,000 (see the summary).

## 2. Blueshift `solana-falcon512`

Source: <https://github.com/blueshift-gg/solana-falcon512> (MIT, crate `solana-falcon512` 0.2.1, not audited).

- `no_std`, allocation-free Falcon-512 **verifier only** (no keygen or signing). Compressed signatures only
  (header `0x39`).
- Constants: `FALCON_512_PUBKEY_LEN = 897`, `FALCON_512_SIGNATURE_LEN = 666` (1 header + 40 nonce + 625),
  `FALCON_512_PREPARED_PUBKEY_LEN = 1024` (512 × LE u16, NTT domain), `Q = 12289`, `L2_BOUND = 34_034_726`.
- API: `Falcon512Pubkey<TURBO>`, `Falcon512PreparedPubkey<TURBO>`, `Falcon512Signature`,
  `signature.verify(msg, &pubkey) -> bool`, `signature.verify_with_prepared(msg, &prepared) -> bool`,
  `pubkey.try_prepare_pubkey()` (runtime) / `prepare_pubkey()` (const, for keys baked in at build time).
- Hash-to-point: SHAKE256(nonce ‖ message), with no domain prefix. `TURBO = true` uses TurboSHAKE256 (D = 0x1f),
  which is nonstandard and needs a matching signer. Depends on crate `solana-shake` 0.1.1. Neither program
  source calls a syscall.
- **CU** (cargo-build-sbf 4.2.0, platform-tools v1.56, `--arch v3`, Mollusk 0.15.1, 41-byte message, prepared
  key): SHAKE256 **174,931**; TurboSHAKE256 **132,742**. This exceeds the 200k default only with overhead, so
  request a CU limit.
- Example program: a raw entrypoint with no accounts. Mode byte 0 (SHAKE), 1 (Turbo), 2 (runtime wire key,
  ≥1,564 B and too big for a legacy transaction). It embeds a **public test keypair**, so do not deploy it as is.
  It has no replay protection.
- Footguns (README): the key does not encode the hash mode, so bind the mode to the key. There is no domain
  separation. Signatures are randomized, so do not dedupe by signature bytes. A well-formed key is not proof of
  keygen.
- Security: NIST level 1 (~128-bit classical, ~117-bit PQ).
- Blueshift (<https://blueshift.gg/>) is a Solana education and research group whose open-source work includes
  these verifiers and Vector.

## 3. Blueshift Vector and PR #13

Sources: <https://github.com/blueshift-gg/vector>, <https://github.com/blueshift-gg/vector/pull/13> (MIT).

- Vector is "Offline Solana transaction signing without durable nonces". An account is a PDA controlled by any
  signature scheme. Each scheme is a separate **verifier program**, and the program ID identifies the scheme.
- Flow: the signer signs `message = hash(tx, nonce)` off chain. A relayer sends `Verify` (the verifier checks
  the signature), then `Advance` (Vector checks the digest matches this transaction at the current nonce and sets
  `nonce = message`), then `Passthrough` (runs the approved instructions with the PDA as signer). A signature
  cannot be reused.
- Digest: `SHA256(buffer[..sig_start] ‖ nonce ‖ identity ‖ buffer[sig_end..])`.
- Vector program ID `vectorcLBXJ2TuoKuUygkEi6FWqvBnbHDEDWoYamfjV`. The README says Vector 2.0 is **not deployed**
  and its audit is not complete. Several verifier IDs are placeholders.
- README cost table (one signer's Verify and Advance, Mollusk):

  | Scheme | Key | Sig | CU |
  |---|---:|---:|---:|
  | Ed25519 | 32 B | 64 B | 4.8K |
  | ML-DSA-44 (FIPS 204) | 1,312 B | 2,420 B | 260K |
  | Falcon-512 | 897 B | 666 B | ~174K |
  | Winternitz (1 sig/key) | 41 B | 849 B | 36.2K |
  | XMSS (256 sigs/key) | 41 B | 1,037 B | 37.8K |
  | MAYO-2 | 2,928 B | 239 B | 429K |
  | secp256k1 / EIP-191 | 33 / 20 B | 64 / 65 B | 71.0K / 26.5K |

- PR #13 "Add Winternitz/XMSS rotation and ML-DSA-44" (author L0STE, merged 2026-10-09, no reviews,
  "live-cluster validation remains outstanding"):
  - Winternitz and XMSS use the **DKKW25** constructions (crate `solana-winternitz`, target-sum encoding,
    **Keccak-256**). The XMSS variant is **not RFC 8391 compatible**.
  - Account (Winternitz/XMSS), 106 B: `nonce[32] ‖ bump[1] ‖ identity[32] ‖ current_public_key[41]`, with
    `identity = sha256(initial_pk)`, which is the PDA seed and stays fixed when the key rotates.
  - Rotation: `Advance(sig by current key)`, then `Passthrough([Rotate(next_pk), ...actions])`. The program does
    **not** track spent keys and does not require the new key to differ from the old one.
  - ML-DSA-44 account, 21,892 B: `nonce ‖ bump ‖ pk[1312] ‖ pad[3] ‖ prepared_key[20544]`, built by
    `Initialize` + 2× permissionless `Expand` (discriminator 6, +10,240 B each). Registration costs about 1.1M CU
    and verification about 264K CU. It **requires v1 transactions**.
  - Discriminators (inferred from a code comment): 0-4 shared, 5 = Rotate (rotating schemes), 6 = Expand.
  - The current README describes cross-scheme `Migrate` (Initialize on an existing account, signed by its
    current key).

Inference, compared with this project: both projects use the same pattern (PDA + hash-based one-time key +
on-chain nonce/state + CPI). Our differences are SHA-256 via the native syscall instead of Keccak-256, a 64-leaf
Merkle tree with on-chain leaf tracking, hybrid Ed25519 guardian, upgrade-authority governance, and fitting in
legacy 1,232-B transactions. Vector's differences are a per-scheme verifier-program split, Falcon and ML-DSA
already integrated, and the relayer model.

## 4. Anza ed25519 PoKoS (Proof of Knowledge of Seed)

Sources: <https://github.com/anza-xyz/cryptography/tree/master/experimental/ed25519-pokos> (now a stub that
points to <https://github.com/solana-program/ed25519-pokos-program>, Apache-2.0, "not audited").

- Statement `(commit_of_seed, public_key, context)`. The prover knows a 32-byte seed with:
  - `commit_of_seed = SHA512(pad32("ed25519-pokos/commit/v1") ‖ seed)`
  - `scalar = clamp(SHA512(seed)[0..32])`, `public_key = scalar·B` (RFC 8032)
- `context` (32 B) seeds Fiat-Shamir and is meant to hold a hash of the new PQ key. It is "a placeholder for now".
- Proof system: a Plonky3 STARK (p3 `=0.9.0-rc.2`, KoalaBear field, HidingFriPcs, so zero-knowledge). Hash-based
  and therefore PQ-plausible. "100 bits of conjectured security".
- Prover (Apple M-series), default blowup 10: proof **~66 KB**, **~1.8 s**, **~5.6 GB** peak memory. The native
  verifier takes ~75 ms.
- Wire format: `"EPKOS001" ‖ commit[64] ‖ pk[32] ‖ context[32] ‖ proof_len u64 BE ‖ proof` (max 1 MiB).
- On-chain design (interface only; **the program and verifier are placeholders**): proof buffer account
  (171 B header + 96 KiB scratch + proof), `WriteProof` chunks (≤3,671 B, which assumes 4,096-B v1
  transactions), then **25 `Verify` steps** at a 1.4M CU budget each, then a `ProofContextState` receipt
  (`proof_type = 1`) for other programs to read. Instructions: 0 CloseContextState, 1 InitializeProofBuffer,
  2 WriteProof, 3 Verify{step}, 4 CloseProofBuffer. Dev program ID `6HSAon87h7LnQkpEVi4pYJdpkzvWZntE9c1gw8EG1NB2`.
- Anza's April 2026 post describes the earlier prototype (anza-xyz/cryptography PR #10) as producing about
  400 kB in about 55 ms.

Inference: PoKoS keeps the address and is the basis of the native "PQ Key Registry". It needs the raw 32-byte
seed, and it protects only where the runtime or consumers stop accepting legacy Ed25519 signatures. Our wallet
does not depend on that.

## 5. SIMD-0579: Keccak-p[1600] syscall

Source: <https://github.com/solana-foundation/solana-improvement-documents/blob/main/proposals/0579-keccak-p1600-syscall.md>
(David Rubin (Jump) and others; created 2026-07-08; status **Idea**; no feature gate).

- `sol_keccak_p1600(state: *mut u64, rounds: Rounds) -> u64`, where `Rounds::Turbo = 12` and `Rounds::Full = 24`.
  It permutes 25 LE u64 lanes (200 B) in place. Lane `A[x,y] = state[x + 5y]`. The state must be 8-aligned.
  Any error aborts the VM.
- Cost `10 + 5·rounds`: **130 CU** (24 rounds), **70 CU** (12 rounds). A BPF implementation costs ~12k / ~6k CU.
- Exposes only the bare permutation, so callers build SHAKE256, TurboSHAKE, KT128/256 and Merlin themselves. A
  dedicated `sol_shake256` was rejected. The SIMD does not mention signatures, but inference: hash-to-point
  dominates Falcon's cost, and SHAKE dominates ML-DSA's.

## 6. Anza: Quantumglow (and "Securing Solana against a powerful quantum adversary")

Sources: <https://www.anza.xyz/blog/quantumglow-will-solana%E2%80%99s-performance-survive-quantum-computing>
(Kniep, Sliwinski, Wattenhofer; 2026-07-30) and the linked April 27, 2026 post (Resnick, Kim).

- Threat surfaces: accounts (the address is the Ed25519 key), shred signatures (Turbine/Rotor), Alpenglow BLS
  votes, and user programs that use EC syscalls. **Fee payers stay drainable** without protocol changes, because
  vault programs cannot pay fees. Stake and vote accounts must migrate.
- Risk estimate: a **3-5%** chance of a CRQC breaking ECDLP-256 within 5 years. Google's 2026 estimate is
  <1,200-1,450 logical qubits and <500k physical qubits.
- Account plan (April): seed-knowledge proof (Baldimtsi/Chalkias/Roy 2025, i.e. PoKoS), address versioning with
  public-key-hash indexing, and **Falcon** as the account scheme ("~10× Ed25519"). SIMD-0296/0385 for 4,096 B
  transactions and **SIMD-0461** for a Falcon precompile. Quantum vaults are "not a substitute" for protocol
  changes.
- Quantumglow (July): replaces BLS votes with **Ax**, an "Alpenglow XMSS" hash-based scheme with one-time keys
  exchanged in advance (so no Merkle paths in signatures). Per-shred signatures are replaced by one block
  commitment plus symmetric authentication. Certificates are local-only, and a new "approval" message is used.
  Same fast-finalization latency as Alpenglow (80% stake). No CU or TPS numbers.
- Falcon-512 = 666 B, "the smallest option on track to standardization".

Inference: for our pitch, Anza chose stateful hash-based signatures for consensus, and it lists vaults as a
user-level complement whose limit is fee payers. Our relayer and hybrid fee payer address that limit.

## 7. ePrint 2026/1539: "Falcon Verify on AVX-512: Speed Records"

Source: <https://eprint.iacr.org/2026/1539>. The page returned HTTP 403 to automated fetches. Details come from
search results, not the paper itself.

- Authors David Rubin and Emanuele Cesena (Jump Crypto). Received 2026-07-27, approved 2026-07-30. Open-source
  code.
- Falcon-512 verify in **3.6 µs** on one AMD Zen5 core, about 2.6× an optimized baseline. Uses 32-bit
  Barrett-style arithmetic instead of 16-bit Montgomery, plus Shoup-Harvey precomputed multipliers.
- Hash-to-point (Keccak) becomes the bottleneck, so the paper proposes a nonstandard variant using **KTP256**
  (KangarooTwelve-based XOF, parallel squeeze). This relates to SIMD-0579's 12-round option and to
  `solana-falcon512`'s TURBO mode.

## 8. Not read

- <https://x.com/gansersol/status/2110056332023714037>: the fetch was blocked by this session's permission
  policy. Paste the post text to include it.
- Line 19 of `references-links.md` repeats line 9 (the Quantumglow post).

## Sources added in v0.5.0 (read 2026-12-16)

- **Blueshift Vector**, README at commit `4a6177e` (2026-12-13): "Vector 2.0 is not deployed and no audit of it is
  complete. The addresses of secp256k1, EIP-191 and Winternitz are placeholders." Each verifier lives in its own
  repository (`vector-falcon512` at `15c2bf6`, `vector-mldsa44` at `295b711`, `vector-winternitz` at `eb6d837`,
  `vector-xmss` at `c8b05c9`); the Vector repository carries their builds in `tests/verifiers/`. README cost table
  (one signer's Verify and Advance, Mollusk): Ed25519 4.8K, ML-DSA-44 260K (2,420 B signature, 1,312 B key),
  Falcon-512 about 174K (666 B, 897 B key), Winternitz 36.2K (849 B), XMSS 37.8K (1,037 B, 256 signatures per key),
  MAYO-2 429K. **On chain** (`docs/ecosystem-onchain.json`): no program at the Vector id on Devnet or mainnet; the
  Falcon-512, ML-DSA-44 and XMSS verifiers are deployed on both, upgradeable by one system-owned key `b1ueHz…`.
- **Squads and Vector.** No source we read says Squads tested a Vector PDA as a multisig member: code search of the
  Squads-Protocol organization (v4, smart-account-program) for Vector's program id and for "vector", Vector's
  issues, and Altitude's framework page (updated 2026-12-07, which mentions neither Blueshift nor Vector). The
  composition was tested here instead (`docs/vector-squads.json`).
- **PQ Key Registry**, `docs/PROTOCOL.md` (last changed at `0bf08a2`, repository at `359cd0b`), lines 195-199: "Any
  committed key can spend alone, so a tree is 1-of-n over its keys. Committing one key per party of a threshold
  wallet lets each party spend alone. A wallet that needs a threshold after Q-day keeps it in a multisig program
  whose members each register, or holds its imported key under a custody scheme that enforces the threshold itself."
  Line 593: "A PDA signs only through CPI, so PDAs may not register."
- **Agave**, commit `0562f087` (2026-12-16), `runtime/src/stake_weighted_timestamp.rs`: the clock's unix timestamp is
  the stake-weighted median of vote timestamps, bounded since the epoch start to `MAX_ALLOWABLE_DRIFT_PERCENTAGE_FAST
  = 25` percent faster and `MAX_ALLOWABLE_DRIFT_PERCENTAGE_SLOW_V2 = 150` percent slower than the PoH estimate
  (`runtime/src/bank.rs` passes both). Basis for counting the escape delay in seconds (whitepaper Section 8.4).
- **Loader-v3 `ExtendProgram` minimum**, measured in LiteSVM (`upgrade_rehearsal.rs`): "ExtendProgram requires a
  minimum of 10240 additional bytes or to extend to maximum size".

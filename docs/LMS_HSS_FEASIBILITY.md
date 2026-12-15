# Feasibility study: HSM-held signing keys through an on-chain HSS/LMS verifier

| | |
|---|---|
| Question | Can signing for a Solana PQ Wallet move into a hardware security module (gap 8 of the v0.4.0 review)? |
| Status | Feasibility study with a measured prototype. **Not integrated into the wallet program. No HSM was used.** |
| Date | 2026-12-15 |
| Artifacts | `crates/lms-verify` (verifier + reference signer), `programs/lms-bench` (benchmark-only program), `tests/integration/tests/lms_bench.rs` (generator), `docs/lms-benchmarks.json` (results), `crates/lms-verify/tests/vectors.json` (RFC vectors, extracted by `scripts/extract-lms-vectors.py`) |

## 1. Answer

**Yes, on v1 transactions, at about 1.7 times the compute cost of today's wallet.** A standard HSS/LMS
signature with the SHA-256/192 parameter sets of NIST SP 800-208 and RFC 9858 verifies on chain with
`sol_sha256` for **72,522 CU** (mean, `LMS_SHA256_M24_H10` / `LMOTS_SHA256_N24_W4`, 1,024 signatures per
key) or **83,032 CU** (`M24_H20` / `N24_W4`, about one million signatures per key, RFC 9858 vector A.4).
The signatures are 1,504 and 1,744 bytes, so they need v1 transactions (SIMD-0385, 4,096 B). A two-level
HSS key with an offline root (the layout HSM vendors describe for redundancy) costs 147,966 CU and a
3,052-byte signature. The current wallet action costs 42,180 CU (`docs/benchmarks.json`).

W = 8 parameter sets give smaller signatures (904 B, which fits a legacy transaction) but cost 409,804 to
590,861 CU per verification, and a two-level W = 8 key costs about one million CU. W = 1 and W = 2 do
not fit a 4,096-byte transaction and are refused by the prototype.

## 2. Why the current design cannot use an HSM

The wallet's WOTS+ construction (whitepaper Section 4) is RFC 8391- and FIPS 205-*style* but not
byte-compatible with any standard. No HSM implements it, and none is likely to. Its keys derive from a
32-byte master seed held in software (browser extension storage, mobile secure storage, or a file).

NIST SP 800-208, Section 8.1 (read 2026-12-15, <https://doi.org/10.6028/NIST.SP.800-208>), sets the bar
that institutional custody of stateful hash-based keys is measured against:

- key generation and signature generation "shall only be validated for use within hardware
  cryptographic modules", validated at FIPS 140-2 or FIPS 140-3 **Level 3** or higher;
- the module "shall not allow for the export of private keying material";
- before it exports a signature, the module "shall increment the leaf index of the private key (q in
  LMS ...) and shall store the incremented leaf index value in nonvolatile storage".

A software seed meets none of these. The SP 800-208 schemes are LMS/HSS and XMSS/XMSS^MT, so the
realistic path to HSM custody is a second, standard signature scheme on the verifier side, not an HSM
that runs this project's WOTS+.

## 3. What HSMs offer (sources read)

| Vendor / product | Claim | Source | Not verified |
|---|---|---|---|
| Thales Luna T-Series | "In June 2023, Thales TCT released support for LMS mechanisms, along with its multi-tree variant HSS, in all Luna T-Series hardware security modules (HSM) starting in version 7.13.0"; a Functionality Module adds it to existing Luna 7 HSMs; "compliant with SP 800-208 and PKCS#11 v3" | Thales TCT white paper "Quantum-Resistant Code Signing Secured by Hardware Security Modules" (January 2024), pp. 2-4, <https://www.thalestct.com/wp-content/uploads/2024/01/quantum-resistant-code-signing-wp-1-18-24.pdf> | Which LM-OTS/LMS parameter sets are supported, in particular SHA-256/192; FIPS 140 certificate coverage of LMS |

The same white paper describes the redundancy pattern SP 800-208 forces: private keys cannot be
exported, cloned or backed up, so redundancy comes from several independent root keys, or from a
two-tier hierarchy (a root tree of height 5 certifying signing trees of height 10 spread over four HSMs).

We did not survey other vendors. Support in other HSM product lines must be confirmed from each
vendor's documentation and FIPS 140 certificate before a design depends on it.

## 4. Measurements

LiteSVM 0.18.4, `programs/lms-bench` (SHA-256 `07a1a135…abfd`), v1 transactions with a
1,400,000-CU limit. Instruction data carries the public key, a 32-byte message and the signature; in a
wallet the public key would live in the state account, so a real transaction is about 52 bytes smaller.
Seeded signatures come from the reference signer in `crates/lms-verify` (16 samples per L = 1 row,
4 per L = 2 row); RFC rows are single published vectors. Source: `docs/lms-benchmarks.json`.

| Case | Signature (B) | Tx (B) | CU min | CU mean | CU max |
|---|---:|---:|---:|---:|---:|
| HSS L=1, M24 H10, N24 **W4** | 1,504 | 1,774 | 65,600 | **72,522** | 78,380 |
| HSS L=1, M24 H20, N24 W4 (RFC 9858 A.4) | 1,744 | 2,013 | 83,032 | 83,032 | 83,032 |
| HSS L=1, M24 H10, N24 W8 | 904 | 1,174 | 409,804 | 516,177 | 590,861 |
| HSS L=1, M24 H5, N24 W8 (RFC 9858 A.1) | 784 | 1,050 | 444,754 | 444,754 | 444,754 |
| HSS L=1, M32 H10, N32 W4 (SHA-256/256) | 2,512 | 2,790 | 85,163 | 93,786 | 104,866 |
| HSS L=1, M32 H10, N32 W8 (SHA-256/256) | 1,456 | 1,734 | 572,594 | 663,342 | 795,967 |
| HSS L=2, M24 H10/H10, N24 **W4** | 3,052 | 3,322 | 142,109 | **147,966** | 154,882 |
| HSS L=2, M24 H10/H10, N24 W8 | 1,852 | 2,122 | 892,301 | 955,668 | 1,000,938 |
| HSS L=2, M32 H5, N32 W8 (RFC 8554 TC1) | 2,644 | 3,052 | 1,254,566 | 1,254,566 | 1,254,566 |
| HSS L=2, M32 H10 W4 over H5 W8 (RFC 8554 TC2) | 3,860 | 4,237 | does not fit a v1 transaction | | |

For comparison (`docs/benchmarks.json`, `docs/benchmarks-n24.json`): the wallet's WOTS+ SOL transfer
costs 42,180 CU mean at n = 16 (995 B legacy) and 64,095 CU at n = 24 (1,727 B, v1), each including the
state update and the CPI that the LMS rows above do not perform.

**Why W = 4.** An LM-OTS chain step hashes `I || q || i || j || tmp`, 47 bytes at n = 24, which is one
SHA-256 block, so cost scales with the number of chain steps the verifier computes: about
`p (2^w - 1) / 2`, or 51 x 7.5 = 383 for W = 4 against 26 x 127.5 = 3,315 for W = 8. The ninefold
difference in hashes matches the measured sevenfold difference in CU (**Derived**).

## 5. Correctness evidence

- The verifier accepts all four SHA-256 vectors of RFC 8554 Appendix F and RFC 9858 Appendix A
  (`tests/rfc_vectors.rs`), and rejects a changed message, root, truncated signature, and one flipped bit
  in every 97th signature byte.
- The reference signer regenerates RFC 8554 Test Case 2 (both HSS levels) and RFC 9858 A.1 **byte for
  byte** from their published seeds (RFC 8554 Appendix A key derivation).
- On chain, every vector that fits verifies and a one-bit change fails (`lms_bench.rs`).
- RFC 9858 errata: 8749 (verified) relabels A.3 as SHAKE256/256, which is why A.3 is not used; 8896
  (reported) concerns ASCII annotations only, and the extraction reads only the hex columns.

## 6. Integration design (not implemented)

1. **Key.** The state account stores an HSS public key (`L || type || otstype || I || T[1]`, 52 bytes at
   m = 24) in place of, or beside, the WOTS+ root.
2. **One-time state on chain.** The HSM increments `q` before it releases a signature (SP 800-208 §8.1),
   so leaves are used in order. The program stores the last accepted `q` and requires a strictly greater
   one, instead of a 64-bit bitmask that cannot cover 2^10 to 2^20 leaves. Skipped leaves are burned
   implicitly, so the leaked-signature problem of gap 9 is closed by any later signature.
3. **Message.** The HSM signs the same 32-byte wallet-bound intent digest as the WOTS+ path (program,
   state, wallet, epoch, expiry, tag, body), so replay and binding properties carry over.
4. **Expiry.** As in protocol v3, mandatory and bounded, because a signature that failed on chain can
   still land later until a higher `q` lands or it expires.
5. **Redundancy.** Keys cannot be cloned, so a wallet needs several HSS roots (1-of-N, or M-of-N through
   a Squads multisig whose members are PQ wallets: `tests/integration/tests/squads.rs`) or a two-level key
   with signing trees in several HSMs (147,966 CU at W = 4).
6. **Size.** 1.5-3.1 KB signatures need v1 transactions; the SDK v1 builder exists since v0.4.0.

## 7. Limits of this study

- No HSM was exercised. PKCS#11 interoperability, parameter-set coverage (SHA-256/192 in particular),
  signing latency and HSM state handling are untested.
- The verifier is a prototype: no CAVP/ACVP validation, no audit, no SHAKE256 parameter sets, and W = 1
  and W = 2 are not supported.
- CU figures come from LiteSVM 0.18.4. Devnet costs were not measured for LMS.
- NSA CNSA 2.0 guidance on LMS parameter choices was reported by secondary sources only and is not
  relied on here.

## 8. Recommendation

Add HSS/LMS (SHA-256/192, W = 4) as a second authorization scheme in a future program version, keyed
by a scheme byte in the state, with an on-chain monotone `q`. It is the only path in this design to keys
that never exist outside a FIPS 140 Level 3 module, which is what institutional custody policies built
on SP 800-208 require. Track it as roadmap item "LMS/HSS authorization (HSM custody)".

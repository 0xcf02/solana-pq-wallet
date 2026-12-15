# Demo script: Solana PQ Wallet (about 3 minutes)

Recorded on the production site, Devnet, fee payer set to **Relayer**. No faucet is needed for
this path. Total keys used: about 6 of 61.

## Before recording

- Rehearse once with a throwaway wallet, then record with a fresh one (Security → New wallet).
  The relayer allows 3 sponsored wallet creations and 3 drips per IP per hour: rehearse at most twice.
- Keep two tabs open: the wallet and Solana Explorer (Devnet).
- Do the **Replay** attack within 2 minutes of the send. After that the signature expires, and the
  rejection reads `SignatureExpired` instead of `LeafAlreadySpent`. That is still a rejection, but it
  shows a weaker point.
- Skip the **Test token** path: minting needs the gas burner funded at faucet.solana.com.

## Shots

| # | Time | Screen | Action | Say |
|---|------|--------|--------|-----|
| 1 | 0:00-0:15 | Landing `/` | Paste a well-known program id into Authority Quick-Scan, run it. | "Every Solana program and wallet today is controlled by an Ed25519 key, which a quantum computer breaks. This scan shows who controls a program's upgrades." |
| 2 | 0:15-0:30 | Launch Wallet | Create wallet. Point at the address and the **Relayer** toggle. | "This wallet has no Ed25519 key. It is a program-owned address controlled by 64 one-time hash-based keys (WOTS+ in a Merkle tree)." |
| 3 | 0:30-0:45 | Wallet | **Initialize & Fund**. Wait for the Activity entries. | "Initialize writes the Merkle root on chain. The relayer pays the fee and sends 0.02 Devnet SOL. It can delay a transaction but cannot change or steal anything." |
| 4 | 0:45-1:10 | Send → SOL | Leave recipient blank, amount 0.01, **Sign with PQ key & send**. Point at the Last PQ transaction card, then Key health 60 / 61. Open the tx in Explorer. | "One post-quantum signature: 560 bytes, plus a 96-byte proof that the key belongs to the tree. It fits in one normal Solana transaction. One key is now spent forever." |
| 5 | 1:10-1:35 | Attack Lab | **Replay** → `LeafAlreadySpent`. **Tamper** → `InvalidSignature`. | "An attacker replays the same signature: rejected, the key is spent. Then they change the payload and points it at an unused key: rejected, the signature no longer matches." |
| 6 | 1:35-2:00 | Security | **Enable** hybrid guardian. Back to Attack Lab → **Drop the guardian** → `GuardianSignatureMissing`. | "Hybrid mode: every action needs the PQ signature AND a classical co-signature. A valid PQ signature alone is now refused." |
| 7 | 2:00-2:15 | Security | **Rotate**. Badge goes to Epoch 1, Key health back to 61 / 61. | "When keys run low, rotate: a fresh tree of 64 keys, signed by the old one. Same address, same funds." |
| 8 | 2:15-2:40 | Governance | Show Governed demo program (authority is a PQ wallet, read live) and its **PQ upgrade tx**. Then **Create** a buffer and **Close** it. | "The same wallet can own a program's upgrade authority. This program on Devnet was upgraded with a post-quantum signature." |
| 9 | 2:40-3:00 | Specs / GitHub | Show the Devnet proof links (`docs/DEVNET.md`), then the v0.4.0 release (extension, whitepaper). | "59 Devnet transactions back every claim, and the wallet program itself is now upgradeable only with a post-quantum signature plus a guardian. Extension and mobile app use the same SDK. Open source, release v0.4.0." |

## If something fails

- `rate limited` on Initialize or drip: wait, or switch to **Gas burner** and fund it at faucet.solana.com.
- `SignatureExpired` on Replay: send again, then replay right away.
- `no unspent leaf to forge` on Tamper: rotate the root first (only after many actions).

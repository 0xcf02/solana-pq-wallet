# X (Twitter) launch thread

Replace `<HUB_URL>` with the Vercel URL before posting. Every post is under 280 characters.

---

**1/**
Solana's roadmap targets post-quantum protection for mainnet assets by March 31, 2027.

Your SOL can be post-quantum today.

Introducing Solana PQ Wallet: a persistent, rotatable Merkle-Winternitz smart wallet, live on Devnet. 🧵

#quantum- @solana

**2/**
The problem: every Solana address is an Ed25519 public key. A large enough quantum computer running Shor's
algorithm recovers the private key from it, and addresses are public forever.

Lattice signatures (ML-DSA-44 = 2,420 B) don't fit a 1,232 B transaction.

**3/**
Our answer is hash-based crypto, verified on chain with Solana's native sol_sha256 syscall:

• WOTS+ n=16, w=16 (SLH-DSA-128 parameters)
• 560 B signature + 96 B Merkle proof
• ~40k CU mean per spend
• largest tx: 1,046 B (SPL transfer)

**4/**
Unlike single-use Winternitz vaults, the address never changes:

• 64 one-time keys per Merkle root
• u64 bitmask burns each leaf (replays fail on chain)
• rotate_root installs a fresh tree from the same seed, forever

**5/**
It's a real wallet:

✅ SOL
✅ SPL Token + Token-2022
✅ Arbitrary CPIs signed by the wallet PDA (DeFi, DAOs, program upgrade authority)

An ephemeral Ed25519 "gas burner" only pays fees and has zero authority over funds.

**6/**
Ship list:

• Pinocchio program (31 KB SBPFv3)
• TypeScript SDK @0xcf02/solana-pq
• Chrome/Brave extension (Wallet Standard), a one-click .zip
• Expo mobile app (iOS/Android)
• Devnet playground showing bytes + CUs per tx

**7/**
Verified on Devnet: init, 3 PQ transfers, an on-chain replay rejected (LeafAlreadySpent), a tampered intent
rejected (InvalidSignature), SPL transfer, Memo CPI, rotate_root, then a spend from the new tree at the same
address.

Program: PqV5rUyp4YAwKAwkoezzbZJaM5N4kZ1AkKyB9pW9Hsp

**8/**
Try it in 2 minutes: generate a tree in your browser, fund it, send SOL with a post-quantum signature and watch
the bitmask fill up.

🌐 <HUB_URL>
💻 github.com/0xcf02/solana-pq-wallet

Built for #quantum- by @0xcf02. Open source, Apache-2.0.

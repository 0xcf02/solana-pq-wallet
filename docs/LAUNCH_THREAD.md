# X (Twitter) launch thread

Ready to post. Every post is under 280 characters as X counts them (a URL counts as 23, an emoji as 2); the
longest is 269.

---

**1/**
Retail users can wait for Solana's PQ Key Registry. Protocols can't.

Upgrade authorities, treasuries and DAO executors are single Ed25519 keys.

Solana PQ Wallet makes them post-quantum today: XMSS custody + PQ program governance, live on Devnet. 🧵

#quantum- @solana

**2/**
The systemic risk: whoever recovers one BPFLoaderUpgradeable authority key can replace a program for every user.

We made a PQ wallet PDA the upgrade authority of a Devnet program, then upgraded it with a Merkle-Winternitz signature.

**3/**
On chain, Devnet:
✅ PQ-signed upgrade v1 -> v2 (1,136 B)
✅ program logs v2
✅ PQ hand-off of the authority to another PQ wallet
❌ old Ed25519 authority: IncorrectAuthority
❌ PQ sig without guardian: GuardianSignatureMissing

**4/**
Crypto rigor, protocol v2:
• every one of ~600 SHA-256 calls domain-separated (program, wallet, epoch, leaf, chain, step) at 0 extra bytes
• SLH-DSA-style randomizer R kills offline digest-collision attacks
• intents bind program, state, wallet, expiry

**5/**
Hybrid mode for the transition: an Ed25519 guardian must co-sign every PQ action.

An attacker needs a classical AND a post-quantum break.

Cost: 0 instruction bytes. +1 byte if the guardian pays fees.

**6/**
No Ed25519 key needed to try it: our /api/relay paymaster sponsors Devnet fees under a strict policy.

It can refuse a transaction, never alter one. A PQ-signed attempt to spend the relayer was refused on Devnet.

**7/**
Numbers (LiteSVM + Devnet):
• 560 B WOTS+ sig + 96 B proof + 16 B R
• ~42.7k CU mean per PQ transfer
• largest tx 1,168 B < 1,232
• 64 keys per root, rotate_root forever, same address
• 21 LiteSVM tests, Rust<->TS vectors bit for bit

**8/**
Roadmap:
Q1 2027: Solana Audit Skill review rounds (not a third-party audit), formal verification of the bitmask, air-gapped signing
Q2 2027: PQ Key Registry bridge + Falcon-512/ML-DSA-44 (4,096 B v1 txs are live)
H2 2027: timelocks, M-of-N PQ, HSMs

**9/**
Try it: generate a tree in your browser, send SOL with a PQ signature, turn on hybrid mode, govern a loader-v3 buffer. No wallet setup.

🌐 solana-pq-wallet.vercel.app
💻 github.com/0xcf02/solana-pq-wallet

Built for #quantum- by @0xcf02. Open core (Apache-2.0 + BSL 1.1).

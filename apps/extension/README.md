# Solana PQ Wallet: browser extension

A Chromium Manifest V3 wallet implementing the Solana Wallet Standard on `solana:devnet`.

- `src/background.ts`: key custody and the Devnet client. It also runs the approval queue and wraps dApp
  instructions into PQ-signed `Execute` calls. Each request is reviewed with the SDK's
  `inspectWalletInstruction`: `Assign` / `Allocate` of the wallet PDA is blocked, and high-risk or unrecognized
  instructions need an acknowledgment, enforced again by the worker after approval.
- `src/inpage.ts`: the Wallet Standard provider (`standard:connect`, `standard:disconnect`, `standard:events`,
  `solana:signAndSendTransaction`).
- `src/content.ts`: a relay between the page and the worker. It forwards `dapp:*` requests only.
- `src/popup.ts`: the UI for onboarding, unlock, the dashboard with the 64-leaf bitmask, sends, `rotate_root`
  and approvals.
- `src/crypto-store.ts`: seed encryption at rest (PBKDF2-SHA256, 600k iterations, plus AES-256-GCM).

`npm run build` type-checks, bundles with esbuild, generates the icons, and writes:
- `dist/` (load it unpacked);
- `../web/public/downloads/solana-pq-wallet-extension.zip`, with `SHA256SUMS.txt`.

## Install

1. Unzip the archive.
2. Open `chrome://extensions` and enable Developer mode.
3. Click **Load unpacked** and select the folder.

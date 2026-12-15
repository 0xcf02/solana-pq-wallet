import type { Metadata } from 'next';
import Link from 'next/link';
import './globals.css';

export const metadata: Metadata = {
  title: 'Solana PQ Wallet: post-quantum smart wallet on Solana today',
  description:
    'A persistent, rotatable Merkle-Winternitz (XMSS) post-quantum smart wallet for Solana: Pinocchio program, TypeScript SDK, browser extension, mobile app and live Devnet playground.',
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body className="min-h-screen antialiased">
        <header className="sticky top-0 z-20 border-b border-edge/70 bg-ink/80 backdrop-blur">
          <nav className="mx-auto flex max-w-6xl items-center justify-between px-5 py-3">
            <Link href="/" className="flex items-center gap-2 whitespace-nowrap font-semibold">
              <span className="grid h-7 w-7 place-items-center rounded-md bg-pq text-xs font-black text-ink">PQ</span>
              <span><span className="hidden sm:inline">Solana </span>PQ Wallet</span>
            </Link>
            <div className="flex flex-wrap items-center justify-end gap-x-5 gap-y-2 text-sm text-mute">
              <Link href="/playground" className="hidden hover:text-pq sm:inline">Wallet</Link>
              <Link href="/enterprise" className="hover:text-pq">Scanner</Link>
              <Link href="/pricing" className="hover:text-pq">Pricing</Link>
              <Link href="/#specs" className="hidden hover:text-pq sm:inline">Specs</Link>
              <a href="https://github.com/0xcf02/solana-pq-wallet" className="hidden hover:text-pq sm:inline" target="_blank" rel="noreferrer">
                GitHub
              </a>
              <Link href="/playground" className="btn-primary !py-1.5">Launch Wallet</Link>
            </div>
          </nav>
        </header>
        <main className="mx-auto max-w-6xl px-5 pb-24">{children}</main>
        <footer className="border-t border-edge/70 py-8 text-center text-xs text-mute">
          Solana PQ Wallet is experimental software deployed on Devnet only. Reviewed with the Solana Audit Skill; not audited by a
          third-party firm. Open core: Apache-2.0 core, with the paymaster, metering, governance and enterprise modules under BSL 1.1.
        </footer>
      </body>
    </html>
  );
}

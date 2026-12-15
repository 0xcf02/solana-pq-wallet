// SPDX-License-Identifier: BUSL-1.1
// Copyright (c) 2026 0xcf02. Licensed under the Business Source License 1.1
// (see LICENSE-BSL at the repository root). Change Date: 2030-12-16.
// Change License: Apache-2.0.
import Link from 'next/link';
import AuthorityScanner from '@/components/AuthorityScanner';
import { STATUS_DISCLOSURE } from '@/data/pricing';

export const metadata = {
  title: 'Enterprise: PQ Exposure scanner and migration, Solana PQ Wallet',
  description:
    'Paste a Solana program ID and inspect its live BPFLoaderUpgradeable upgrade authority: single Ed25519 key, Squads vault, SPL Governance, PQ wallet or immutable, with registry eligibility and a migration plan.',
};

const STEPS = [
  { n: '1', t: 'PQ Exposure Report', d: 'Free and instant: classify every upgrade authority from public data (this page).' },
  { n: '2', t: 'Readiness Assessment', d: '2 weeks, $15,000: full authority inventory, key provenance, per-key migration decision, board memo.' },
  { n: '3', t: 'Rehearsal', d: 'The full hybrid hand-off on Devnet and a mainnet fork with the governance SDK.' },
  { n: '4', t: 'Ceremony and hand-off', d: 'XMSS tree generated in your HSM, Initialize, SetGuardian (your multisig), SetAuthority per program.' },
  { n: '5', t: 'Attestation', d: 'Signed letter and on-chain evidence for LPs, insurers and users; 3 months of Treasury Guard Business.' },
];

export default function EnterprisePage() {
  return (
    <div className="space-y-10 pt-12">
      <header className="max-w-3xl">
        <p className="mono text-xs uppercase tracking-[0.25em] text-pq">Enterprise onboarding</p>
        <h1 className="mt-2 text-4xl font-bold">Who can upgrade your program after Q-Day?</h1>
        <p className="mt-4 text-mute">
          Every upgradeable Solana program publishes its upgrade authority in its <span className="mono">ProgramData</span> account. Paste a program
          ID to read it live, see whether it is a single Ed25519 key, a Squads vault, SPL Governance, a PQ wallet or immutable, check PQ Key Registry
          eligibility, and copy a ready-to-run migration rehearsal built on <span className="mono">@0xcf02/solana-pq/governance</span>.
        </p>
      </header>

      <AuthorityScanner />

      <section className="grid gap-4 md:grid-cols-5">
        {STEPS.map((s) => (
          <div key={s.n} className="card !p-4">
            <div className="mono text-2xl font-bold text-pq">{s.n}</div>
            <div className="mt-1 text-sm font-semibold">{s.t}</div>
            <div className="mt-1 text-xs text-mute">{s.d}</div>
          </div>
        ))}
      </section>

      <section className="grid gap-4 md:grid-cols-2">
        <div className="card">
          <h2 className="text-lg font-semibold">What a single key means here</h2>
          <p className="mt-2 text-sm text-mute">
            An on-curve upgrade authority is one Ed25519 private key that can replace the program&apos;s code. A cryptographically relevant quantum
            computer derives that key from the public address alone. The Solana PQ Key Registry (targeted for March 31, 2027) protects only keys
            derived from a seed their owner still holds; raw keypair files and HSM-generated keys need an explicit migration.
          </p>
        </div>
        <div className="card">
          <h2 className="text-lg font-semibold">Hybrid, not a replacement</h2>
          <p className="mt-2 text-sm text-mute">
            The recommended hand-off keeps your multisig: the program&apos;s authority becomes a PQ wallet PDA whose guardian is your Squads vault or
            DAO treasury, so every upgrade needs a hash-based signature and your existing approval.{' '}
            <Link href="/pricing" className="text-pq hover:underline">
              See Treasury Guard pricing
            </Link>
            .
          </p>
        </div>
      </section>

      <div className="rounded-2xl border border-warn/40 bg-warn/5 p-4 text-xs text-warn" role="note">
        <b>Devnet and assurance status.</b> {STATUS_DISCLOSURE} Exposure reports are informational and private to the requester; we never publish a
        protocol&apos;s key setup.
      </div>
    </div>
  );
}

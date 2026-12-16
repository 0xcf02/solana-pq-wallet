import Link from 'next/link';
import benchmarks from '@/data/benchmarks.json';
import deployment from '@/data/deployment.json';
import evidence from '@/data/devnet-evidence.json';
import governance from '@/data/governance-evidence.json';
import QuickScan from '@/components/QuickScan';
import UnderTheHood from '@/components/UnderTheHood';

type Bench = { action: string; cuMean: number; txBytes: number };

const FEATURES = [
  { title: 'Hybrid PQ + Ed25519', body: 'Hash-based XMSS signatures, optionally co-signed by a classical guardian.', accent: 'text-pq' },
  { title: 'Program Upgrade Governance', body: 'Make a PQ wallet the upgrade authority of any Solana program.', accent: 'text-rot' },
  { title: 'Gasless Relayer', body: 'A policy-checked paymaster pays fees, never holds authority.', accent: 'text-warn' },
];

export default function Home() {
  const results = ((benchmarks as { results?: Bench[] }).results ?? []) as Bench[];
  // Largest legacy (1,232-byte) transaction; v1 rows are sized against 4,096.
  const maxTx = results.filter((r) => (r as { format?: string }).format !== 'v1').reduce((m, r) => Math.max(m, r.txBytes), 0);
  const meanCu = results.find((r) => r.action === 'transfer_sol')?.cuMean;
  const proofs =
    ((evidence as { evidence?: unknown[] }).evidence?.length ?? 0) +
    ((governance as { evidence?: unknown[] }).evidence?.length ?? 0) +
    ((deployment as { deployTx?: string }).deployTx ? 1 : 0);

  const { release, protocol } = deployment as { release?: string; protocol?: number };
  const metrics = [
    { v: meanCu ? `~${Math.round(meanCu / 1000)}k CU` : '~43k CU', k: 'per transfer' },
    { v: `${maxTx.toLocaleString('en-US')} B`, k: 'max tx' },
    // Self-assessed (docs/SECURITY_REVIEW.md): no open Critical or High; SR-06 (program authority) is an open Medium.
    { v: '0', k: 'open Crit/High' },
    { v: `${proofs}`, k: 'Devnet proofs' },
  ];

  return (
    <div className="space-y-20 pt-12 md:pt-16">
      <section className="grid items-center gap-10 lg:grid-cols-[1.05fr_1fr]">
        <div>
          <Link
            href="/#specs"
            className="inline-flex items-center gap-2 rounded-full border border-edge bg-panel/70 px-3 py-1 text-xs text-mute hover:border-pq/50 hover:text-pq"
          >
            <span className="h-1.5 w-1.5 rounded-full bg-pq" /> Live on Solana Devnet · {release} (protocol v{protocol})
          </Link>
          <h1 className="mt-5 text-4xl font-bold leading-[1.1] tracking-tight md:text-6xl">
            The Solana wallet <span className="text-pq">quantum computers can&apos;t drain.</span>
          </h1>
          <p className="mt-5 max-w-lg text-lg text-mute">
            Hash-based signatures verified on chain today, in a standard transaction, at the same address forever.
          </p>
          <div className="mt-8 flex flex-wrap gap-3">
            <Link href="/playground" className="btn-primary !px-6 !py-3 text-base">
              Launch PQ Wallet
            </Link>
            <a href="/downloads/solana-pq-wallet-extension.zip" className="btn-ghost !px-6 !py-3 text-base">
              Download Extension
            </a>
          </div>
          <div className="mt-8 flex flex-wrap gap-2">
            {metrics.map((m) => (
              <Link
                key={m.k}
                href="/#specs"
                className="rounded-full border border-edge bg-panel/70 px-3 py-1.5 text-xs transition hover:border-pq/50"
              >
                <span className="mono font-semibold text-pq">{m.v}</span> <span className="text-mute">{m.k}</span>
              </Link>
            ))}
          </div>
        </div>
        <QuickScan />
      </section>

      <section className="grid gap-3 md:grid-cols-3">
        {FEATURES.map((f) => (
          <div key={f.title} className="card !p-4">
            <div className={`text-sm font-semibold ${f.accent}`}>{f.title}</div>
            <div className="mt-1 text-sm text-mute">{f.body}</div>
          </div>
        ))}
      </section>

      <UnderTheHood />
    </div>
  );
}

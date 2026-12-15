import { Fragment } from 'react';
import Link from 'next/link';
import { PAYMASTER_TIER_IDS, PAYMASTER_TIERS } from '@0xcf02/solana-pq/paymaster';
import { TREASURY_FEE_TIERS } from '@0xcf02/solana-pq/swap-fee';
import PricingEstimator from '@/components/PricingEstimator';
import SwapFeePreview from '@/components/SwapFeePreview';
import { OFFERINGS, STATUS_DISCLOSURE, type Offering, type PlanColumn } from '@/data/pricing';

export const metadata = {
  title: 'Pricing: Solana PQ Wallet',
  description:
    'Post-quantum authority, paymaster, cold vault and readiness-migration offerings for Solana, with an interactive cost estimator. Complements Squads: hash-based plus lattice defense in depth.',
};

/** Treasury owner of the swap fee accounts (server env, read at build time). */
function treasury(): string | null {
  const v = process.env.TREASURY_FEE_RECIPIENT?.trim();
  if (!v || !/^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(v)) return null;
  return v;
}

const money = (v: number) => `$${v.toLocaleString('en-US', { maximumFractionDigits: 3 })}`;

/** Offering B comes from the SDK tables the relayer meters with. */
function paymasterOffering(base: Offering): Offering {
  const tiers = PAYMASTER_TIER_IDS.map((id) => PAYMASTER_TIERS[id]);
  const columns: PlanColumn[] = tiers.map((t) => ({
    name: t.id === 'public-devnet' ? 'Free' : t.label,
    price: t.monthlyPlatformFeeUsd === null ? (t.monthlyPlatformFeeNote ?? 'Custom') : `${money(t.monthlyPlatformFeeUsd)}/mo`,
    highlight: t.id === 'business',
  }));
  const range = (r: readonly [number, number] | undefined, f: (v: number) => string) => (r ? `${f(r[0])}-${f(r[1])}` : null);
  return {
    ...base,
    columns,
    rows: [
      { label: 'PQ actions included / month', values: ['1,000 (mainnet), unlimited Devnet', '10,000', '100,000', 'Committed volume'] },
      {
        label: 'Overage per PQ action',
        values: tiers.map((t) => (t.actionFeeUsd === 0 ? 'Hard cap' : (range(t.actionFeeUsdRange, money) ?? money(t.actionFeeUsd)))),
      },
      { label: 'RotateRoot', values: tiers.map(() => '$0 (metered, free)') },
      {
        label: 'Gas and rent sponsorship',
        values: tiers.map((t) =>
          t.gasAdminBps === 0 ? 'Pass-through at cost (capped)' : `Cost +${range(t.gasAdminBpsRange, (v) => `${v / 100}`) ?? t.gasAdminBps / 100}%`,
        ),
      },
      { label: 'Monthly active wallets', values: tiers.map((t) => (t.monthlyActiveWallets === null ? 'Unlimited' : t.monthlyActiveWallets.toLocaleString('en-US'))) },
      { label: 'Spend caps, webhooks, dashboard', values: ['Basic', 'Yes', 'Yes + sub-accounts', 'Yes + SSO, audit logs'] },
      { label: 'Self-hosted relay license (BSL)', values: ['-', '-', '-', 'Yes'] },
      { label: 'Support', values: tiers.map((t) => t.support) },
    ],
  };
}

function OfferingTable({ o }: { o: Offering }) {
  return (
    <section id={`offering-${o.id.toLowerCase()}`} className="card">
      <div className="flex flex-wrap items-baseline gap-3">
        <span className="mono grid h-8 w-8 place-items-center rounded-lg bg-pq/15 text-sm font-bold text-pq">{o.id}</span>
        <h2 className="text-xl font-semibold">{o.name}</h2>
        <span className="text-xs uppercase tracking-wider text-mute">{o.segment}</span>
      </div>
      <p className="mt-2 max-w-3xl text-sm text-mute">{o.job}</p>
      <div className="mt-4 overflow-x-auto">
        <table className="w-full min-w-[680px] text-sm">
          <thead>
            <tr>
              <th className="w-1/4" />
              {o.columns.map((c) => (
                <th key={c.name} className={`rounded-t-xl p-3 text-left align-top ${c.highlight ? 'bg-pq/10' : ''}`}>
                  <div className="text-xs uppercase tracking-wider text-mute">{c.name}</div>
                  <div className="mono mt-1 text-lg font-semibold text-slate-100">{c.price}</div>
                  {c.sub && <div className="text-[11px] font-normal text-mute">{c.sub}</div>}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {o.rows.map((r) => (
              <tr key={r.label} className="border-t border-edge">
                <td className="py-2 pr-3 text-xs text-mute">{r.label}</td>
                {r.values.map((v, i) => (
                  <td key={i} className={`p-2 text-xs ${o.columns[i]?.highlight ? 'bg-pq/5' : ''}`}>
                    {v}
                  </td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {o.footnote && <p className="mt-3 text-[11px] text-mute">{o.footnote}</p>}
    </section>
  );
}

export default function PricingPage() {
  const offerings = OFFERINGS.map((o) => (o.id === 'B' ? paymasterOffering(o) : o));
  const swap = TREASURY_FEE_TIERS;
  return (
    <div className="space-y-10 pt-12">
      <header className="max-w-3xl">
        <p className="mono text-xs uppercase tracking-[0.25em] text-pq">Pricing</p>
        <h1 className="mt-2 text-4xl font-bold">Post-quantum control of the keys that matter most</h1>
        <p className="mt-4 text-mute">
          Four offerings on one open-core codebase: the verifier and on-chain program stay Apache-2.0 so anyone can audit them, and the paymaster,
          metering, governance and onboarding modules are the commercial BSL 1.1 layer.
        </p>
      </header>

      <div className="rounded-2xl border border-warn/40 bg-warn/5 p-4 text-sm text-warn" role="note">
        <b>Devnet and assurance status.</b> {STATUS_DISCLOSURE}
      </div>

      <section className="grid gap-4 md:grid-cols-[1.3fr_1fr]">
        <div className="card">
          <h2 className="text-xl font-semibold">Complements Squads (Hash-Based + Lattice Defense-in-Depth)</h2>
          <p className="mt-2 text-sm text-mute">
            Squads is the Solana multisig and is rolling out lattice-based PQ signers (Falcon-512, ML-DSA-44). We do not compete for that seat. A
            Solana PQ Wallet sits in front of the multisig you already use: the Squads vault becomes the hybrid guardian, and every upgrade then
            needs a hash-based XMSS signature <i>and</i> the Squads approval.
          </p>
          <ul className="mt-3 space-y-1.5 text-sm">
            <li>
              <b className="text-pq">Cryptographic diversity.</b> <span className="text-mute">Our security rests only on SHA-256; Squads&apos; new signers on lattices. A break of one family alone is not enough.</span>
            </li>
            <li>
              <b className="text-pq">Hybrid by design.</b> <span className="text-mute">SetGuardian makes a Squads vault PDA or HSM key a mandatory co-signer.</span>
            </li>
            <li>
              <b className="text-pq">Works today.</b> <span className="text-mute">No new syscalls: every action fits a legacy 1,232-byte transaction.</span>
            </li>
            <li>
              <b className="text-pq">Vendor-neutral services.</b> <span className="text-mute">The Assessment recommends the PQ Key Registry, Squads PQ signers or our wallet per key.</span>
            </li>
          </ul>
        </div>
        <div className="card">
          <h2 className="text-lg font-semibold">Non-custodial by construction</h2>
          <ul className="mt-2 space-y-2 text-sm text-mute">
            <li>The relayer signs only as fee payer; its policy refuses its key in any spendable position.</li>
            <li>Paymaster fees are an off-chain metering record (x-pq-* headers), never an on-chain pull.</li>
            <li>
              The swap fee ({swap.free.platformFeeBps} / {swap['vault-plus'].platformFeeBps} / {swap['vault-private'].platformFeeBps} / {swap.enterprise.platformFeeBps} bps) is a Jupiter{' '}
              <span className="mono">platformFeeBps</span> inside the bytes the user signs; no second fee transfer is added.
            </li>
            <li>We never hold a seed, XMSS secret or guardian key.</li>
          </ul>
          <a href="#swap-fee" className="btn-ghost mt-4">
            Inspect the swap fee bytes
          </a>
        </div>
      </section>

      {offerings.map((o) => (
        <Fragment key={o.id}>
          <OfferingTable o={o} />
          {o.id === 'C' && (
            <details id="swap-fee" className="card group scroll-mt-20">
              <summary className="flex cursor-pointer list-none items-center justify-between gap-3">
                <span>
                  <span className="font-semibold">Swap routing fee preview</span>
                  <span className="ml-2 text-xs text-mute">Vault tiers · Jupiter platformFeeBps · fits-a-PQ-Execute check</span>
                </span>
                <span className="text-mute transition group-open:rotate-180">▾</span>
              </summary>
              <div className="mt-4">
                <SwapFeePreview treasury={treasury()} />
              </div>
            </details>
          )}
        </Fragment>
      ))}

      <section>
        <h2 className="mb-4 text-2xl font-semibold">Estimate your bill</h2>
        <PricingEstimator />
      </section>

      <section className="card flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-xl font-semibold">Start with a free PQ Exposure Report</h2>
          <p className="mt-1 text-sm text-mute">Paste a program ID and see who can upgrade it, whether that key is quantum-exposed, and what a migration involves.</p>
        </div>
        <Link href="/enterprise" className="btn-primary">
          Scan a program
        </Link>
      </section>
    </div>
  );
}

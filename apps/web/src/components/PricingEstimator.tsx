'use client';

import Link from 'next/link';
import { useMemo, useState } from 'react';
import { estimateMonthlyPaymasterCost, PAYMASTER_TIER_IDS, PAYMASTER_TIERS, type PaymasterTierId } from '@0xcf02/solana-pq/paymaster';
import { estimateSwapFee, SWAP_FEE_TIER_IDS, TREASURY_FEE_TIERS } from '@0xcf02/solana-pq/swap-fee';

const usd = (v: number, digits = 0) => `$${v.toLocaleString('en-US', { minimumFractionDigits: digits, maximumFractionDigits: digits })}`;

function NumberField({ label, value, onChange, step = 1, min = 0, hint }: { label: string; value: number; onChange: (v: number) => void; step?: number; min?: number; hint?: string }) {
  return (
    <label className="block">
      <span className="label">{label}</span>
      <input className="input" type="number" min={min} step={step} value={value} onChange={(e) => onChange(Math.max(min, Number(e.target.value) || 0))} />
      {hint && <span className="mt-1 block text-[11px] text-mute">{hint}</span>}
    </label>
  );
}

/** Interactive cost / volume estimator over the SDK's paymaster and swap-fee tables. */
export default function PricingEstimator() {
  const [actions, setActions] = useState(25_000);
  const [wallets, setWallets] = useState(500);
  const [solUsd, setSolUsd] = useState(200);
  const [priority, setPriority] = useState(0);
  const [swapVolume, setSwapVolume] = useState(250_000);
  const [programs, setPrograms] = useState(3);

  // Priority fee at the relayer cap is at most 400 lamports (1,000 micro-lamports x 400k CU).
  const perAction = 5_000 + Math.min(400, priority);
  const rows = useMemo(
    () =>
      PAYMASTER_TIER_IDS.map((tier) =>
        estimateMonthlyPaymasterCost({ tier, actionsPerMonth: actions, walletsCreatedPerMonth: wallets, networkLamportsPerAction: perAction, solUsd }),
      ),
    [actions, wallets, perAction, solUsd],
  );
  const paid = rows.filter((r) => r.tier !== 'public-devnet' && r.tier !== 'enterprise');
  const best = paid.reduce((a, b) => (b.totalUsd < a.totalUsd ? b : a), paid[0]!);
  const assessment = programs > 0 ? 15_000 + 2_000 * Math.max(0, programs - 5) : 0;

  return (
    <div className="space-y-6">
      <div className="card">
        <h3 className="text-lg font-semibold">Paymaster cost estimator</h3>
        <p className="mt-1 text-xs text-mute">
          List prices from the business plan, computed with <span className="mono">estimateMonthlyPaymasterCost</span> from{' '}
          <span className="mono">@0xcf02/solana-pq/paymaster</span>, the same tables the relayer meters with. Mainnet prices; Devnet stays free.
        </p>
        <div className="mt-4 grid gap-4 md:grid-cols-4">
          <NumberField label="PQ actions / month" value={actions} onChange={setActions} step={1000} hint="Transfers, Execute, SetGuardian" />
          <NumberField label="New wallets / month" value={wallets} onChange={setWallets} step={50} hint="State rent ~0.00066 SOL, passed through" />
          <NumberField label="SOL price (USD)" value={solUsd} onChange={setSolUsd} step={5} />
          <NumberField label="Priority fee (lamports / action)" value={priority} onChange={setPriority} step={50} hint="Relayer cap: 400" />
        </div>
        <div className="mt-5 overflow-x-auto">
          <table className="w-full min-w-[640px] text-sm">
            <thead className="text-left text-xs uppercase tracking-wider text-mute">
              <tr>
                <th className="py-2">Tier</th>
                <th>Platform</th>
                <th>Overage actions</th>
                <th>Action fees</th>
                <th>Network cost</th>
                <th>Gas admin</th>
                <th>Total / month</th>
                <th>Per action</th>
              </tr>
            </thead>
            <tbody className="mono">
              {rows.map((r) => {
                const t = PAYMASTER_TIERS[r.tier as PaymasterTierId];
                return (
                  <tr key={r.tier} className={`border-t border-edge ${r.tier === best.tier ? 'text-pq' : ''}`}>
                    <td className="py-2 font-sans font-medium">
                      {t.label}
                      {r.tier === best.tier && <span className="ml-2 rounded bg-pq/15 px-1.5 py-0.5 text-[10px] uppercase">lowest self-serve</span>}
                    </td>
                    <td>{r.platformFeeUsd === null ? t.monthlyPlatformFeeNote : usd(r.platformFeeUsd)}</td>
                    <td>{r.tier === 'public-devnet' ? 'Devnet only' : r.overageActions.toLocaleString('en-US')}</td>
                    <td>{usd(r.actionFeesUsd, 2)}</td>
                    <td>{usd(r.networkCostUsd, 2)}</td>
                    <td>
                      {usd(r.gasAdminUsd, 2)} <span className="text-mute">({t.gasAdminBps / 100}%)</span>
                    </td>
                    <td className="font-semibold">{r.platformFeeUsd === null ? `${usd(r.totalUsd, 2)} + contract` : usd(r.totalUsd, 2)}</td>
                    <td>{usd(r.effectiveUsdPerAction, 4)}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
        <p className="mt-3 text-[11px] text-mute">
          Rotations ({rows[0]!.freeRotations.toLocaleString('en-US')} this month, one per 61 actions) are free: no action fee, only their network cost.
          Enterprise is shown at its upper contract rate ($0.005 per action, 5% admin); contracts range $0.002-0.005 and 3-5%.
        </p>
      </div>

      <div className="grid gap-6 md:grid-cols-2">
        <div className="card">
          <h3 className="text-lg font-semibold">Swap routing fee</h3>
          <p className="mt-1 text-xs text-mute">
            Jupiter Swap V2 <span className="mono">platformFeeBps</span>, signed by the user inside the PQ <span className="mono">Execute</span>{' '}
            and collected atomically by Jupiter into our treasury fee account. Planned from Q2 2027 (needs v0 transactions with lookup tables
            inside <span className="mono">Execute</span>).
          </p>
          <div className="mt-4 max-w-xs">
            <NumberField label="Monthly swap volume (USD)" value={swapVolume} onChange={setSwapVolume} step={10_000} />
          </div>
          <table className="mt-4 w-full text-sm">
            <tbody className="mono">
              {SWAP_FEE_TIER_IDS.map((id) => {
                const t = TREASURY_FEE_TIERS[id];
                return (
                  <tr key={id} className="border-t border-edge">
                    <td className="py-2 font-sans">
                      {t.label} <span className="text-[11px] text-mute">{t.product}</span>
                    </td>
                    <td>{t.platformFeeBps} bps</td>
                    <td className="text-right">{usd(estimateSwapFee(swapVolume, t.platformFeeBps), 2)}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
        <div className="card">
          <h3 className="text-lg font-semibold">Readiness Assessment scope</h3>
          <p className="mt-1 text-xs text-mute">$15,000 fixed for up to 5 programs, +$2,000 per extra program. Credited 100% against a Migration Package signed within 60 days.</p>
          <div className="mt-4 max-w-xs">
            <NumberField label="Programs in scope" value={programs} onChange={setPrograms} />
          </div>
          <div className="mt-4 grid grid-cols-2 gap-3">
            <div className="rounded-xl border border-edge p-3">
              <div className="mono text-xl text-pq">{usd(assessment)}</div>
              <div className="text-[11px] text-mute">Readiness Assessment (2 weeks)</div>
            </div>
            <div className="rounded-xl border border-edge p-3">
              <div className="mono text-xl">$40k-90k</div>
              <div className="text-[11px] text-mute">Migration Package (scope-based, median $60k)</div>
            </div>
          </div>
          <Link href="/enterprise" className="btn-ghost mt-4">
            Scan your program authorities first
          </Link>
        </div>
      </div>
    </div>
  );
}

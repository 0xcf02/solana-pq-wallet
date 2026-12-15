'use client';

import { useState } from 'react';
import benchmarks from '@/data/benchmarks.json';
import deployment from '@/data/deployment.json';
import evidence from '@/data/devnet-evidence.json';
import governance from '@/data/governance-evidence.json';

type Bench = { action: string; format?: 'legacy' | 'v1'; samples: number; cuMin: number; cuMean: number; cuMax: number; ixDataBytes: number; txBytes: number };
type Ev = { step: string; signature: string; explorer: string; txBytes?: number; computeUnits?: number | null; error?: string; section?: string };
type TabId = 'bench' | 'proofs' | 'specs' | 'downloads';

const LIMITS = { legacy: 1232, v1: 4096 } as const;
const limitOf = (r: Bench) => LIMITS[r.format ?? 'legacy'];
const ACTION_LABEL: Record<string, string> = {
  initialize: 'Initialize (no PQ signature)',
  transfer_sol: 'PQ SOL transfer',
  transfer_token: 'PQ SPL transfer',
  execute_system_transfer: 'PQ arbitrary CPI (Execute)',
  rotate: 'Rotate root',
  rotate_root_stage: 'Rotate root: stage next tree',
  confirm_rotation: 'Rotate root: confirm (proof of possession)',
  revoke_leaves: 'Revoke leaked leaves',
  guardian_escape_start: 'Guardian escape: start timer',
  guardian_escape_complete: 'Guardian escape: complete',
  rotation_stage_and_confirm_one_tx: 'Rotation, both steps in one tx',
  transfer_token_with_transfer_hook: 'PQ Token-2022 transfer (hook)',
  transfer_sol_hybrid_guardian_is_fee_payer: 'Hybrid transfer (guardian pays)',
  transfer_sol_hybrid_separate_guardian: 'Hybrid transfer (separate guardian)',
  set_guardian: 'SetGuardian',
  execute_loader_v3_upgrade: 'PQ program upgrade',
  execute_loader_v3_set_authority: 'PQ authority hand-off',
};

const dep = deployment as { programId: string; deployTx?: string; elfBytes?: number; elfSha256?: string };
const results = ((benchmarks as { results?: Bench[] }).results ?? []) as Bench[];
const govEv = ((governance as { evidence?: Ev[] }).evidence ?? []).map((e) => ({ ...e, section: 'Governance' })) as Ev[];
const deployEv: Ev[] = dep.deployTx
  ? [{ step: 'Deploy the Solana PQ Wallet program (SBPFv3)', signature: dep.deployTx, explorer: `https://explorer.solana.com/tx/${dep.deployTx}?cluster=devnet`, section: 'Program' }]
  : [];
const PROOFS: Ev[] = [...deployEv, ...(((evidence as { evidence?: Ev[] }).evidence ?? []) as Ev[]), ...govEv];
const GROUPS = ['All', ...new Set(PROOFS.map((e) => e.section ?? 'Other'))];
const ATTACKS = PROOFS.filter((e) => e.error).length;

const SPECS: [string, string][] = [
  ['Hash', 'SHA-256 (sol_sha256 syscall), truncated to n = 16 bytes'],
  ['Tweakable hash', 'Per-tree seed (program, wallet, epoch) + 16-byte ADRS'],
  ['Winternitz', 'w = 16 · 35 chains (32 message + 3 checksum)'],
  ['Merkle tree', 'h = 6, 64 leaves · leaves 61–63 reserved for rotation, 61 regular actions'],
  ['Signature + proof', '560 + 96 = 656 bytes'],
  ['Security level', 'SLH-DSA-128 parameters (FIPS 205, NIST category 1)'],
  ['Replay protection', 'On-chain u64 spent-leaf bitmask + epoch + expiry slot'],
  ['Intent binding', 'Program, state PDA, wallet PDA, epoch, leaf, expiry'],
  ['Hybrid mode', 'Optional Ed25519 guardian co-signature'],
];

const ROADMAP: [string, string][] = [
  ['Now', 'Devnet: XMSS wallet, hybrid mode, PQ governance, relayer'],
  ['Q1 2027', 'Review rounds, formal bitmask proofs, offline signing'],
  ['Q2 2027', 'PQ Key Registry bridge, Falcon / ML-DSA, v1 transactions'],
  ['H2 2027', 'Custody: timelocks, M-of-N PQ thresholds, HSM'],
];

function Benchmarks() {
  return (
    <div>
      <div className="overflow-x-auto">
        <table className="w-full min-w-[560px] text-sm">
          <thead className="text-left text-[11px] uppercase tracking-wider text-mute">
            <tr>
              <th className="pb-2 font-normal">Action</th>
              <th className="pb-2 text-right font-normal">CU mean</th>
              <th className="pb-2 text-right font-normal">CU range</th>
              <th className="w-[38%] pb-2 pl-6 font-normal">Tx bytes / limit (1,232 legacy, 4,096 v1)</th>
            </tr>
          </thead>
          <tbody className="mono">
            {results.map((r) => (
              <tr key={`${r.action}-${r.format ?? 'legacy'}`} className="border-t border-edge/50">
                <td className="py-2 pr-3 font-sans">
                  {ACTION_LABEL[r.action] ?? r.action}
                  {r.format === 'v1' ? ' (v1 tx)' : ''}
                </td>
                <td className="py-2 text-right text-pq">{r.cuMean.toLocaleString()}</td>
                <td className="py-2 text-right text-xs text-mute">{(r.cuMin / 1000).toFixed(1)}k–{(r.cuMax / 1000).toFixed(1)}k</td>
                <td className="py-2 pl-6">
                  <div className="flex items-center gap-2">
                    <div className="h-1.5 flex-1 overflow-hidden rounded-full bg-ink">
                      <div className="h-full rounded-full bg-pq/70" style={{ width: `${(r.txBytes / limitOf(r)) * 100}%` }} />
                    </div>
                    <span className="w-12 text-right text-xs">{r.txBytes.toLocaleString()}</span>
                  </div>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <p className="mt-3 text-[11px] text-mute">LiteSVM (Agave 4.3 SVM), SBPFv3 build. WOTS+ cost depends on the signed digest, so each action is sampled over many leaves.</p>
    </div>
  );
}

function Proofs() {
  const [group, setGroup] = useState('All');
  const rows = group === 'All' ? PROOFS : PROOFS.filter((e) => e.section === group);
  return (
    <div>
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap gap-1.5">
          {GROUPS.map((g) => (
            <button
              key={g}
              onClick={() => setGroup(g)}
              className={`rounded-full border px-2.5 py-1 text-xs ${group === g ? 'border-pq/60 bg-pq/10 text-pq' : 'border-edge text-mute hover:text-slate-200'}`}
            >
              {g} <span className="opacity-60">{g === 'All' ? PROOFS.length : PROOFS.filter((e) => e.section === g).length}</span>
            </button>
          ))}
        </div>
        <a
          className="text-xs text-pq hover:underline"
          href={`https://explorer.solana.com/address/${dep.programId}?cluster=devnet`}
          target="_blank"
          rel="noreferrer"
        >
          Program {dep.programId.slice(0, 4)}...{dep.programId.slice(-4)} ↗
        </a>
      </div>
      <ul className="mt-3 max-h-[22rem] divide-y divide-edge/50 overflow-y-auto pr-1">
        {rows.map((e) => (
          <li key={e.signature} className="flex items-center gap-3 py-2 text-sm">
            <span className={`shrink-0 rounded-full px-2 py-0.5 text-[10px] font-semibold uppercase ${e.error ? 'bg-bad/15 text-bad' : 'bg-pq/10 text-pq'}`}>
              {e.error ? 'Rejected' : 'Success'}
            </span>
            <span className="min-w-0 flex-1 truncate" title={e.step}>
              {e.step}
              {e.error && <span className="mono ml-2 text-xs text-mute">{e.error}</span>}
            </span>
            <span className="mono hidden w-28 shrink-0 text-right text-xs text-mute sm:block">
              {e.txBytes ? `${e.txBytes} B` : ''}
              {e.computeUnits ? ` · ${(e.computeUnits / 1000).toFixed(1)}k` : ''}
            </span>
            <a className="mono shrink-0 text-xs text-pq hover:underline" href={e.explorer} target="_blank" rel="noreferrer">
              {e.signature.slice(0, 6)}↗
            </a>
          </li>
        ))}
      </ul>
    </div>
  );
}

function Specs() {
  return (
    <div className="grid gap-6 md:grid-cols-[1.4fr_1fr]">
      <table className="w-full text-sm">
        <tbody>
          {SPECS.map(([k, v]) => (
            <tr key={k} className="border-t border-edge/50 first:border-0">
              <td className="py-1.5 pr-4 align-top text-mute">{k}</td>
              <td className="mono py-1.5 text-xs leading-5">{v}</td>
            </tr>
          ))}
        </tbody>
      </table>
      <div className="space-y-4 text-sm">
        <div className="rounded-xl border border-edge/70 bg-ink/50 p-3">
          <div className="text-xs uppercase tracking-wider text-mute">Why n = 16</div>
          <p className="mt-1 text-xs text-slate-300">n = 20 or 24 pushes a transfer past the 1,232-byte packet; n = 16 is the SLH-DSA-128 parameter.</p>
        </div>
        <div>
          <div className="text-xs uppercase tracking-wider text-mute">Roadmap</div>
          <ul className="mt-2 space-y-1.5">
            {ROADMAP.map(([when, what]) => (
              <li key={when} className="flex gap-3 text-xs">
                <span className="mono w-16 shrink-0 text-pq">{when}</span>
                <span className="text-slate-300">{what}</span>
              </li>
            ))}
          </ul>
        </div>
        {dep.elfBytes && (
          <div className="mono text-[11px] text-mute">
            SBPFv3 ELF {dep.elfBytes.toLocaleString()} B · sha256 {dep.elfSha256?.slice(0, 16)}...
          </div>
        )}
      </div>
    </div>
  );
}

function Downloads() {
  return (
    <div className="grid gap-4 md:grid-cols-2">
      <div id="download" className="rounded-xl border border-edge/70 bg-ink/50 p-4">
        <div className="font-semibold">Browser extension</div>
        <div className="text-xs text-mute">Chrome · Brave · Edge · Wallet Standard</div>
        <div className="mt-3 flex flex-wrap gap-2">
          <a href="/downloads/solana-pq-wallet-extension.zip" className="btn-primary !py-1.5">Download .zip</a>
          <a href="/downloads/SHA256SUMS.txt" className="btn-ghost !py-1.5 text-xs">SHA256SUMS</a>
        </div>
        <ol className="mt-3 list-decimal space-y-0.5 pl-5 text-xs text-mute">
          <li>Unzip, open <span className="mono">chrome://extensions</span>, enable Developer mode.</li>
          <li>Load unpacked → select the folder → pin Solana PQ Wallet.</li>
        </ol>
      </div>
      <div id="mobile" className="rounded-xl border border-edge/70 bg-ink/50 p-4">
        <div className="font-semibold">Mobile wallet</div>
        <div className="text-xs text-mute">iOS · Android · Expo · seed in the OS keychain</div>
        <pre className="mono mt-3 overflow-x-auto rounded-lg bg-ink p-3 text-[11px] leading-5 text-slate-300">{`npm install && npm run build:sdk
cd apps/mobile && npm install
npx expo start   # scan with Expo Go`}</pre>
      </div>
    </div>
  );
}

/** Judges' proof drawer: every landing-page number, verifiable in one click. */
export default function UnderTheHood() {
  const [tab, setTab] = useState<TabId>('bench');
  const tabs: { id: TabId; label: string }[] = [
    { id: 'bench', label: 'Benchmarks' },
    { id: 'proofs', label: `Devnet Proofs · ${PROOFS.length}` },
    { id: 'specs', label: 'Crypto Specs' },
    { id: 'downloads', label: 'Downloads' },
  ];
  return (
    <section id="specs" className="scroll-mt-20">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <h2 className="text-2xl font-semibold">Under the hood</h2>
        <span className="text-xs text-mute">
          {PROOFS.length} Devnet transactions · {ATTACKS} attacks rejected on chain
        </span>
      </div>
      <div className="card mt-4 !p-0">
        <div className="flex gap-1 overflow-x-auto border-b border-edge px-4" role="tablist">
          {tabs.map((t) => (
            <button
              key={t.id}
              role="tab"
              aria-selected={tab === t.id}
              onClick={() => setTab(t.id)}
              className={`-mb-px whitespace-nowrap border-b-2 px-3 py-3 text-sm transition ${tab === t.id ? 'border-pq text-pq' : 'border-transparent text-mute hover:text-slate-200'}`}
            >
              {t.label}
            </button>
          ))}
        </div>
        <div className="p-5">
          {tab === 'bench' && <Benchmarks />}
          {tab === 'proofs' && <Proofs />}
          {tab === 'specs' && <Specs />}
          {tab === 'downloads' && <Downloads />}
        </div>
      </div>
    </section>
  );
}

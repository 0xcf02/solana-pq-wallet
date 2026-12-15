// SPDX-License-Identifier: BUSL-1.1
// Copyright (c) 2026 0xcf02. Licensed under the Business Source License 1.1
// (see LICENSE-BSL at the repository root). Change Date: 2030-12-16.
// Change License: Apache-2.0.
'use client';

import { useEffect, useState } from 'react';
import { Connection } from '@solana/web3.js';
import {
  connectionRpc,
  migrationCommand,
  migrationScope,
  parseProgramId,
  scanProgram,
  ScanError,
  type Exposure,
  type ProgramScan,
} from '@/lib/authority-scanner';

type ClusterChoice = 'mainnet' | 'devnet' | 'custom';

export const PUBLIC_RPC = {
  mainnet: process.env.NEXT_PUBLIC_MAINNET_RPC_URL || 'https://api.mainnet-beta.solana.com',
  devnet: process.env.NEXT_PUBLIC_RPC_URL || 'https://api.devnet.solana.com',
};
const ASSESSMENT_URL =
  process.env.NEXT_PUBLIC_ASSESSMENT_URL ||
  'https://github.com/0xcf02/solana-pq-wallet/issues/new?title=Quantum%20Readiness%20Assessment%20request&labels=assessment&body=Team%3A%0AContact%3A%0ANumber%20of%20programs%3A%0A%0A(Program%20details%20are%20shared%20privately%20after%20first%20contact.)';
const MAX_PROGRAMS = 5;

const PRESETS: { label: string; cluster: ClusterChoice; ids: string }[] = [
  { label: 'Devnet: program governed by a PQ wallet', cluster: 'devnet', ids: 'BTtmBaPS3KmEFvdgYwuA2ofqnApYfbnkPjpjcj1Q7Djr' },
  { label: 'Devnet: the Solana PQ Wallet program itself', cluster: 'devnet', ids: 'PqV5rUyp4YAwKAwkoezzbZJaM5N4kZ1AkKyB9pW9Hsp' },
  { label: 'Mainnet: SPL Token (immutable)', cluster: 'mainnet', ids: 'TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA' },
];

export const EXPOSURE_STYLE: Record<Exposure, string> = {
  critical: 'border-bad/60 bg-bad/10 text-bad',
  high: 'border-warn/60 bg-warn/10 text-warn',
  medium: 'border-warn/40 bg-warn/5 text-warn',
  low: 'border-pq/50 bg-pq/10 text-pq',
  none: 'border-edge bg-ink text-mute',
};

export interface Result {
  input: string;
  scan?: ProgramScan;
  command?: string;
  error?: string;
  source?: string;
}

export async function scanViaServer(cluster: 'mainnet' | 'devnet', id: string): Promise<Result | 'fallback'> {
  const res = await fetch(`/api/scan?cluster=${cluster}&program=${encodeURIComponent(id)}`);
  const body = (await res.json().catch(() => ({}))) as { scan?: ProgramScan; command?: string; error?: string; source?: string };
  if (res.status === 503 || res.status === 429) return 'fallback';
  if (!res.ok || !body.scan) return { input: id, error: body.error ?? `HTTP ${res.status}` };
  return { input: id, scan: body.scan, command: body.command, source: body.source };
}

export async function scanInBrowser(rpcUrl: string, cluster: string, id: string): Promise<Result> {
  try {
    const conn = new Connection(rpcUrl, { commitment: 'confirmed', disableRetryOnRateLimit: true });
    const scan = await scanProgram(connectionRpc(conn), parseProgramId(id), cluster);
    return { input: id, scan, command: migrationCommand(scan, rpcUrl), source: 'browser-rpc' };
  } catch (e) {
    const msg = e instanceof ScanError ? e.message : (e as Error).message ?? String(e);
    return { input: id, error: /429|Too Many|403|fetch/i.test(msg) ? `RPC rate limited or unreachable: try again shortly or use a custom RPC (${msg.slice(0, 80)})` : msg };
  }
}

function CopyButton({ text, label = 'Copy' }: { text: string; label?: string }) {
  const [done, setDone] = useState(false);
  return (
    <button
      type="button"
      className="btn-ghost !px-2.5 !py-1 text-xs"
      onClick={() => void navigator.clipboard.writeText(text).then(() => (setDone(true), setTimeout(() => setDone(false), 1500)))}
    >
      {done ? 'Copied' : label}
    </button>
  );
}

function explorer(addr: string, cluster: string) {
  return `https://explorer.solana.com/address/${addr}${cluster === 'devnet' ? '?cluster=devnet' : ''}`;
}

function ScanCard({ r }: { r: Result }) {
  if (r.error || !r.scan) {
    return (
      <div className="card border-bad/40">
        <div className="mono text-xs text-mute">{r.input}</div>
        <div className="mt-1 text-sm text-bad">{r.error}</div>
      </div>
    );
  }
  const s = r.scan;
  return (
    <div className="card space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <a href={explorer(s.programId, s.cluster)} target="_blank" rel="noreferrer" className="mono text-sm hover:text-pq">
          {s.programId}
        </a>
        <div className="flex items-center gap-2">
          <span className={`rounded-full border px-2.5 py-0.5 text-xs font-semibold uppercase ${EXPOSURE_STYLE[s.exposure]}`}>{s.exposure} exposure</span>
          <span className="rounded-full border border-edge px-2.5 py-0.5 text-xs">{s.cluster}</span>
        </div>
      </div>
      <div className="grid gap-3 md:grid-cols-3">
        <div className="rounded-xl border border-edge p-3">
          <div className="label">Upgrade authority</div>
          <div className="text-base font-semibold">{s.classLabel}</div>
          <div className="text-[11px] text-mute">Confidence: {s.confidence}</div>
          {s.authority && (
            <a href={explorer(s.authority, s.cluster)} target="_blank" rel="noreferrer" className="mono mt-1 block break-all text-[11px] text-mute hover:text-pq">
              {s.authority}
            </a>
          )}
        </div>
        <div className="rounded-xl border border-edge p-3">
          <div className="label">PQ Key Registry</div>
          <div className="text-sm font-medium">
            {{ 'eligible-if-seed-derived': 'Eligible if seed-derived', 'member-keys': 'Per member key', 'not-applicable': 'Not applicable', 'already-pq': 'Already PQ' }[s.registry.status]}
          </div>
          <div className="mt-1 text-[11px] text-mute">{s.registry.note}</div>
        </div>
        <div className="rounded-xl border border-edge p-3">
          <div className="label">Program</div>
          <div className="text-xs text-mute">
            {s.loader}
            {s.programBytes !== null && <> &middot; {(s.programBytes / 1024).toFixed(0)} KiB</>}
            {s.lastDeploySlot !== null && <> &middot; last deploy slot {s.lastDeploySlot.toLocaleString('en-US')}</>}
          </div>
          <div className="mt-1 text-[11px] text-mute">Authorities to migrate: {s.authoritiesToMigrate}</div>
        </div>
      </div>
      <p className="text-sm">
        <b className="text-pq">Recommendation.</b> <span className="text-mute">{s.recommendation}</span>
      </p>
      <details className="text-xs text-mute">
        <summary className="cursor-pointer">How this was classified ({s.evidence.length} steps, served by {r.source})</summary>
        <ol className="mt-2 list-decimal space-y-1 pl-5">
          {s.evidence.map((e, i) => (
            <li key={i}>{e}</li>
          ))}
        </ol>
      </details>
      {r.command && (
        <div>
          <div className="mb-1 flex items-center justify-between">
            <span className="label !mb-0">Migration command</span>
            <CopyButton text={r.command} />
          </div>
          <pre className="mono max-h-64 overflow-auto rounded-xl border border-edge bg-ink p-3 text-[11px] leading-relaxed text-slate-300">{r.command}</pre>
        </div>
      )}
    </div>
  );
}

/** Self-serve PQ Exposure Report: live loader-v3 upgrade-authority scanner. */
export default function AuthorityScanner() {
  const [cluster, setCluster] = useState<ClusterChoice>('mainnet');
  const [customRpc, setCustomRpc] = useState('');
  const [input, setInput] = useState('');
  const [busy, setBusy] = useState(false);
  const [results, setResults] = useState<Result[]>([]);
  const [note, setNote] = useState<string | null>(null);

  const run = async (ids: string[], choice: ClusterChoice) => {
    setBusy(true);
    setNote(null);
    setResults([]);
    const out: Result[] = [];
    for (const id of ids) {
      let r: Result;
      if (choice === 'custom') {
        if (!/^https:\/\//.test(customRpc.trim())) {
          r = { input: id, error: 'enter an https:// RPC URL' };
        } else r = await scanInBrowser(customRpc.trim(), 'custom RPC', id);
      } else {
        const server = await scanViaServer(choice, id).catch(() => 'fallback' as const);
        if (server === 'fallback') {
          setNote('The server RPC is rate limited; scanning directly from your browser instead.');
          r = await scanInBrowser(PUBLIC_RPC[choice], choice === 'mainnet' ? 'mainnet-beta' : 'devnet', id);
        } else r = server;
      }
      out.push(r);
      setResults([...out]);
    }
    setBusy(false);
  };

  // Deep link from the landing page: /enterprise?cluster=devnet&program=<id>
  useEffect(() => {
    const q = new URLSearchParams(window.location.search);
    const program = q.get('program')?.trim();
    if (!program) return;
    const c: ClusterChoice = q.get('cluster') === 'devnet' ? 'devnet' : 'mainnet';
    setCluster(c);
    setInput(program);
    void run([program], c);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const submit = () => {
    const ids = [...new Set(input.split(/[\s,]+/).map((s) => s.trim()).filter(Boolean))];
    if (ids.length === 0) return setNote('Paste at least one program ID.');
    if (ids.length > MAX_PROGRAMS) return setNote(`Up to ${MAX_PROGRAMS} programs per scan (the Readiness Assessment scope).`);
    void run(ids, cluster);
  };

  const scans = results.flatMap((r) => (r.scan ? [r.scan] : []));
  const scope = migrationScope(scans);
  const summary = scans
    .map((s) => `${s.programId} (${s.cluster}): ${s.classLabel}, ${s.exposure} exposure${s.authority ? `, authority ${s.authority}` : ''}`)
    .join('\n');

  return (
    <div className="space-y-6">
      <div className="card space-y-4">
        <div className="flex flex-wrap gap-2" role="radiogroup" aria-label="Cluster">
          {(['mainnet', 'devnet', 'custom'] as const).map((c) => (
            <button
              key={c}
              type="button"
              role="radio"
              aria-checked={cluster === c}
              onClick={() => setCluster(c)}
              className={cluster === c ? 'btn-primary !py-1.5' : 'btn-ghost !py-1.5'}
            >
              {c === 'mainnet' ? 'Mainnet' : c === 'devnet' ? 'Devnet' : 'Custom RPC'}
            </button>
          ))}
        </div>
        {cluster === 'custom' && (
          <label className="block">
            <span className="label">RPC URL (called from your browser only)</span>
            <input className="input" placeholder="https://..." value={customRpc} onChange={(e) => setCustomRpc(e.target.value)} />
          </label>
        )}
        <label className="block">
          <span className="label">Program IDs (up to {MAX_PROGRAMS}, one per line)</span>
          <textarea className="input min-h-24" placeholder="Paste a Solana program ID" value={input} onChange={(e) => setInput(e.target.value)} />
        </label>
        <div className="flex flex-wrap items-center gap-2">
          <button type="button" className="btn-primary" disabled={busy} onClick={submit}>
            {busy ? 'Scanning...' : 'Scan upgrade authority'}
          </button>
          <span className="text-xs text-mute">Examples:</span>
          {PRESETS.map((p) => (
            <button
              key={p.ids}
              type="button"
              className="btn-ghost !px-2.5 !py-1 text-xs"
              disabled={busy}
              onClick={() => {
                setCluster(p.cluster);
                setInput(p.ids);
                void run([p.ids], p.cluster);
              }}
            >
              {p.label}
            </button>
          ))}
        </div>
        {note && <div className="text-xs text-warn">{note}</div>}
        <p className="text-[11px] text-mute">
          Reads public on-chain data only (program, ProgramData, the authority account and a few of its recent transactions). Nothing is stored. Results
          are informational, not an audit.
        </p>
      </div>

      {results.map((r) => (
        <ScanCard key={r.input} r={r} />
      ))}

      {scans.length > 0 && !busy && (
        <div className="card">
          <h3 className="text-lg font-semibold">Migration scope estimate</h3>
          <div className="mt-3 grid gap-3 md:grid-cols-4">
            <div className="rounded-xl border border-edge p-3">
              <div className="mono text-2xl text-pq">{scope.programs}</div>
              <div className="text-[11px] text-mute">programs scanned</div>
            </div>
            <div className="rounded-xl border border-edge p-3">
              <div className="mono text-2xl text-warn">{scope.exposed}</div>
              <div className="text-[11px] text-mute">with a quantum-exposed authority</div>
            </div>
            <div className="rounded-xl border border-edge p-3">
              <div className="mono text-2xl">${scope.assessmentUsd.toLocaleString('en-US')}</div>
              <div className="text-[11px] text-mute">Readiness Assessment (2 weeks)</div>
            </div>
            <div className="rounded-xl border border-edge p-3">
              <div className="mono text-2xl">
                {scope.migrationUsd ? `$${scope.migrationUsd[0] / 1000}k-${scope.migrationUsd[1] / 1000}k` : '-'}
              </div>
              <div className="text-[11px] text-mute">Migration Package, indicative ({scope.authoritiesToMigrate} authorit{scope.authoritiesToMigrate === 1 ? 'y' : 'ies'})</div>
            </div>
          </div>
          <div className="mt-4 flex flex-wrap items-center gap-3">
            <a href={ASSESSMENT_URL} target="_blank" rel="noreferrer" className="btn-primary">
              Request a Readiness Assessment
            </a>
            <CopyButton text={summary} label="Copy scan summary" />
            <span className="text-[11px] text-mute">Exposure reports stay private to your team: share the summary with us directly, never in a public thread.</span>
          </div>
        </div>
      )}
    </div>
  );
}

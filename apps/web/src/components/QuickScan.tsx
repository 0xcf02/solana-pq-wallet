// SPDX-License-Identifier: BUSL-1.1
// Copyright (c) 2026 0xcf02. Licensed under the Business Source License 1.1
// (see LICENSE-BSL at the repository root). Change Date: 2030-12-16.
// Change License: Apache-2.0.
'use client';

import { useState } from 'react';
import Link from 'next/link';
import { EXPOSURE_STYLE, PUBLIC_RPC, scanInBrowser, scanViaServer, type Result } from '@/components/AuthorityScanner';

type Cluster = 'mainnet' | 'devnet';

const PRESETS: { label: string; cluster: Cluster; id: string }[] = [
  { label: 'Governed Demo (PQ)', cluster: 'devnet', id: 'BTtmBaPS3KmEFvdgYwuA2ofqnApYfbnkPjpjcj1Q7Djr' },
  { label: 'PQ Wallet program', cluster: 'devnet', id: 'PqV5rUyp4YAwKAwkoezzbZJaM5N4kZ1AkKyB9pW9Hsp' },
  { label: 'SPL Token', cluster: 'mainnet', id: 'TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA' },
];

const short = (s: string) => `${s.slice(0, 6)}...${s.slice(-6)}`;

/** Landing-page Authority Quick-Scan: one program, live, with a deep link to the full report. */
export default function QuickScan() {
  const [cluster, setCluster] = useState<Cluster>('mainnet');
  const [input, setInput] = useState('');
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<Result | null>(null);

  const scan = async (id: string, c: Cluster) => {
    const program = id.trim();
    if (!program) return;
    setBusy(true);
    setResult(null);
    try {
      const server = await scanViaServer(c, program).catch(() => 'fallback' as const);
      setResult(server === 'fallback' ? await scanInBrowser(PUBLIC_RPC[c], c === 'mainnet' ? 'mainnet-beta' : 'devnet', program) : server);
    } finally {
      setBusy(false);
    }
  };

  const s = result?.scan;
  const full = `/enterprise?cluster=${cluster}&program=${encodeURIComponent(result?.input ?? input.trim())}`;

  return (
    <div className="card relative overflow-hidden !p-0 shadow-[0_0_80px_-30px_rgba(94,234,212,0.45)]">
      <div className="flex items-center justify-between border-b border-edge px-5 py-3">
        <div className="flex items-center gap-2 text-sm font-medium">
          <span className="relative flex h-2 w-2">
            <span className="absolute inline-flex h-full w-full animate-ping rounded-full bg-pq opacity-60" />
            <span className="relative inline-flex h-2 w-2 rounded-full bg-pq" />
          </span>
          Authority Quick-Scan
        </div>
        <div className="flex rounded-full border border-edge p-0.5 text-xs" role="radiogroup" aria-label="Cluster">
          {(['mainnet', 'devnet'] as const).map((c) => (
            <button
              key={c}
              role="radio"
              aria-checked={cluster === c}
              onClick={() => setCluster(c)}
              className={`rounded-full px-2.5 py-0.5 ${cluster === c ? 'bg-pq text-ink' : 'text-mute hover:text-pq'}`}
            >
              {c === 'mainnet' ? 'Mainnet' : 'Devnet'}
            </button>
          ))}
        </div>
      </div>

      <div className="space-y-3 p-5">
        <form
          className="flex gap-2"
          onSubmit={(e) => {
            e.preventDefault();
            void scan(input, cluster);
          }}
        >
          <input className="input" placeholder="Any Solana program ID" value={input} onChange={(e) => setInput(e.target.value)} aria-label="Program ID" />
          <button type="submit" className="btn-primary whitespace-nowrap" disabled={busy || !input.trim()}>
            {busy ? 'Scanning...' : 'Scan'}
          </button>
        </form>
        <div className="flex flex-wrap gap-1.5">
          {PRESETS.map((p) => (
            <button
              key={p.id}
              type="button"
              disabled={busy}
              className="rounded-full border border-edge px-2.5 py-1 text-xs text-mute transition hover:border-pq/60 hover:text-pq disabled:opacity-40"
              onClick={() => {
                setCluster(p.cluster);
                setInput(p.id);
                void scan(p.id, p.cluster);
              }}
            >
              {p.label}
            </button>
          ))}
        </div>

        <div className="min-h-[9.5rem] rounded-xl border border-edge/70 bg-ink/60 p-4">
          {busy && (
            <div className="flex h-full min-h-[7.5rem] items-center justify-center gap-2 text-sm text-mute">
              <span className="h-3.5 w-3.5 animate-spin rounded-full border border-edge border-t-pq" />
              Reading ProgramData live...
            </div>
          )}
          {!busy && !result && (
            <div className="flex h-full min-h-[7.5rem] flex-col items-center justify-center text-center text-sm text-mute">
              <div>Who can upgrade this program after Q-Day?</div>
              <div className="text-xs">Pick a preset or paste an ID.</div>
            </div>
          )}
          {!busy && result?.error && <div className="text-sm text-bad">{result.error}</div>}
          {!busy && s && (
            <div className="space-y-3">
              <div className="flex items-center justify-between gap-2">
                <span className="mono text-xs text-mute">{short(s.programId)}</span>
                <span className={`rounded-full border px-2.5 py-0.5 text-[11px] font-semibold uppercase ${EXPOSURE_STYLE[s.exposure]}`}>{s.exposure} exposure</span>
              </div>
              <div>
                <div className="text-lg font-semibold">{s.classLabel}</div>
                {s.authority && <div className="mono text-xs text-mute">authority {short(s.authority)}</div>}
              </div>
              <p className="line-clamp-2 text-xs text-mute">{s.recommendation}</p>
            </div>
          )}
        </div>

        <div className="flex items-center justify-between text-xs text-mute">
          <span>Public on-chain data only. Nothing stored.</span>
          <Link href={result ? full : '/enterprise'} className="text-pq hover:underline">
            {result ? 'Full report & migration plan →' : 'Batch scan →'}
          </Link>
        </div>
      </div>
    </div>
  );
}

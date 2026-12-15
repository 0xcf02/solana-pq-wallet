// SPDX-License-Identifier: BUSL-1.1
// Copyright (c) 2026 0xcf02. Licensed under the Business Source License 1.1
// (see LICENSE-BSL at the repository root). Change Date: 2030-12-16.
// Change License: Apache-2.0.
/**
 * Upgrade-authority exposure scan (`GET /api/scan?cluster=mainnet|devnet&program=<id>`).
 *
 * Server-side so visitors are not limited by the public RPC from their own
 * browser. Only configured endpoints are ever called (no user-supplied URL),
 * each in turn until one answers; when all are rate limited the caller gets
 * a 503 and the page falls back to a direct browser scan.
 *
 * Env: MAINNET_RPC_URL (private, preferred), NEXT_PUBLIC_MAINNET_RPC_URL,
 *      RELAY_RPC_URL / NEXT_PUBLIC_RPC_URL (Devnet).
 */
import { Connection } from '@solana/web3.js';
import { connectionRpc, migrationCommand, parseProgramId, scanProgram, ScanError, type ProgramScan } from '@/lib/authority-scanner';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

const PUBLIC_RPC = { mainnet: 'https://api.mainnet-beta.solana.com', devnet: 'https://api.devnet.solana.com' } as const;
type Cluster = keyof typeof PUBLIC_RPC;

function endpoints(cluster: Cluster): string[] {
  const env =
    cluster === 'mainnet'
      ? [process.env.MAINNET_RPC_URL, process.env.NEXT_PUBLIC_MAINNET_RPC_URL]
      : [process.env.DEVNET_RPC_URL, process.env.RELAY_RPC_URL, process.env.NEXT_PUBLIC_RPC_URL];
  return [...new Set([...env.filter((u): u is string => !!u?.trim()), PUBLIC_RPC[cluster]])];
}

const cache = new Map<string, { at: number; scan: ProgramScan }>();
const CACHE_MS = 60_000;
const hits = new Map<string, { n: number; reset: number }>();

function limited(ip: string): boolean {
  const now = Date.now();
  if (hits.size > 20_000) for (const [k, v] of hits) if (v.reset < now) hits.delete(k);
  const b = hits.get(ip);
  if (!b || b.reset < now) {
    hits.set(ip, { n: 1, reset: now + 10 * 60_000 });
    return false;
  }
  return ++b.n > 30;
}

const json = (body: unknown, status = 200) => Response.json(body, { status, headers: { 'cache-control': 'no-store' } });

const RATE_LIMITED = /429|403|Too Many Requests|rate limit|fetch failed|ETIMEDOUT|ECONNRESET/i;

export async function GET(req: Request) {
  const url = new URL(req.url);
  const cluster = (url.searchParams.get('cluster') ?? 'mainnet') as Cluster;
  if (!(cluster in PUBLIC_RPC)) return json({ error: 'cluster must be mainnet or devnet' }, 400);
  const ip = req.headers.get('x-forwarded-for')?.split(',')[0]?.trim() || req.headers.get('x-real-ip') || 'local';
  if (limited(ip)) return json({ error: 'rate limited: 30 scans per 10 minutes' }, 429);

  let program;
  try {
    program = parseProgramId(url.searchParams.get('program') ?? '');
  } catch (e) {
    return json({ error: (e as Error).message }, 400);
  }
  const key = `${cluster}:${program.toBase58()}`;
  const cached = cache.get(key);
  const publicRpc = PUBLIC_RPC[cluster];
  if (cached && Date.now() - cached.at < CACHE_MS) {
    return json({ scan: cached.scan, command: migrationCommand(cached.scan, publicRpc), source: 'cache' });
  }

  let lastError = 'no RPC endpoint configured';
  for (const [i, endpoint] of endpoints(cluster).entries()) {
    try {
      const conn = new Connection(endpoint, { commitment: 'confirmed', disableRetryOnRateLimit: true });
      const scan = await scanProgram(connectionRpc(conn), program, cluster === 'mainnet' ? 'mainnet-beta' : 'devnet');
      cache.set(key, { at: Date.now(), scan });
      if (cache.size > 2_000) cache.delete(cache.keys().next().value!);
      return json({ scan, command: migrationCommand(scan, publicRpc), source: `server-rpc-${i + 1}` });
    } catch (e) {
      if (e instanceof ScanError) return json({ error: e.message }, e.status);
      lastError = (e as Error).message ?? String(e);
      if (!RATE_LIMITED.test(lastError)) break;
    }
  }
  return json({ error: `RPC unavailable or rate limited (${lastError.slice(0, 160)})`, fallback: 'browser' }, 503);
}

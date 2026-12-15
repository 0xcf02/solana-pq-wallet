/**
 * Relayer rate budgets (security review SR-09).
 *
 * v0.3.1 kept fixed-window counters in memory per serverless instance and
 * checked them before its awaits but charged them after, so concurrent
 * requests overshot, one transaction with 6 `Initialize` passed a cap of 3,
 * and every new instance started from zero.
 *
 * `reserve` is atomic: it adds the uses first and rolls them back if the
 * window total would exceed the cap, so concurrent requests can never
 * overshoot. `release` gives a reservation back (for example when the
 * transaction fails simulation). With `UPSTASH_REDIS_REST_URL` and
 * `UPSTASH_REDIS_REST_TOKEN` (or Vercel KV's `KV_REST_API_URL` and
 * `KV_REST_API_TOKEN`) set, counters live in Redis and are shared by every
 * instance; otherwise they are per instance and `shared` is false.
 */

export interface RateStore {
  /** True when counters are shared across serverless instances. */
  readonly shared: boolean;
  /** Atomically add `uses` to `key`'s current window unless that would exceed `max`. */
  reserve(key: string, max: number, windowMs: number, uses?: number): Promise<boolean>;
  /** Give back `uses` previously reserved in the current window. */
  release(key: string, windowMs: number, uses?: number): Promise<void>;
}

const windowKey = (key: string, windowMs: number, now: number) => `${key}:${Math.floor(now / windowMs)}`;

export class MemoryRateStore implements RateStore {
  readonly shared = false;
  private readonly counts = new Map<string, { n: number; expires: number }>();
  constructor(private readonly now: () => number = Date.now) {}

  async reserve(key: string, max: number, windowMs: number, uses = 1): Promise<boolean> {
    const now = this.now();
    if (this.counts.size > 50_000) for (const [k, v] of this.counts) if (v.expires < now) this.counts.delete(k);
    const k = windowKey(key, windowMs, now);
    const cur = this.counts.get(k)?.n ?? 0;
    if (cur + uses > max) return false;
    this.counts.set(k, { n: cur + uses, expires: now + windowMs });
    return true;
  }

  async release(key: string, windowMs: number, uses = 1): Promise<void> {
    const k = windowKey(key, windowMs, this.now());
    const c = this.counts.get(k);
    if (c) c.n = Math.max(0, c.n - uses);
  }
}

type FetchLike = (url: string, init: { method: string; headers: Record<string, string>; body: string }) => Promise<{ ok: boolean; status: number; json(): Promise<unknown> }>;

/** Upstash Redis over its REST pipeline API: INCRBY is atomic per key. */
export class RedisRestRateStore implements RateStore {
  readonly shared = true;
  constructor(
    private readonly url: string,
    private readonly token: string,
    private readonly fetchImpl: FetchLike = globalThis.fetch as unknown as FetchLike,
    private readonly now: () => number = Date.now,
  ) {}

  private async pipeline(cmds: (string | number)[][]): Promise<unknown[]> {
    const res = await this.fetchImpl(`${this.url.replace(/\/$/, '')}/pipeline`, {
      method: 'POST',
      headers: { authorization: `Bearer ${this.token}`, 'content-type': 'application/json' },
      body: JSON.stringify(cmds),
    });
    if (!res.ok) throw new Error(`rate store HTTP ${res.status}`);
    const out = (await res.json()) as { result?: unknown; error?: string }[];
    const err = out.find((r) => r.error);
    if (err) throw new Error(`rate store: ${err.error}`);
    return out.map((r) => r.result);
  }

  async reserve(key: string, max: number, windowMs: number, uses = 1): Promise<boolean> {
    const k = `pqw-relay:${windowKey(key, windowMs, this.now())}`;
    const [n] = await this.pipeline([
      ['INCRBY', k, uses],
      ['PEXPIRE', k, windowMs],
    ]);
    if (Number(n) <= max) return true;
    await this.pipeline([['DECRBY', k, uses]]);
    return false;
  }

  async release(key: string, windowMs: number, uses = 1): Promise<void> {
    const k = `pqw-relay:${windowKey(key, windowMs, this.now())}`;
    await this.pipeline([['DECRBY', k, uses]]);
  }
}

export function createRateStore(env: Record<string, string | undefined>, fetchImpl?: FetchLike): RateStore {
  const url = env.UPSTASH_REDIS_REST_URL ?? env.KV_REST_API_URL;
  const token = env.UPSTASH_REDIS_REST_TOKEN ?? env.KV_REST_API_TOKEN;
  return url && token ? new RedisRestRateStore(url, token, fetchImpl) : new MemoryRateStore();
}

/**
 * Reserve several budgets as one unit: all or nothing. Returns a release
 * function for the whole set, or null if any budget is exhausted (in which
 * case nothing stays reserved).
 */
export async function reserveAll(
  store: RateStore,
  budgets: { key: string; max: number; windowMs: number; uses?: number }[],
): Promise<(() => Promise<void>) | null> {
  const taken: typeof budgets = [];
  const release = async () => {
    await Promise.all(taken.map((b) => store.release(b.key, b.windowMs, b.uses ?? 1)));
  };
  for (const b of budgets) {
    if ((b.uses ?? 1) <= 0) continue;
    if (!(await store.reserve(b.key, b.max, b.windowMs, b.uses ?? 1))) {
      await release();
      return null;
    }
    taken.push(b);
  }
  return release;
}

/** Client key for per-IP budgets: IPv6 addresses are grouped by /64. */
export function clientKey(forwardedFor: string | null): string {
  const first = (forwardedFor ?? '').split(',')[0]!.trim() || 'unknown';
  if (!first.includes(':')) return first;
  const groups = first.replace(/^\[|\]$/g, '').split('::');
  const head = groups[0]!.split(':').filter(Boolean);
  const tail = groups.length > 1 ? groups[1]!.split(':').filter(Boolean) : [];
  const full = [...head, ...Array(Math.max(0, 8 - head.length - tail.length)).fill('0'), ...tail];
  return `${full.slice(0, 4).map((g) => g.toLowerCase().replace(/^0+(?=.)/, '')).join(':')}::/64`;
}

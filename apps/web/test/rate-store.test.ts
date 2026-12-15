/**
 * SR-09: atomic, shareable relayer budgets. v0.3.1 checked counters before
 * its awaits and charged them after, per instance; these tests show the old
 * overshoot and that `reserve` cannot overshoot, all-or-nothing reservation,
 * the Redis REST protocol, and IPv6 /64 grouping.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { clientKey, createRateStore, MemoryRateStore, RedisRestRateStore, reserveAll } from '../src/lib/rate-store';

test('concurrent reservations never exceed the cap (the v0.3.1 check-then-charge overshoot)', async () => {
  // v0.3.1 pattern: every request checks, awaits (simulation), then charges.
  let count = 0;
  const legacy = async () => {
    if (count >= 3) return false;
    await new Promise((r) => setTimeout(r, 5));
    count += 1;
    return true;
  };
  const old = (await Promise.all(Array.from({ length: 10 }, legacy))).filter(Boolean).length;
  assert.ok(old > 3, `v0.3.1 pattern admitted ${old} of a cap of 3`);

  const store = new MemoryRateStore();
  const admitted = (await Promise.all(Array.from({ length: 10 }, () => store.reserve('init:ip', 3, 60_000)))).filter(Boolean).length;
  assert.equal(admitted, 3);
});

test('one transaction with several Initialize is charged all its uses', async () => {
  const store = new MemoryRateStore();
  assert.equal(await store.reserve('init:ip', 3, 60_000, 6), false, '6 Initialize cannot pass a cap of 3');
  assert.equal(await store.reserve('init:ip', 3, 60_000, 3), true);
});

test('reserveAll is all or nothing, and release gives budgets back', async () => {
  const store = new MemoryRateStore();
  await store.reserve('global', 1, 60_000);
  const r = await reserveAll(store, [
    { key: 'wallet:a', max: 5, windowMs: 60_000 },
    { key: 'global', max: 1, windowMs: 60_000 },
  ]);
  assert.equal(r, null);
  assert.equal(await store.reserve('wallet:a', 5, 60_000, 5), true, 'wallet:a was released when global failed');
  await store.release('wallet:a', 60_000, 5);
  const ok = await reserveAll(store, [{ key: 'wallet:a', max: 5, windowMs: 60_000, uses: 2 }]);
  assert.ok(ok);
  await ok!();
  assert.equal(await store.reserve('wallet:a', 5, 60_000, 5), true, 'release after a failed simulation');
});

test('Redis REST store: atomic INCRBY, rollback past the cap, shared flag', async () => {
  const db = new Map<string, number>();
  const calls: unknown[][][] = [];
  const fetchImpl = async (_url: string, init: { body: string }) => {
    const cmds = JSON.parse(init.body) as (string | number)[][];
    calls.push(cmds);
    const out = cmds.map(([op, k, v]) => {
      const key = String(k);
      if (op === 'INCRBY') db.set(key, (db.get(key) ?? 0) + Number(v));
      if (op === 'DECRBY') db.set(key, (db.get(key) ?? 0) - Number(v));
      return { result: op === 'PEXPIRE' ? 1 : db.get(key) };
    });
    return { ok: true, status: 200, json: async () => out };
  };
  const store = new RedisRestRateStore('https://example.upstash.io', 'token', fetchImpl, () => 0);
  assert.equal(store.shared, true);
  assert.equal(await store.reserve('tx', 2, 1_000), true);
  assert.equal(await store.reserve('tx', 2, 1_000), true);
  assert.equal(await store.reserve('tx', 2, 1_000), false);
  assert.equal(db.get('pqw-relay:tx:0'), 2, 'the rejected reservation was rolled back');
  assert.deepEqual(calls[0], [['INCRBY', 'pqw-relay:tx:0', 1], ['PEXPIRE', 'pqw-relay:tx:0', 1000]]);
  assert.equal(createRateStore({}).shared, false);
  assert.equal(createRateStore({ KV_REST_API_URL: 'https://x', KV_REST_API_TOKEN: 't' }).shared, true);
});

test('IPv6 clients are grouped by /64, IPv4 kept, first forwarded hop used', () => {
  assert.equal(clientKey('2001:db8:1:2:aaaa::1, 10.0.0.1'), '2001:db8:1:2::/64');
  assert.equal(clientKey('2001:0db8:0001:0002:ffff:ffff:ffff:ffff'), '2001:db8:1:2::/64');
  assert.equal(clientKey('203.0.113.9, 10.0.0.1'), '203.0.113.9');
  assert.equal(clientKey(null), 'unknown');
});

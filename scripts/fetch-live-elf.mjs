#!/usr/bin/env node
// Fetch the ELF that the Devnet program serves today (read-only JSON-RPC, no
// keys) into target/fixtures/live/pq_wallet.so, for the mandatory upgrade
// rehearsal (tests/integration/tests/upgrade_rehearsal.rs): a copy of the
// live program is upgraded to the candidate build, which must then upgrade
// itself again. The bytes are trimmed to docs/deployment.json `elfBytes` and
// must hash to its `elfSha256`, so a mismatch between the record and the
// chain fails here, not later.
//
// Usage: node scripts/fetch-live-elf.mjs [RPC_URL]
import { createHash } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const rpcUrl = process.argv[2] ?? process.env.DEVNET_RPC_URL ?? 'https://api.devnet.solana.com';
const dep = JSON.parse(readFileSync(join(root, 'docs', 'deployment.json'), 'utf8'));
if (dep.cluster !== 'devnet') throw new Error('docs/deployment.json is not a Devnet record');

async function call(method, params) {
  for (let attempt = 1; ; attempt++) {
    try {
      const r = await fetch(rpcUrl, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }) });
      const b = await r.json();
      if (b.error) throw new Error(JSON.stringify(b.error));
      return b.result.value;
    } catch (e) {
      if (attempt >= 5) throw e;
      await new Promise((res) => setTimeout(res, 1500 * attempt));
    }
  }
}

const pd = await call('getAccountInfo', [dep.programData, { encoding: 'base64', commitment: 'finalized' }]);
if (!pd) throw new Error(`ProgramData ${dep.programData} not found`);
const data = Buffer.from(pd.data[0], 'base64');
const elf = data.subarray(45, 45 + dep.elfBytes);
const sha = createHash('sha256').update(elf).digest('hex');
if (sha !== dep.elfSha256) throw new Error(`live ELF ${sha} != docs/deployment.json ${dep.elfSha256}`);
const out = join(root, 'target', 'fixtures', 'live');
mkdirSync(out, { recursive: true });
writeFileSync(join(out, 'pq_wallet.so'), elf);
writeFileSync(
  join(out, 'fetch.json'),
  JSON.stringify({ programId: dep.programId, programData: dep.programData, programDataBytes: data.length - 45, elfBytes: elf.length, elfSha256: sha, fetchedAt: new Date().toISOString() }, null, 2) + '\n',
);
console.log(`live ELF ${sha} (${elf.length} B, ProgramData capacity ${data.length - 45} B) -> target/fixtures/live/pq_wallet.so`);

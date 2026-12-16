#!/usr/bin/env node
// Fetch Blueshift Vector and its Falcon-512 verifier (MIT) for the LiteSVM
// test in tests/integration/tests/squads.rs that makes a Vector Falcon-512
// account a Squads v4 member beside PQ wallets (second review, item 11).
//
// Both binaries are the ones Vector's own tests run at commit 4a6177e (the
// commit whose README was read: "Vector 2.0 is not deployed"),
// `crates/testing/vector.so` and `tests/verifiers/falcon512.so`; the test's
// client is vector-signer at the same commit, so client and programs agree. Each file
// must match the SHA-256 pinned below. Vector 2.0 is not deployed (its README,
// commit 4a6177e); the Falcon-512 verifier is deployed on Devnet and mainnet,
// but this test runs the pinned build, not the deployed one.
//
// Usage: node scripts/fetch-vector-fixture.mjs
import { createHash } from 'node:crypto';
import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const REV = '4a6177ecf1fe335c7172674c7c448b2b55312e51';
const FILES = {
  'vector.so': { path: 'crates/testing/vector.so', sha256: 'ef7c223d6383a84cc076dceb8529709c42e57ede38ef5290f2ebe17dbb51dd23' },
  'falcon512.so': { path: 'tests/verifiers/falcon512.so', sha256: '444b78a761ccf8c08c630fa56bb1264fbb35c4387cb6b1d4c691a8815a71e875' },
};
const out = join(dirname(fileURLToPath(import.meta.url)), '..', 'target', 'fixtures', 'vector');
mkdirSync(out, { recursive: true });
const record = { repository: 'https://github.com/blueshift-gg/vector', commit: REV, license: 'MIT', files: {} };
for (const [name, f] of Object.entries(FILES)) {
  const url = `https://raw.githubusercontent.com/blueshift-gg/vector/${REV}/${f.path}`;
  const res = await fetch(url);
  if (!res.ok) throw new Error(`${url}: HTTP ${res.status}`);
  const bytes = Buffer.from(await res.arrayBuffer());
  const sha = createHash('sha256').update(bytes).digest('hex');
  if (sha !== f.sha256) throw new Error(`${name}: SHA-256 ${sha} != pinned ${f.sha256}`);
  writeFileSync(join(out, name), bytes);
  record.files[name] = { path: f.path, bytes: bytes.length, sha256: sha };
  console.log(`${name}: ${bytes.length} B, sha256 ${sha}`);
}
writeFileSync(join(out, 'fetch.json'), JSON.stringify(record, null, 2) + '\n');

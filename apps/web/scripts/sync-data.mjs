// Copy benchmark, deployment and Devnet evidence JSON from /docs into the
// app so pages can import them at build time.
import { copyFileSync, existsSync, mkdirSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const docs = resolve(here, '../../../docs');
const out = resolve(here, '../src/data');
mkdirSync(out, { recursive: true });

for (const name of ['benchmarks.json', 'deployment.json', 'devnet-evidence.json', 'governance-evidence.json']) {
  const src = resolve(docs, name);
  if (existsSync(src)) copyFileSync(src, resolve(out, name));
  else if (!existsSync(resolve(out, name))) writeFileSync(resolve(out, name), '{}\n');
}
console.log('synced docs/*.json -> apps/web/src/data');

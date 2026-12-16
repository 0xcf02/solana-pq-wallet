// SPDX-License-Identifier: BUSL-1.1
// Copyright (c) 2026 0xcf02. Licensed under the Business Source License 1.1
// (see LICENSE-BSL at the repository root). Change Date: 2030-12-16.
// Change License: Apache-2.0.
/**
 * Re-render docs/DEVNET.md from the committed Devnet JSON (no network).
 * `--check` fails if the committed file differs from the rendering.
 */
import { readFileSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { renderDevnetMd } from './devnet-md.js';

const docs = resolve(dirname(fileURLToPath(import.meta.url)), '../../../docs');
const out = resolve(docs, 'DEVNET.md');
const md = renderDevnetMd(docs);
if (process.argv.includes('--check')) {
  if (readFileSync(out, 'utf8').replace(/\r\n/g, '\n') !== md) {
    console.error('docs/DEVNET.md is stale: run `npm run devnet:md -w @0xcf02/solana-pq`');
    process.exit(1);
  }
  console.log('docs/DEVNET.md matches the committed Devnet JSON');
} else {
  writeFileSync(out, md);
  console.log('wrote docs/DEVNET.md');
}

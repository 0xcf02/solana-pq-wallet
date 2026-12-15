/**
 * Gap 5: every check that protects the wallet owner before something is
 * signed lives in an Apache-2.0 file, never in a BSL-1.1 module. The BSL
 * file list is read from LICENSE-BSL at the repository root.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('../../../', import.meta.url));
const bsl = [...readFileSync(`${root}LICENSE-BSL`, 'utf8').matchAll(/^\s+- (\S+)$/gm)].map((m) => m[1]!);

/** Safety-critical function -> the Apache-2.0 SDK file that defines it. */
const SAFETY: Record<string, string> = {
  checkUpgradeBuffer: 'packages/sdk/src/loader-v3.ts', // SR-05
  verifyUpgradeBuffer: 'packages/sdk/src/loader-v3.ts', // SR-05
  checkJupiterBuild: 'packages/sdk/src/swap-checks.ts', // swap fee and route vs quote
  verifyRelayReply: 'packages/sdk/src/relay.ts', // SR-02
  verifyBuiltRelayReply: 'packages/sdk/src/relay.ts', // SR-02, v0 / v1
  checkExpiryPolicy: 'packages/sdk/src/wallet.ts', // SR-10
  inspectWalletInstruction: 'packages/sdk/src/inspect.ts', // dApp instruction grading
  planDappTransaction: 'packages/sdk/src/dapp.ts', // SR-04
  scanLeafExposures: 'packages/sdk/src/history.ts', // SR-01
  reserveLeaf: 'packages/sdk/src/leaf-tracker.ts', // SR-16
  verifySignatures: 'packages/sdk/src/tx-format.ts',
};

test('the BSL list is parsed', () => {
  assert.ok(bsl.includes('packages/sdk/src/governance.ts'));
  assert.ok(bsl.length >= 10);
});

test('safety-critical checks are defined in Apache-2.0 files', () => {
  for (const [fn, file] of Object.entries(SAFETY)) {
    assert.ok(!bsl.includes(file), `${file} (${fn}) is listed in LICENSE-BSL`);
    const src = readFileSync(`${root}${file}`, 'utf8');
    assert.ok(new RegExp(`export (async )?function ${fn}\\b`).test(src), `${fn} is not defined in ${file}`);
    assert.ok(!/BUSL-1\.1/.test(src.slice(0, 400)), `${file} carries a BSL header`);
  }
});

test('BSL modules only re-export the Apache checks, they do not redefine them', () => {
  for (const file of bsl.filter((f) => f.startsWith('packages/sdk/src/'))) {
    const src = readFileSync(`${root}${file}`, 'utf8');
    for (const fn of Object.keys(SAFETY)) {
      assert.ok(!new RegExp(`export (async )?function ${fn}\\b`).test(src), `${fn} is defined in BSL file ${file}`);
    }
  }
});

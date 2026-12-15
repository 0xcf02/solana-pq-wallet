#!/usr/bin/env node
// Executable proofs of concept for the five Medium findings (SR-01..SR-05) of
// docs/SECURITY_REVIEW.md, and for SR-09: revert one fix at a time and require
// the regression test that replays the exploit to FAIL, then restore the fix.
// A test that still passes with its fix reverted would not prove anything.
// Output: docs/assurance/pocs.txt. Usage: node scripts/poc-check.mjs
import { execSync } from 'node:child_process';
import { readFileSync, writeFileSync } from 'node:fs';

const MUTANTS = [
  {
    id: 'SR-01',
    what: 'no on-chain leaf-history scan before the first signature in a tree',
    file: 'packages/sdk/src/client.ts',
    from: '    if (!this.historyScan) return null;\n',
    to: '    if (this.historyScan || !this.historyScan) return null;\n',
    test: 'npx tsx --test packages/sdk/test/security-remediation.test.ts',
  },
  {
    id: 'SR-02',
    what: "the relay reply's message is not compared with the submitted one",
    file: 'packages/sdk/src/relay.ts',
    from: "  if (!bytesEqual(returned.serializeMessage(), submitted.serializeMessage())) bad('the relayer changed the transaction message');",
    to: '  void submitted;',
    test: 'npx tsx --test packages/sdk/test/security-remediation.test.ts',
  },
  {
    id: 'SR-03',
    what: "the relayer's simulated balance drop is not capped",
    file: 'apps/web/src/lib/relay-policy.ts',
    from: '  if (outflow > cap) fail(',
    to: '  if (false && outflow > cap) fail(',
    test: 'npx tsx --test apps/web/test/relay-policy.test.ts',
  },
  {
    id: 'SR-04',
    what: 'dApp instructions that list the gas burner are not refused',
    file: 'packages/sdk/src/dapp.ts',
    from: '    if (ix.programId.equals(feePayer) || ix.keys.some((k) => k.pubkey.equals(feePayer))) {',
    to: '    if (false) {',
    test: 'npx tsx --test packages/sdk/test/security-remediation.test.ts',
  },
  {
    id: 'SR-05',
    what: "an upgrade is signed without checking the buffer's authority",
    file: 'packages/sdk/src/loader-v3.ts',
    from: '  if (!b.authority?.equals(authority)) {',
    to: '  if (false) {',
    test: 'npx tsx --test packages/sdk/test/security-remediation.test.ts',
  },
  {
    id: 'SR-09',
    what: 'rate budgets checked without reserving (check-then-charge)',
    file: 'apps/web/src/lib/rate-store.ts',
    from: '    if (cur + uses > max) return false;',
    to: '    if (cur >= max + uses) return false;',
    test: 'npx tsx --test apps/web/test/rate-store.test.ts',
  },
];

const lines = [`Proof-of-concept check, scripts/poc-check.mjs, ${new Date().toISOString().slice(0, 10)}.`, 'Each fix is reverted in turn; the exploit-replaying test must fail (KILLED).', ''];
let ok = true;
for (const m of MUTANTS) {
  const orig = readFileSync(m.file, 'utf8');
  if (orig.split(m.from).length !== 2) throw new Error(`${m.id}: pattern not unique in ${m.file}`);
  writeFileSync(m.file, orig.replace(m.from, m.to));
  let failed = false;
  let names = '';
  try {
    execSync(m.test, { stdio: 'pipe', encoding: 'utf8' });
  } catch (e) {
    failed = true;
    names = [...String(e.stdout).matchAll(/^not ok \d+ - (.+)$/gm)].map((x) => x[1]).filter((n) => !n.includes('.test.ts')).slice(0, 2).join('; ');
  } finally {
    writeFileSync(m.file, orig);
  }
  ok &&= failed;
  lines.push(`${failed ? 'KILLED  ' : 'SURVIVED'} ${m.id} ${m.what}${failed ? `  (${names})` : ''}`);
  console.log(lines.at(-1));
}
writeFileSync('docs/assurance/pocs.txt', lines.join('\n') + '\n');
process.exit(ok ? 0 : 1);

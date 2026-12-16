#!/usr/bin/env node
// Fill the generated blocks of README.md from the committed artifacts, like the
// whitepaper: <!-- generated:NAME --> ... <!-- /generated:NAME -->.
//   node scripts/render-readme.mjs           rewrite README.md
//   node scripts/render-readme.mjs --check   fail if README.md differs (CI)
import { readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const json = (p) => JSON.parse(readFileSync(join(root, p), 'utf8'));
const n = (x) => Number(x).toLocaleString('en-US');
const tx = (sig) => `https://explorer.solana.com/tx/${sig}?cluster=devnet`;

const b16 = json('docs/benchmarks.json');
const b24 = json('docs/benchmarks-n24.json');
const dep = json('docs/deployment.json');
const dev = json('docs/devnet-evidence.json');
if (dep.elfSha256 !== b16.programSha256) throw new Error('docs/deployment.json and docs/benchmarks.json name different builds');

const blocks = {};

blocks.program = `Written with [Pinocchio](https://github.com/anza-xyz/pinocchio) 0.12: no allocator, zero-copy state,
${n(b16.programBytes)}-byte SBPFv3 ELF \`${b16.programSha256.slice(0, 8)}…\` (protocol v${dep.protocol}), the build Devnet serves
([\`docs/deployment.json\`](docs/deployment.json)).`;

const LABELS = [
  ['initialize', 'legacy', 'Initialize (no PQ signature)'],
  ['transfer_sol', 'legacy', 'PQ SOL transfer'],
  ['transfer_sol', 'v1', 'PQ SOL transfer'],
  ['transfer_token', 'legacy', 'PQ SPL transfer (`TransferChecked`)'],
  ['transfer_token_with_transfer_hook', 'legacy', 'PQ Token-2022 transfer with a transfer hook'],
  ['execute_system_transfer', 'legacy', 'PQ arbitrary CPI (`Execute`, system transfer)'],
  ['rotate_root_stage', 'legacy', '`RotateRoot` (stage)'],
  ['confirm_rotation', 'legacy', '`ConfirmRotation`'],
  ['rotation_stage_and_confirm_one_tx', 'v1', 'Rotation, both steps in one transaction'],
  ['revoke_leaves', 'legacy', '`RevokeLeaves`'],
  ['transfer_sol_hybrid_guardian_is_fee_payer', 'legacy', 'Hybrid SOL transfer, guardian = fee payer'],
  ['transfer_sol_hybrid_separate_guardian', 'legacy', 'Hybrid SOL transfer, separate guardian'],
  ['set_guardian', 'legacy', '`SetGuardian`'],
  ['set_escape_delay', 'legacy', '`SetEscapeDelay` (escape opt-in, protocol v4)'],
  ['guardian_escape_start', 'legacy', '`GuardianEscape` start'],
  ['guardian_escape_complete', 'legacy', '`GuardianEscape` complete'],
  ['execute_loader_v3_upgrade', 'legacy', 'PQ program upgrade (`Execute` + loader-v3 `Upgrade`)'],
  ['execute_loader_v3_set_authority', 'legacy', 'PQ upgrade-authority hand-off (`SetAuthority`)'],
];
const row = (r, label) => `| ${label} | ${r.format} | ${r.samples} | ${n(r.cuMin)} | ${n(r.cuMean)} | ${n(r.cuMax)} | ${n(r.txBytes)} |`;
const find = (set, action, format) =>
  set.results.find((r) => r.action === action && r.format === format) ?? (() => { throw new Error(`no benchmark ${action}/${format}`); })();
const covered = new Set(LABELS.map(([a, f]) => `${a}/${f}`));
const missing = b16.results.filter((r) => !covered.has(`${r.action}/${r.format}`));
if (missing.length) throw new Error(`benchmarks without a README label: ${missing.map((r) => r.action).join(', ')}`);
const t24 = find(b24, 'transfer_sol', 'v1');
blocks.benchmarks = `Measured by [\`tests/integration/tests/benchmarks.rs\`](tests/integration/tests/benchmarks.rs) on ${b16.runtime},
ELF \`${b16.programSha256.slice(0, 8)}…\` (protocol v${dep.protocol}, the build Devnet serves; [\`docs/benchmarks.json\`](docs/benchmarks.json),
n = 24 in [\`docs/benchmarks-n24.json\`](docs/benchmarks-n24.json)). Keys and the clock are seeded, so reruns are
byte-identical; CI regenerates and compares the files, and \`scripts/render-readme.mjs --check\` this table.
The PQ authorization header is ${n(b16.authHeaderBytes)} bytes at n = 16 and ${n(b24.authHeaderBytes)} bytes at n = 24.

| Action | Format | Samples | CU min | CU mean | CU max | Tx (B) |
|---|---|---:|---:|---:|---:|---:|
${LABELS.map(([a, f, label]) => row(find(b16, a, f), label)).join('\n')}
${row(t24, 'n = 24: PQ SOL transfer (benchmark build only)')}

Transfer-hook accounts that fit: ${b16.hookCapacity.legacyMax} in a legacy transaction, ${b16.hookCapacity.v1Max} in v1 (the program's maximum is
${b16.hookCapacity.programMax}; ${b16.hookCapacity.bytesPerHookAccount} bytes per account).`;

const attack = (e) => /(^|: )Attack:|\(expected[ :]/i.test(e.step);
const sections = [...new Set(dev.evidence.map((e) => e.section))];
blocks.devnet = `All transactions below are real; [docs/DEVNET.md](docs/DEVNET.md) links each one (raw data:
[devnet-evidence.json](docs/devnet-evidence.json)). They were recorded on ${dev.ranAt.slice(0, 10)} against the build Devnet serves,
\`${dep.elfSha256.slice(0, 8)}…\` (protocol v${dep.protocol}), which the program's own PQ + guardian authority installed on
${dep.deployedAt.slice(0, 10)}: \`ExtendProgram\` [\`${dep.extendTx.slice(0, 8)}...\`](${tx(dep.extendTx)}), upgrade
[\`${dep.deployTx.slice(0, 8)}...\`](${tx(dep.deployTx)}), after a rehearsal on a throwaway copy. Its ProgramData hashes to
\`${dep.elfSha256.slice(0, 8)}…\`, the same as \`target/deploy/pq_wallet.so\` (\`scripts/onchain-program-hash.mjs\`).

| Section | Transactions | Rejected attacks |
|---|---:|---:|
${sections.map((s) => `| ${s} | ${dev.evidence.filter((e) => e.section === s).length} | ${dev.evidence.filter((e) => e.section === s && attack(e)).length} |`).join('\n')}

| Step | Result | Bytes | CU | Tx |
|---|---|---:|---:|---|
${dev.evidence
  .map(
    (e) =>
      `| ${e.step} | ${e.note ? (e.error ? `rejected \`${e.error.replace(/ \(0x[0-9a-f]+\)$/, '')}\`` : 'failed as intended') : 'success'} | ${e.txBytes ? n(e.txBytes) : ''} | ${e.computeUnits ? n(e.computeUnits) : ''} | [${e.signature.slice(0, 8)}...](${e.explorer}) |`,
  )
  .join('\n')}

Program governance on Devnet (the upgrade, its rehearsal, the hand-off of the authority and the Squads multisig) is
in [docs/DEVNET.md](docs/DEVNET.md) and Section 8.`;

const path = join(root, 'README.md');
const before = readFileSync(path, 'utf8').replace(/\r\n/g, '\n');
let after = before;
for (const [name, body] of Object.entries(blocks)) {
  const re = new RegExp(`(<!-- generated:${name} -->)[\\s\\S]*?(<!-- /generated:${name} -->)`);
  if (!re.test(after)) throw new Error(`README.md has no generated:${name} block`);
  after = after.replace(re, (_m, open, close) => `${open}\n${body}\n${close}`);
}
if (process.argv.includes('--check')) {
  if (after !== before) {
    console.error('README.md generated blocks are stale: run node scripts/render-readme.mjs');
    process.exit(1);
  }
  console.log('README.md generated blocks match the committed artifacts');
} else {
  writeFileSync(path, after);
  console.log('wrote README.md');
}

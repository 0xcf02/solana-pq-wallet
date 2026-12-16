// SPDX-License-Identifier: BUSL-1.1
// Copyright (c) 2026 0xcf02. Licensed under the Business Source License 1.1
// (see LICENSE-BSL at the repository root). Change Date: 2030-12-16.
// Change License: Apache-2.0.
/**
 * Markdown pieces of docs/DEVNET.md shared by `e2e:devnet` (which writes the
 * whole file) and `pq-governance:devnet` evidence.
 */
import { existsSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';

export interface EvidenceRow {
  step: string;
  signature: string;
  explorer: string;
  ok: boolean;
  txBytes?: number;
  computeUnits?: number | null;
  error?: string;
  note?: string;
}

const tx = (sig: string) => `https://explorer.solana.com/tx/${sig}?cluster=devnet`;
const addr = (a: string) => `https://explorer.solana.com/address/${a}?cluster=devnet`;

export function evidenceTable(rows: EvidenceRow[]): string {
  return (
    `| Step | Result | Tx bytes | CU | Error | Transaction |\n|------|--------|---------:|---:|-------|-------------|\n` +
    rows
      .map(
        (e) =>
          `| ${e.step} | ${e.ok ? (e.note ? 'rejected as expected' : 'success') : 'unexpected'} | ${e.txBytes ?? ''} | ${e.computeUnits ?? ''} | ${e.error ?? ''} | [${e.signature.slice(0, 8)}...](${e.explorer}) |`,
      )
      .join('\n')
  );
}

/** The "Program self-governance" section, from docs/pq-governance-evidence.json (empty if absent). */
export function selfGovernanceSection(docsDir: string): string {
  const path = resolve(docsDir, 'pq-governance-evidence.json');
  if (!existsSync(path)) return '';
  const g = JSON.parse(readFileSync(path, 'utf8')) as {
    program?: string;
    governanceWallet?: string;
    governanceState?: string;
    guardian?: string;
    setAuthorityTx?: string;
    elfSha256?: string;
    ranAt?: string;
    evidence?: EvidenceRow[];
    rehearsal?: { program: string; governanceWallet: string; ranAt: string; evidence: EvidenceRow[] };
    upgradeRehearsals?: Record<string, { fromElfSha256: string; candidateElfSha256: string; copy: string; ranAt: string; evidence: EvidenceRow[] }>;
    lastUpgrade?: { fromElfSha256: string; toElfSha256: string; ranAt: string; evidence: EvidenceRow[] };
    stage2?: { multisig: string; vault: string; members: string[]; threshold: number; timeLockSeconds: number; ranAt: string; evidence: EvidenceRow[] };
  };
  if (!g.program || !g.evidence) return '';
  const st2 = g.stage2;
  const sqPath = resolve(docsDir, 'self-governance-evidence.json');
  const sq = existsSync(sqPath) ? (JSON.parse(readFileSync(sqPath, 'utf8')) as { evidence: EvidenceRow[] }) : null;
  const stage2 = st2
    ? `## Program governance, stage 2: 2-of-3 Squads multisig of PQ wallets with a 24 h time lock

Since ${st2.ranAt} the upgrade authority of [\`${g.program}\`](${addr(g.program)}) is the vault
[\`${st2.vault}\`](${addr(st2.vault)}) of the Squads v4 multisig [\`${st2.multisig}\`](${addr(st2.multisig)}):
${st2.threshold}-of-${st2.members.length}, time lock ${st2.timeLockSeconds} s, no config authority. Its members are three PQ wallets of this
program (${st2.members.map((m) => `\`${m}\``).join(', ')}), each signing through a PQ \`Execute\`. An upgrade now needs
two member approvals and the time lock; no Ed25519 key, and no single PQ seed, can change the program.

Before the hand-off, the same three wallets ran the whole proposal path on a twin multisig with time lock 0 (a
harmless SPL Memo signed by the vault, executed), and on this multisig the same proposal was approved by two members
and its execution refused on chain by the time lock (\`npm run self-governance:devnet\`):

${sq ? evidenceTable(sq.evidence) : ''}

The hand-off, signed by the stage-1 PQ + guardian authority (\`npm run pq-governance:devnet -- handoff-to-squads\`,
which refuses unless the multisig on chain is exactly 2-of-3 of these wallets, autonomous, with a time lock of at
least 86,400 s):

${evidenceTable(st2.evidence)}

`
    : '';
  const rehearsal = g.rehearsal
    ? `### Rehearsal on a throwaway copy of the same ELF

Run first, on ${g.rehearsal.ranAt}, because no earlier test had a PQ wallet govern the program that verifies its
own signatures. Copy [\`${g.rehearsal.program}\`](${addr(g.rehearsal.program)}) (ProgramData sized exactly like the live
program), governance wallet \`${g.rehearsal.governanceWallet}\`. It also shows that ExtendProgram stays
permissionless after the hand-off and that PQ + guardian can hand the authority back to an Ed25519 key. The copy was
closed afterwards.

${evidenceTable(g.rehearsal.evidence)}
`
    : '';
  const up = g.lastUpgrade;
  const upRehearsal = up ? g.upgradeRehearsals?.[up.toElfSha256] : undefined;
  const upgrades = up
    ? `### Upgrade ${up.fromElfSha256.slice(0, 8)}… -> ${up.toElfSha256.slice(0, 8)}… (signed by the governance wallet)

Run on ${up.ranAt}. The ExtendProgram is permissionless; the upgrade is an \`Execute\` of the governance wallet,
signed with a Merkle-Winternitz leaf of the governance seed and co-signed by the guardian, that CPIs into the loader.
The upgraded ProgramData was read back and hashed to \`${up.toElfSha256}\`.

${evidenceTable(up.evidence)}
${
  upRehearsal
    ? `
#### Mandatory rehearsal of this upgrade on a throwaway copy

Run on ${upRehearsal.ranAt} on copy [\`${upRehearsal.copy}\`](${addr(upRehearsal.copy)}): the live ELF \`${upRehearsal.fromElfSha256.slice(0, 8)}…\`
at the live ProgramData capacity, governed by a fresh PQ + guardian wallet, upgraded to \`${upRehearsal.candidateElfSha256.slice(0, 8)}…\`
under the live code and then again under the candidate's own code. The copy was closed afterwards.

${evidenceTable(upRehearsal.evidence)}
`
    : ''
}`
    : '';
  return `${stage2}## Program self-governance, stage 1: PQ + Guardian (SR-06)

Generated by \`npm run pq-governance:devnet\` on ${g.ranAt}.

- ${st2 ? 'Upgrade authority until the stage-2 hand-off' : 'Upgrade authority'} of [\`${g.program}\`](${addr(g.program)}): the PQ governance wallet PDA [\`${g.governanceWallet}\`](${addr(g.governanceWallet!)}), a wallet of this program itself
- Governance state PDA: \`${g.governanceState}\`
- Guardian (hybrid mode, co-signs every PQ action): \`${g.guardian}\`, the former deployer key
- Hand-off (\`SetAuthority\`, the last Ed25519-only act): [${g.setAuthorityTx!.slice(0, 8)}...](${tx(g.setAuthorityTx!)})
- Deployed ELF after the hand-off: sha256 \`${g.elfSha256}\`, unchanged. The self-upgrade below redeployed the identical
  build to prove that upgrades remain possible${up ? `; the program has since upgraded itself to \`${up.toElfSha256.slice(0, 8)}…\` (below)` : ''}.

${st2 ? 'Until the stage-2 hand-off above, an upgrade or a further hand-off needed' : 'An upgrade or a further hand-off now needs'} a Merkle-Winternitz signature from the governance seed and the guardian's
Ed25519 co-signature; neither key alone could change the program. The governance master seed is kept offline by the
maintainer and is never committed.

${evidenceTable(g.evidence)}

${upgrades}
${rehearsal}`;
}

interface DevnetSummary {
  programId: string;
  wallet: string;
  state: string;
  walletExplorer: string;
  gasBurner: string;
  relay: { url: string; relayer: string } | null;
  keygenMs: number;
  final: { epoch: number; actions: number; remainingLeaves: number };
  ranAt: string;
  evidence: (EvidenceRow & { section?: string })[];
}

/**
 * docs/DEVNET.md, rendered only from the committed JSON (devnet-evidence,
 * deployment, governance-evidence, pq-governance-evidence), so it can be
 * regenerated and checked without touching the network.
 */
export function renderDevnetMd(docsDir: string): string {
  const read = <T>(f: string): T => JSON.parse(readFileSync(resolve(docsDir, f), 'utf8')) as T;
  const s = read<DevnetSummary>('devnet-evidence.json');
  const deployment = read<Record<string, string | number>>('deployment.json');
  const gov = existsSync(resolve(docsDir, 'governance-evidence.json'))
    ? read<{ program: string; governanceWallet: string; authorityWallet: string; institutionKey: string; ranAt: string; evidence: EvidenceRow[] }>(
        'governance-evidence.json',
      )
    : null;
  const sections = [...new Set(s.evidence.map((e) => e.section ?? 'Core wallet'))];
  const extend = deployment.extendTx
    ? ` (ExtendProgram +${deployment.extendBytes} B first: [${String(deployment.extendTx).slice(0, 8)}...](${tx(String(deployment.extendTx))}))`
    : '';
  return `# Devnet evidence

Generated by \`npm run e2e:devnet\` on ${s.ranAt}${gov ? ` and \`npm run governance:devnet\` on ${gov.ranAt}` : ''}.
Every row links to a real Devnet transaction. Rows marked "rejected as expected" are attacks that
were sent with preflight disabled so that the failure is recorded on chain.

## Program (${deployment.release} build, protocol v${deployment.protocol})

- Program: [\`${s.programId}\`](${addr(s.programId)}), SBPFv3, ${deployment.elfBytes} bytes, sha256 \`${deployment.elfSha256}\`
- Upgrade to protocol v${deployment.protocol}: [${String(deployment.deployTx).slice(0, 8)}...](${tx(String(deployment.deployTx))}) on ${deployment.deployedAt}, signed by the program's own PQ + guardian upgrade authority${extend}
- The on-chain ProgramData bytes match the local build (\`scripts/verify-build.sh\` / \`scripts/onchain-program-hash.mjs\`).

## Wallet

- Wallet PDA (persistent address): [\`${s.wallet}\`](${s.walletExplorer})
- State PDA: \`${s.state}\`
- Ed25519 gas burner (fees only): \`${s.gasBurner}\`
- Key generation (64 leaves, Node.js): ${s.keygenMs} ms
- Final state: epoch ${s.final.epoch}, ${s.final.actions} PQ actions, ${s.final.remainingLeaves} regular leaves left in the current tree
${s.relay ? `- Relayer (fee payer of the relay section): \`${s.relay.relayer}\`\n` : ''}
${sections.map((name) => `## ${name}\n\n${evidenceTable(s.evidence.filter((e) => (e.section ?? 'Core wallet') === name))}\n`).join('\n')}
${
  gov
    ? `## Program governance: PQ upgrade authority

- Governed program: [\`${gov.program}\`](${addr(gov.program)}) (governed-demo, logs its release)
- Institution Ed25519 key (deployer, then fee payer + guardian): \`${gov.institutionKey}\`
- PQ governance wallet: \`${gov.governanceWallet}\`
- Current upgrade authority (successor PQ wallet PDA): \`${gov.authorityWallet}\`

${evidenceTable(gov.evidence)}
`
    : ''
}
${selfGovernanceSection(docsDir)}`;
}

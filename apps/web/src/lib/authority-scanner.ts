// SPDX-License-Identifier: BUSL-1.1
// Copyright (c) 2026 0xcf02. Licensed under the Business Source License 1.1
// (see LICENSE-BSL at the repository root). Change Date: 2030-12-16.
// Change License: Apache-2.0.
/**
 * PQ Exposure scanner for program upgrade authorities (the free "PQ Exposure
 * Report" of docs/BUSINESS_PLAN.md, sections 2.D and 6.2).
 *
 * Reads only public on-chain data: the program account, its loader-v3
 * ProgramData (`u32 tag = 3, u64 slot, Option<Pubkey> authority`), the
 * authority account, and a few of the authority's recent transactions to
 * recognize the controller. A PDA classification is "verified" when the
 * address is re-derived from the controller's seeds, "heuristic" when only
 * the transaction history points at it.
 */
import { Connection, PublicKey } from '@solana/web3.js';
import { decodeState, findWalletPda, MAX_SUPPORTED_TX_VERSION, PROGRAM_ID as PQ_PROGRAM, STATE_LEN, toHex } from '@0xcf02/solana-pq';

export const LOADER_V3 = new PublicKey('BPFLoaderUpgradeab1e11111111111111111111111');
export const LOADER_V4 = new PublicKey('LoaderV411111111111111111111111111111111111');
export const LOADER_V2 = new PublicKey('BPFLoader2111111111111111111111111111111111');
export const LOADER_V1 = new PublicKey('BPFLoader1111111111111111111111111111111111');
export const NATIVE_LOADER = new PublicKey('NativeLoader1111111111111111111111111111111');
export const SQUADS_V4 = new PublicKey('SQDS4ep65T869zMMBKyuUq6aD6EgTu8psMjkvj52pCf');
export const SQUADS_V3 = new PublicKey('SMPLecH534NA9acpos4G6x7uf3LWbCAwZQE9e8ZekMu');
export const SPL_GOVERNANCE = new PublicKey('GovER5Lthms3bLBqWub97yVrMmEogzX7xNjdXpPPCVZw');

export type AuthorityClass =
  | 'single-key'
  | 'squads-v4'
  | 'squads-v4-pq'
  | 'squads-v3'
  | 'spl-governance'
  | 'pq-wallet'
  | 'other-pda'
  | 'immutable';
export type Exposure = 'critical' | 'high' | 'medium' | 'low' | 'none';
export type Confidence = 'verified' | 'heuristic' | 'structural';

export const CLASS_LABEL: Record<AuthorityClass, string> = {
  'single-key': 'Single On-Curve Ed25519 Key',
  'squads-v4': 'Squads v4 Vault',
  'squads-v4-pq': 'Squads v4 Vault of PQ Wallets',
  'squads-v3': 'Squads v3 Vault',
  'spl-governance': 'SPL Governance',
  'pq-wallet': 'PQ Wallet PDA',
  'other-pda': 'Other PDA',
  immutable: 'Immutable',
};

export interface ScanAccount {
  owner: PublicKey;
  data: Uint8Array;
  lamports: number;
  executable: boolean;
}

/** One instruction (top-level or inner) seen in a recent transaction. */
export interface SeenInstruction {
  programId: PublicKey;
  accounts: PublicKey[];
  /** From a transaction that failed: usable for PDA re-derivation (proof), never as a heuristic hint. */
  failed?: boolean;
}

/** The RPC reads the scanner needs (a Connection adapter, or a fake in tests). */
export interface ScanRpc {
  getAccounts(keys: PublicKey[]): Promise<(ScanAccount | null)[]>;
  /** Instructions of up to `txLimit` recent transactions that touch `address` (failed ones marked). */
  recentInstructions(address: PublicKey, txLimit: number): Promise<SeenInstruction[]>;
  /** `(walletBump, vaultId)` of every Solana PQ Wallet state account on this cluster (optional). */
  pqWalletSeeds?(): Promise<{ bump: number; vaultId: Uint8Array }[]>;
}

export interface ProgramScan {
  programId: string;
  cluster: string;
  loader: 'loader-v3' | 'loader-v4' | 'loader-v2' | 'loader-v1' | 'native';
  programData: string | null;
  lastDeploySlot: number | null;
  programBytes: number | null;
  authority: string | null;
  authorityClass: AuthorityClass;
  classLabel: string;
  confidence: Confidence;
  /** Human-readable steps that led to the classification. */
  evidence: string[];
  exposure: Exposure;
  registry: { status: 'eligible-if-seed-derived' | 'member-keys' | 'not-applicable' | 'already-pq'; note: string };
  recommendation: string;
  /** Authorities that a migration would hand off (0 or 1 per program upgrade authority). */
  authoritiesToMigrate: number;
}

export class ScanError extends Error {
  constructor(message: string, readonly status: number) {
    super(message);
  }
}

const u32 = (d: Uint8Array, o: number) => new DataView(d.buffer, d.byteOffset, d.byteLength).getUint32(o, true);
const u64 = (d: Uint8Array, o: number) => Number(new DataView(d.buffer, d.byteOffset, d.byteLength).getBigUint64(o, true));
const enc = new TextEncoder();
const u32le = (v: number) => {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, v, true);
  return b;
};

export function parseProgramId(raw: string): PublicKey {
  const s = raw.trim();
  if (!/^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(s)) throw new ScanError('not a base58 program ID', 400);
  try {
    return new PublicKey(s);
  } catch {
    throw new ScanError('not a valid public key', 400);
  }
}

/** Scan one program's upgrade authority. */
export async function scanProgram(rpc: ScanRpc, programId: PublicKey, cluster: string): Promise<ProgramScan> {
  const [program] = await rpc.getAccounts([programId]);
  if (!program) throw new ScanError(`no account at ${programId.toBase58()} on ${cluster}`, 404);
  const evidence: string[] = [];
  const base = { programId: programId.toBase58(), cluster };

  if (program.owner.equals(NATIVE_LOADER)) {
    return finish(base, { loader: 'native', programData: null, lastDeploySlot: null, programBytes: null }, null, 'immutable', 'structural', [
      'Built-in runtime program: changed only by validator releases, no on-chain upgrade authority.',
    ]);
  }
  if (program.owner.equals(LOADER_V2) || program.owner.equals(LOADER_V1)) {
    const loader = program.owner.equals(LOADER_V2) ? 'loader-v2' : 'loader-v1';
    return finish(base, { loader, programData: null, lastDeploySlot: null, programBytes: program.data.length }, null, 'immutable', 'structural', [
      `Owned by ${loader === 'loader-v2' ? 'BPFLoader2' : 'BPFLoader1'}: programs of this loader cannot be upgraded.`,
    ]);
  }
  if (program.owner.equals(LOADER_V4)) {
    // LoaderV4State { slot u64, authority_address_or_next_version Pubkey, status u64 }
    if (program.data.length < 48) throw new ScanError('malformed loader-v4 program account', 422);
    const slot = u64(program.data, 0);
    const key = new PublicKey(program.data.subarray(8, 40));
    const status = u64(program.data, 40);
    const meta = { loader: 'loader-v4' as const, programData: null, lastDeploySlot: slot, programBytes: program.data.length - 48 };
    if (status === 2) return finish(base, meta, null, 'immutable', 'structural', ['Loader-v4 status Finalized: the program can no longer change.']);
    evidence.push(`Loader-v4 program (status ${status === 1 ? 'Deployed' : 'Retracted'}); authority ${key.toBase58()}.`);
    return classifyAuthority(rpc, base, meta, key, evidence);
  }
  if (!program.owner.equals(LOADER_V3)) {
    throw new ScanError(`${programId.toBase58()} is not a program (owner ${program.owner.toBase58()})`, 422);
  }
  if (program.data.length < 36 || u32(program.data, 0) !== 2) {
    throw new ScanError('this loader-v3 account is a buffer or ProgramData, not a program: paste the program ID', 422);
  }
  const programData = new PublicKey(program.data.subarray(4, 36));
  const [pd] = await rpc.getAccounts([programData]);
  if (!pd || !pd.owner.equals(LOADER_V3) || pd.data.length < 45 || u32(pd.data, 0) !== 3) {
    throw new ScanError('ProgramData account is missing or malformed', 422);
  }
  const meta = {
    loader: 'loader-v3' as const,
    programData: programData.toBase58(),
    lastDeploySlot: u64(pd.data, 4),
    programBytes: pd.data.length - 45,
  };
  evidence.push(`ProgramData ${programData.toBase58()} (last deployed at slot ${meta.lastDeploySlot}).`);
  if (pd.data[12] !== 1) {
    evidence.push('Upgrade authority is None.');
    return finish(base, meta, null, 'immutable', 'structural', evidence);
  }
  const authority = new PublicKey(pd.data.subarray(13, 45));
  evidence.push(`Upgrade authority ${authority.toBase58()}.`);
  return classifyAuthority(rpc, base, meta, authority, evidence);
}

type Meta = Pick<ProgramScan, 'loader' | 'programData' | 'lastDeploySlot' | 'programBytes'>;

/** Members, threshold and time lock of a Squads v4 `Multisig` account (null if it is not one). */
export function parseSquadsV4Multisig(d: Uint8Array): { threshold: number; timeLock: number; members: PublicKey[] } | null {
  try {
    const v = new DataView(d.buffer, d.byteOffset, d.byteLength);
    const threshold = v.getUint16(72, true);
    const timeLock = v.getUint32(74, true);
    let o = 94; // after create_key, config_authority, threshold, time_lock, transaction_index, stale_transaction_index
    o += d[o] === 1 ? 33 : 1; // rent_collector: Option<Pubkey>
    o += 1; // bump
    const n = v.getUint32(o, true);
    o += 4;
    if (n === 0 || n > 65_535 || o + 33 * n > d.length) return null;
    const members: PublicKey[] = [];
    for (let i = 0; i < n; i++, o += 33) members.push(new PublicKey(d.subarray(o, o + 32)));
    return { threshold, timeLock, members };
  } catch {
    return null;
  }
}

/**
 * True when every member of Squads v4 multisig `ms` re-derives as a Solana PQ
 * Wallet PDA from the state accounts' stored seeds (verified, not inferred).
 */
async function squadsMembersArePq(rpc: ScanRpc, ms: PublicKey, evidence: string[]): Promise<boolean> {
  if (!rpc.pqWalletSeeds) return false;
  const [acc] = await rpc.getAccounts([ms]);
  if (!acc || !acc.owner.equals(SQUADS_V4)) return false;
  const m = parseSquadsV4Multisig(acc.data);
  if (!m) return false;
  let seeds: { bump: number; vaultId: Uint8Array }[];
  try {
    seeds = await rpc.pqWalletSeeds();
  } catch {
    return false;
  }
  const pqWallets = new Set<string>();
  for (const { bump, vaultId } of seeds) {
    try {
      pqWallets.add(PublicKey.createProgramAddressSync([enc.encode('pq-wallet'), vaultId, Uint8Array.of(bump)], PQ_PROGRAM).toBase58());
    } catch {
      /* not a valid PDA seed */
    }
  }
  const pq = m.members.filter((k) => pqWallets.has(k.toBase58())).length;
  evidence.push(
    `Multisig: ${m.threshold}-of-${m.members.length}, time lock ${m.timeLock} s; ${pq} of ${m.members.length} members re-derive as Solana PQ Wallet PDAs.`,
  );
  return pq === m.members.length;
}

async function classifyAuthority(
  rpc: ScanRpc,
  base: { programId: string; cluster: string },
  meta: Meta,
  authority: PublicKey,
  evidence: string[],
): Promise<ProgramScan> {
  if (PublicKey.isOnCurve(authority.toBytes())) {
    evidence.push('The authority is a point on the Ed25519 curve: a single private key controls every upgrade.');
    return finish(base, meta, authority, 'single-key', 'structural', evidence);
  }
  evidence.push('The authority is off the Ed25519 curve: a program-derived address (PDA).');

  const [acc] = await rpc.getAccounts([authority]);
  if (acc?.owner.equals(SPL_GOVERNANCE)) {
    evidence.push('The authority account is owned by the SPL Governance program.');
    return finish(base, meta, authority, 'spl-governance', 'verified', evidence);
  }
  if (acc?.owner.equals(SQUADS_V4) || acc?.owner.equals(SQUADS_V3)) {
    const v4 = acc.owner.equals(SQUADS_V4);
    evidence.push(`The authority account is owned by the Squads ${v4 ? 'v4' : 'v3'} program.`);
    return finish(base, meta, authority, v4 ? 'squads-v4' : 'squads-v3', 'verified', evidence);
  }

  // Solana PQ Wallet: re-derive every wallet PDA from the state accounts' stored seeds.
  if (rpc.pqWalletSeeds) {
    try {
      for (const { bump, vaultId } of await rpc.pqWalletSeeds()) {
        let pda: PublicKey;
        try {
          pda = PublicKey.createProgramAddressSync([enc.encode('pq-wallet'), vaultId, Uint8Array.of(bump)], PQ_PROGRAM);
        } catch {
          continue;
        }
        if (pda.equals(authority)) {
          evidence.push(`Re-derived as a Solana PQ Wallet PDA (program ${PQ_PROGRAM.toBase58()}, vault id ${toHex(vaultId).slice(0, 16)}...).`);
          return finish(base, meta, authority, 'pq-wallet', 'verified', evidence);
        }
      }
    } catch {
      /* program accounts unavailable on this RPC: fall back to history */
    }
  }

  let seen: SeenInstruction[] = [];
  try {
    seen = await rpc.recentInstructions(authority, 6);
  } catch {
    evidence.push('Transaction history unavailable from this RPC.');
  }
  // A PDA re-derivation is proof whatever the transaction's outcome, so derivations
  // read every instruction, including those of failed transactions and wrappers
  // that pass the program as an account (a PQ Execute into Squads); heuristics
  // read only successful instructions of the program itself.
  const touchingAll = seen.filter((ix) => ix.accounts.some((a) => a.equals(authority)));
  const touching = touchingAll.filter((ix) => !ix.failed);
  const hint = (p: PublicKey) => touching.filter((ix) => ix.programId.equals(p));
  const cand = (p: PublicKey) => touchingAll.filter((ix) => ix.programId.equals(p) || ix.accounts.some((a) => a.equals(p)));

  // PQ wallet: Execute lists [state, wallet, ...]; re-derive the wallet PDA from the state's vault id.
  for (const ix of touchingAll.filter((i) => i.programId.equals(PQ_PROGRAM))) {
    const state = ix.accounts[0];
    if (!state) continue;
    const [st] = await rpc.getAccounts([state]);
    if (!st || !st.owner.equals(PQ_PROGRAM)) continue;
    try {
      const { vaultId } = decodeState(st.data);
      if (findWalletPda(vaultId, PQ_PROGRAM)[0].equals(authority)) {
        evidence.push(`Re-derived as the wallet PDA of Solana PQ Wallet state ${state.toBase58()}.`);
        return finish(base, meta, authority, 'pq-wallet', 'verified', evidence);
      }
    } catch {
      /* not a v2 state account */
    }
  }
  for (const ix of cand(SQUADS_V4)) {
    for (const ms of ix.accounts.slice(0, 12)) {
      for (let i = 0; i < 8; i++) {
        const [pda] = PublicKey.findProgramAddressSync([enc.encode('multisig'), ms.toBytes(), enc.encode('vault'), Uint8Array.of(i)], SQUADS_V4);
        if (pda.equals(authority)) {
          evidence.push(`Re-derived as vault ${i} of Squads v4 multisig ${ms.toBase58()}.`);
          const pq = await squadsMembersArePq(rpc, ms, evidence);
          return finish(base, meta, authority, pq ? 'squads-v4-pq' : 'squads-v4', 'verified', evidence);
        }
      }
    }
  }

  for (const ix of cand(SQUADS_V3)) {
    for (const ms of ix.accounts.slice(0, 12)) {
      for (let i = 1; i <= 4; i++) {
        const [pda] = PublicKey.findProgramAddressSync([enc.encode('squad'), ms.toBytes(), u32le(i), enc.encode('authority')], SQUADS_V3);
        if (pda.equals(authority)) {
          evidence.push(`Re-derived as authority ${i} of Squads v3 multisig ${ms.toBase58()}.`);
          return finish(base, meta, authority, 'squads-v3', 'verified', evidence);
        }
      }
    }
  }

  for (const ix of cand(SPL_GOVERNANCE)) {
    for (const gov of ix.accounts.slice(0, 12)) {
      const [pda] = PublicKey.findProgramAddressSync([enc.encode('native-treasury'), gov.toBytes()], SPL_GOVERNANCE);
      if (pda.equals(authority)) {
        evidence.push(`Re-derived as the native treasury of SPL Governance account ${gov.toBase58()}.`);
        return finish(base, meta, authority, 'spl-governance', 'verified', evidence);
      }
    }
  }

  if (hint(SQUADS_V4).length) {
    evidence.push('Recent transactions run through the Squads v4 program with this account.');
    return finish(base, meta, authority, 'squads-v4', 'heuristic', evidence);
  }
  if (hint(SQUADS_V3).length) {
    evidence.push('Recent transactions run through the Squads v3 program with this account.');
    return finish(base, meta, authority, 'squads-v3', 'heuristic', evidence);
  }
  if (hint(SPL_GOVERNANCE).length) {
    evidence.push('Recent transactions run through SPL Governance with this account.');
    return finish(base, meta, authority, 'spl-governance', 'heuristic', evidence);
  }

  // Only after every verified derivation: Squads members that are PQ wallets
  // call the PQ program with the vault in the same transaction.
  if (hint(PQ_PROGRAM).length) {
    evidence.push('Recent transactions call the Solana PQ Wallet program with this account.');
    return finish(base, meta, authority, 'pq-wallet', 'heuristic', evidence);
  }

  evidence.push(
    seen.length
      ? 'No known controller (Squads, SPL Governance, Solana PQ Wallet) in the recent transactions.'
      : 'No recent transactions to identify the controlling program.',
  );
  return finish(base, meta, authority, 'other-pda', touching.length ? 'heuristic' : 'structural', evidence);
}

const PROFILE: Record<AuthorityClass, Pick<ProgramScan, 'exposure' | 'registry' | 'recommendation' | 'authoritiesToMigrate'>> = {
  'single-key': {
    exposure: 'critical',
    registry: {
      status: 'eligible-if-seed-derived',
      note: 'Eligible for the Solana PQ Key Registry only if this key was derived from a seed phrase you still hold. Raw keypair files and HSM-generated keys are not seed-derived.',
    },
    recommendation: 'Move the upgrade authority to a PQ wallet PDA in hybrid mode, with the current key or a multisig as guardian, after a Devnet rehearsal.',
    authoritiesToMigrate: 1,
  },
  'squads-v4': {
    exposure: 'medium',
    registry: {
      status: 'member-keys',
      note: 'The vault PDA has no key of its own; each member key is a separate Ed25519 exposure and is registry-eligible only if seed-derived.',
    },
    recommendation: 'Keep Squads. Add a hash-based PQ signature in front of it: hand the authority to a PQ wallet whose guardian is this vault (defense in depth with Squads lattice signers).',
    authoritiesToMigrate: 1,
  },
  'squads-v4-pq': {
    exposure: 'low',
    registry: { status: 'already-pq', note: 'Every member is a Solana PQ Wallet: each approval is a hash-based (Merkle-Winternitz) signature.' },
    recommendation: 'Keep it. Hold the member seeds with different people, keep the time lock, and rehearse every upgrade.',
    authoritiesToMigrate: 0,
  },
  'squads-v3': {
    exposure: 'medium',
    registry: {
      status: 'member-keys',
      note: 'Squads v3 member keys are Ed25519 and each needs its own migration; v3 will not receive the PQ signers planned for v4.',
    },
    recommendation: 'Plan a move to Squads v4 or to a PQ wallet in hybrid mode with the multisig as guardian.',
    authoritiesToMigrate: 1,
  },
  'spl-governance': {
    exposure: 'medium',
    registry: {
      status: 'member-keys',
      note: 'Proposals are approved by token holders or a council of Ed25519 keys; council keys are registry-eligible only if seed-derived.',
    },
    recommendation: 'Route upgrades through a PQ wallet whose guardian is the DAO treasury, so a proposal and a PQ signature are both required.',
    authoritiesToMigrate: 1,
  },
  'pq-wallet': {
    exposure: 'low',
    registry: { status: 'already-pq', note: 'Already behind a hash-based (Merkle-Winternitz) signature.' },
    recommendation: 'Keep leaf-state backups current and enable hybrid mode if it is off.',
    authoritiesToMigrate: 0,
  },
  'other-pda': {
    exposure: 'high',
    registry: { status: 'not-applicable', note: 'Depends on the program that controls this PDA and on the keys that program accepts.' },
    recommendation: 'Identify the controlling program and its signer keys; a Readiness Assessment traces this chain.',
    authoritiesToMigrate: 1,
  },
  immutable: {
    exposure: 'none',
    registry: { status: 'not-applicable', note: 'No upgrade authority to migrate.' },
    recommendation: 'No upgrade-authority exposure. Check mint, freeze and treasury authorities separately.',
    authoritiesToMigrate: 0,
  },
};

function finish(
  base: { programId: string; cluster: string },
  meta: Meta,
  authority: PublicKey | null,
  authorityClass: AuthorityClass,
  confidence: Confidence,
  evidence: string[],
): ProgramScan {
  return {
    ...base,
    ...meta,
    authority: authority?.toBase58() ?? null,
    authorityClass,
    classLabel: CLASS_LABEL[authorityClass],
    confidence,
    evidence,
    ...PROFILE[authorityClass],
  };
}

// ---------------------------------------------------------------- scope and commands

export interface MigrationScope {
  programs: number;
  exposed: number;
  authoritiesToMigrate: number;
  byClass: Partial<Record<AuthorityClass, number>>;
  /** Readiness Assessment: $15,000 for up to 5 programs, +$2,000 per extra program. */
  assessmentUsd: number;
  /** Indicative Migration Package range (scope-based, plan section 3.2.D). */
  migrationUsd: readonly [number, number] | null;
}

export function migrationScope(scans: ProgramScan[]): MigrationScope {
  const byClass: Partial<Record<AuthorityClass, number>> = {};
  for (const s of scans) byClass[s.authorityClass] = (byClass[s.authorityClass] ?? 0) + 1;
  const authorities = scans.reduce((n, s) => n + s.authoritiesToMigrate, 0);
  const programs = scans.length;
  return {
    programs,
    exposed: scans.filter((s) => s.exposure !== 'none' && s.exposure !== 'low').length,
    authoritiesToMigrate: authorities,
    byClass,
    assessmentUsd: programs === 0 ? 0 : 15_000 + 2_000 * Math.max(0, programs - 5),
    migrationUsd: authorities === 0 ? null : [40_000, Math.min(90_000, 40_000 + 10_000 * (authorities - 1) + 20_000)],
  };
}

const REPO = 'https://github.com/0xcf02/solana-pq-wallet';

/** Copy-ready commands: a read-only check with the governance SDK, a Devnet rehearsal, and the hand-off step. */
export function migrationCommand(scan: ProgramScan, rpcUrl: string): string {
  const read = [
    `# 1. Read-only: confirm the live upgrade authority with @0xcf02/solana-pq/governance`,
    `git clone ${REPO} && cd solana-pq-wallet && npm ci && npm run build:sdk`,
    `node --input-type=module -e "import { Connection, PublicKey } from '@solana/web3.js'; import { fetchProgramGovernance } from '@0xcf02/solana-pq/governance'; const g = await fetchProgramGovernance(new Connection('${rpcUrl}'), new PublicKey('${scan.programId}')); console.log({ authority: g.authority?.toBase58() ?? null, lastDeploySlot: g.lastDeploySlot.toString(), elfBytes: g.elfBytes });"`,
  ];
  const rehearse = [
    ``,
    `# 2. Rehearse the full hybrid hand-off on Devnet (deploy, hand-off, PQ-signed upgrade, rejection checks).`,
    `#    Needs a funded Devnet keypair and the governed-demo v1/v2 builds (target/deploy/governed_demo_v{1,2}.so, see the README).`,
    `RPC_URL=https://api.devnet.solana.com PAYER_KEYPAIR=~/.config/solana/id.json npm run governance:devnet`,
  ];
  const handoff: Record<AuthorityClass, string[]> = {
    'single-key': [
      `# 3. After the rehearsal: hand the authority to your PQ wallet PDA (signed by the current key)`,
      `# solana program set-upgrade-authority ${scan.programId} --new-upgrade-authority <PQ_WALLET_PDA> --skip-new-upgrade-authority-signer-check`,
    ],
    'squads-v4': [
      `# 3. After the rehearsal: propose loader-v3 SetAuthority(${scan.programData ?? '<programdata>'}, ${scan.authority}, <PQ_WALLET_PDA>)`,
      `#    as a Squads vault transaction, with this vault as the PQ wallet's hybrid guardian.`,
    ],
    'squads-v4-pq': [`# 3. Already PQ-governed: upgrades are Squads proposals approved by PQ member wallets (npm run self-governance:devnet -- propose-upgrade).`],
    'squads-v3': [`# 3. After the rehearsal: propose the SetAuthority hand-off through the Squads v3 multisig.`],
    'spl-governance': [`# 3. After the rehearsal: submit a Realms proposal with loader-v3 SetAuthority to <PQ_WALLET_PDA>.`],
    'pq-wallet': [`# 3. Already PQ-governed: upgrade with PqUpgradeAuthority.upgrade() from @0xcf02/solana-pq/governance.`],
    'other-pda': [`# 3. Identify the controlling program first; the hand-off is a SetAuthority it must sign.`],
    immutable: [`# No hand-off needed: the program is immutable.`],
  };
  return [...read, ...(scan.authoritiesToMigrate > 0 ? rehearse : []), '', ...handoff[scan.authorityClass]].join('\n');
}

// ---------------------------------------------------------------- RPC adapter

/** Adapter from a web3.js Connection (legacy and v0 transactions; newer versions are skipped). */
export function connectionRpc(conn: Connection): ScanRpc {
  return {
    async getAccounts(keys) {
      const infos = await conn.getMultipleAccountsInfo(keys, 'confirmed');
      return infos.map((a) => (a ? { owner: a.owner, data: Uint8Array.from(a.data), lamports: a.lamports, executable: a.executable } : null));
    },
    async recentInstructions(address, txLimit) {
      const sigs = await conn.getSignaturesForAddress(address, { limit: 10 }, 'confirmed');
      const out: SeenInstruction[] = [];
      let read = 0;
      for (const s of sigs) {
        if (read >= txLimit) break;
        read++;
        // Version 1 too: the RPC refuses a SIMD-0385 v1 transaction to a client that states 0,
        // and an authority change sent in one would otherwise be skipped without a trace.
        const tx = await conn.getTransaction(s.signature, { maxSupportedTransactionVersion: MAX_SUPPORTED_TX_VERSION, commitment: 'confirmed' }).catch(() => null);
        if (!tx?.meta) continue;
        const keys = tx.transaction.message.getAccountKeys({ accountKeysFromLookups: tx.meta.loadedAddresses });
        const push = (programIdIndex: number, accountIdx: number[]) => {
          const programId = keys.get(programIdIndex);
          if (!programId) return;
          out.push({ programId, accounts: accountIdx.map((i) => keys.get(i)).filter((k): k is PublicKey => !!k), ...(s.err ? { failed: true } : {}) });
        };
        for (const ix of tx.transaction.message.compiledInstructions) push(ix.programIdIndex, ix.accountKeyIndexes);
        for (const inner of tx.meta.innerInstructions ?? []) for (const ix of inner.instructions) push(ix.programIdIndex, ix.accounts);
      }
      return out;
    },
    async pqWalletSeeds() {
      // Only bytes 0..56 (marker, version, bumps, epoch, bitmask, counter, vault id) of 128-byte states.
      const accs = await conn.getProgramAccounts(PQ_PROGRAM, {
        commitment: 'confirmed',
        dataSlice: { offset: 0, length: 56 },
        filters: [{ dataSize: STATE_LEN }],
      });
      return accs
        .map((a) => Uint8Array.from(a.account.data))
        .filter((d) => d.length === 56 && d[0] === 0x50)
        .map((d) => ({ bump: d[3]!, vaultId: d.slice(24, 56) }));
    },
  };
}

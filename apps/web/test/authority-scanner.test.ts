// SPDX-License-Identifier: BUSL-1.1
// Copyright (c) 2026 0xcf02. Licensed under the Business Source License 1.1.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { Keypair, PublicKey } from '@solana/web3.js';
import { PqWallet, PROGRAM_ID as PQ_PROGRAM } from '@0xcf02/solana-pq';
import {
  LOADER_V2,
  LOADER_V3,
  migrationCommand,
  migrationScope,
  parseProgramId,
  scanProgram,
  ScanError,
  SPL_GOVERNANCE,
  SQUADS_V4,
  type ScanAccount,
  type ScanRpc,
  type SeenInstruction,
} from '../src/lib/authority-scanner';

const SYSTEM = new PublicKey('11111111111111111111111111111111');
const acct = (owner: PublicKey, data: Uint8Array = new Uint8Array()): ScanAccount => ({ owner, data, lamports: 1, executable: false });

function programAccounts(authority: PublicKey | null) {
  const program = Keypair.generate().publicKey;
  const programData = PublicKey.findProgramAddressSync([program.toBytes()], LOADER_V3)[0];
  const p = new Uint8Array(36);
  new DataView(p.buffer).setUint32(0, 2, true);
  p.set(programData.toBytes(), 4);
  const pd = new Uint8Array(45 + 100);
  new DataView(pd.buffer).setUint32(0, 3, true);
  new DataView(pd.buffer).setBigUint64(4, 123n, true);
  if (authority) {
    pd[12] = 1;
    pd.set(authority.toBytes(), 13);
  }
  return { program, programData, accounts: new Map([[program.toBase58(), acct(LOADER_V3, p)], [programData.toBase58(), acct(LOADER_V3, pd)]]) };
}

function fakeRpc(accounts: Map<string, ScanAccount>, history: SeenInstruction[] = [], seeds?: { bump: number; vaultId: Uint8Array }[]): ScanRpc {
  return {
    getAccounts: async (keys) => keys.map((k) => accounts.get(k.toBase58()) ?? null),
    recentInstructions: async () => history,
    ...(seeds ? { pqWalletSeeds: async () => seeds } : {}),
  };
}

test('a single on-curve key is critical and registry-eligible only if seed-derived', async () => {
  const key = Keypair.generate().publicKey;
  const { program, accounts } = programAccounts(key);
  const s = await scanProgram(fakeRpc(accounts), program, 'mainnet-beta');
  assert.equal(s.authorityClass, 'single-key');
  assert.equal(s.classLabel, 'Single On-Curve Ed25519 Key');
  assert.equal(s.exposure, 'critical');
  assert.equal(s.registry.status, 'eligible-if-seed-derived');
  assert.equal(s.authority, key.toBase58());
  assert.equal(s.lastDeploySlot, 123);
  assert.equal(s.programBytes, 100);
});

test('authority None and loader-v2 programs are immutable', async () => {
  const { program, accounts } = programAccounts(null);
  const s = await scanProgram(fakeRpc(accounts), program, 'devnet');
  assert.equal(s.authorityClass, 'immutable');
  assert.equal(s.exposure, 'none');
  const old = Keypair.generate().publicKey;
  const s2 = await scanProgram(fakeRpc(new Map([[old.toBase58(), acct(LOADER_V2, new Uint8Array(10))]])), old, 'mainnet-beta');
  assert.equal(s2.authorityClass, 'immutable');
  assert.equal(s2.loader, 'loader-v2');
});

test('a Squads v4 vault is verified by re-deriving its PDA from the multisig', async () => {
  const multisig = Keypair.generate().publicKey;
  const [vault] = PublicKey.findProgramAddressSync([Buffer.from('multisig'), multisig.toBytes(), Buffer.from('vault'), Uint8Array.of(0)], SQUADS_V4);
  const { program, accounts } = programAccounts(vault);
  accounts.set(vault.toBase58(), acct(SYSTEM));
  const s = await scanProgram(fakeRpc(accounts, [{ programId: SQUADS_V4, accounts: [multisig, Keypair.generate().publicKey, vault] }]), program, 'mainnet-beta');
  assert.equal(s.authorityClass, 'squads-v4');
  assert.equal(s.confidence, 'verified');
  assert.equal(s.exposure, 'medium');
  assert.equal(s.registry.status, 'member-keys');
});

test('SPL Governance: owner check and native-treasury derivation', async () => {
  const governance = Keypair.generate().publicKey;
  const [treasury] = PublicKey.findProgramAddressSync([Buffer.from('native-treasury'), governance.toBytes()], SPL_GOVERNANCE);
  const { program, accounts } = programAccounts(treasury);
  const s = await scanProgram(fakeRpc(accounts, [{ programId: SPL_GOVERNANCE, accounts: [governance, treasury] }]), program, 'mainnet-beta');
  assert.equal(s.authorityClass, 'spl-governance');
  assert.equal(s.confidence, 'verified');
  const owned = PublicKey.findProgramAddressSync([Buffer.from('x')], SPL_GOVERNANCE)[0];
  const g = programAccounts(owned);
  g.accounts.set(owned.toBase58(), acct(SPL_GOVERNANCE, new Uint8Array(8)));
  assert.equal((await scanProgram(fakeRpc(g.accounts), g.program, 'mainnet-beta')).authorityClass, 'spl-governance');
});

test('a PQ wallet PDA is verified from the state accounts, even without history', async () => {
  const w = PqWallet.fromMasterSeed(new Uint8Array(32).fill(3));
  const { program, accounts } = programAccounts(w.address);
  const [, bump] = PublicKey.findProgramAddressSync([Buffer.from('pq-wallet'), w.vaultId], PQ_PROGRAM);
  const s = await scanProgram(fakeRpc(accounts, [], [{ bump: 255, vaultId: new Uint8Array(32) }, { bump, vaultId: w.vaultId }]), program, 'devnet');
  assert.equal(s.authorityClass, 'pq-wallet');
  assert.equal(s.confidence, 'verified');
  assert.equal(s.exposure, 'low');
  assert.equal(s.authoritiesToMigrate, 0);
});

test('an unknown PDA is classified Other PDA', async () => {
  const pda = PublicKey.findProgramAddressSync([Buffer.from('anything')], Keypair.generate().publicKey)[0];
  const { program, accounts } = programAccounts(pda);
  const s = await scanProgram(fakeRpc(accounts), program, 'mainnet-beta');
  assert.equal(s.authorityClass, 'other-pda');
  assert.equal(s.exposure, 'high');
});

test('input validation and non-program accounts', async () => {
  assert.throws(() => parseProgramId('not a key!'), ScanError);
  assert.equal(parseProgramId(' 11111111111111111111111111111111 ').toBase58(), '11111111111111111111111111111111');
  const k = Keypair.generate().publicKey;
  await assert.rejects(scanProgram(fakeRpc(new Map()), k, 'devnet'), (e: unknown) => e instanceof ScanError && e.status === 404);
  await assert.rejects(scanProgram(fakeRpc(new Map([[k.toBase58(), acct(SYSTEM)]])), k, 'devnet'), (e: unknown) => e instanceof ScanError && e.status === 422);
});

test('migration scope and copy-ready commands', async () => {
  const key = Keypair.generate().publicKey;
  const a = programAccounts(key);
  const single = await scanProgram(fakeRpc(a.accounts), a.program, 'mainnet-beta');
  const b = programAccounts(null);
  const frozen = await scanProgram(fakeRpc(b.accounts), b.program, 'mainnet-beta');
  const scope = migrationScope([single, frozen]);
  assert.equal(scope.programs, 2);
  assert.equal(scope.exposed, 1);
  assert.equal(scope.authoritiesToMigrate, 1);
  assert.equal(scope.assessmentUsd, 15_000);
  assert.deepEqual(scope.migrationUsd, [40_000, 60_000]);
  assert.equal(migrationScope(Array(7).fill(frozen)).assessmentUsd, 19_000);
  const cmd = migrationCommand(single, 'https://api.mainnet-beta.solana.com');
  assert.match(cmd, /@0xcf02\/solana-pq\/governance/);
  assert.match(cmd, new RegExp(a.program.toBase58()));
  assert.match(cmd, /governance:devnet/);
  assert.match(cmd, /# solana program set-upgrade-authority/);
  assert.doesNotMatch(migrationCommand(frozen, 'x'), /governance:devnet/);
});

// Found in production (v0.5.0): PqV5's authority is the vault of a Squads v4
// multisig whose members are PQ wallets. Every transaction of that vault runs
// through a PQ Execute, and the PQ-history heuristic used to win over the
// verified Squads derivation ("PQ Wallet PDA", the wrong hand-off advice).
test('a Squads v4 vault whose members are PQ wallets is verified as such, not as a PQ wallet', async () => {
  const members = [1, 2, 3].map((i) => PqWallet.fromMasterSeed(new Uint8Array(32).fill(40 + i)));
  const seeds = members.map((w) => ({ bump: PublicKey.findProgramAddressSync([Buffer.from('pq-wallet'), w.vaultId], PQ_PROGRAM)[1], vaultId: w.vaultId }));
  const multisig = Keypair.generate().publicKey;
  const [vault] = PublicKey.findProgramAddressSync([Buffer.from('multisig'), multisig.toBytes(), Buffer.from('vault'), Uint8Array.of(0)], SQUADS_V4);
  const { program, accounts } = programAccounts(vault);
  accounts.set(vault.toBase58(), acct(SYSTEM));
  const ms = Buffer.alloc(94 + 1 + 1 + 4 + 33 * 3);
  ms.writeUInt16LE(2, 72);
  ms.writeUInt32LE(86_400, 74);
  ms[94] = 0; // no rent collector
  ms.writeUInt32LE(3, 96);
  members.forEach((w, i) => w.address.toBuffer().copy(ms, 100 + 33 * i));
  accounts.set(multisig.toBase58(), { owner: SQUADS_V4, data: ms, lamports: 1, executable: false });
  const history = [
    { programId: PQ_PROGRAM, accounts: [members[0]!.state, members[0]!.address, SQUADS_V4, multisig, vault] },
    { programId: SQUADS_V4, accounts: [multisig, members[0]!.address, vault] },
  ];
  const s = await scanProgram(fakeRpc(accounts, history, seeds), program, 'devnet');
  assert.equal(s.authorityClass, 'squads-v4-pq');
  assert.equal(s.confidence, 'verified');
  assert.equal(s.exposure, 'low');
  assert.equal(s.authoritiesToMigrate, 0);
  assert.ok(s.evidence.some((e) => /2-of-3, time lock 86400 s; 3 of 3 members/.test(e)));
  // One Ed25519 member: an ordinary Squads v4 vault.
  Keypair.generate().publicKey.toBuffer().copy(ms, 100 + 33 * 2);
  const mixed = await scanProgram(fakeRpc(accounts, history, seeds), program, 'devnet');
  assert.equal(mixed.authorityClass, 'squads-v4');
});

// The history PqV5's vault really has: a successful PQ Execute into loader-v3
// (the hand-off, no multisig listed) and a failed PQ Execute into Squads (the
// execution refused by the time lock), whose outer accounts list the multisig.
test('the vault is re-derived from a failed transaction, but failed ones never count as hints', async () => {
  const members = [1, 2, 3].map((i) => PqWallet.fromMasterSeed(new Uint8Array(32).fill(60 + i)));
  const seeds = members.map((w) => ({ bump: PublicKey.findProgramAddressSync([Buffer.from('pq-wallet'), w.vaultId], PQ_PROGRAM)[1], vaultId: w.vaultId }));
  const multisig = Keypair.generate().publicKey;
  const [vault] = PublicKey.findProgramAddressSync([Buffer.from('multisig'), multisig.toBytes(), Buffer.from('vault'), Uint8Array.of(0)], SQUADS_V4);
  const { program, accounts } = programAccounts(vault);
  accounts.set(vault.toBase58(), acct(SYSTEM));
  const ms = Buffer.alloc(94 + 1 + 1 + 4 + 33 * 3);
  ms.writeUInt16LE(2, 72);
  ms.writeUInt32LE(86_400, 74);
  ms.writeUInt32LE(3, 96);
  members.forEach((w, i) => w.address.toBuffer().copy(ms, 100 + 33 * i));
  accounts.set(multisig.toBase58(), { owner: SQUADS_V4, data: ms, lamports: 1, executable: false });
  const stage1 = PqWallet.fromMasterSeed(new Uint8Array(32).fill(70));
  const LOADER_V3 = new PublicKey('BPFLoaderUpgradeab1e11111111111111111111111');
  const history = [
    { programId: PQ_PROGRAM, accounts: [stage1.state, stage1.address, LOADER_V3, Keypair.generate().publicKey, stage1.address, vault] },
    { programId: PQ_PROGRAM, accounts: [members[0]!.state, members[0]!.address, SQUADS_V4, multisig, Keypair.generate().publicKey, members[0]!.address, vault], failed: true },
  ];
  const s = await scanProgram(fakeRpc(accounts, history, seeds), program, 'devnet');
  assert.equal(s.authorityClass, 'squads-v4-pq');
  assert.equal(s.confidence, 'verified');
  // A failed transaction alone is no hint: an unknown PDA stays Other PDA.
  const [other] = PublicKey.findProgramAddressSync([Buffer.from('unknown')], Keypair.generate().publicKey);
  const p2 = programAccounts(other);
  p2.accounts.set(other.toBase58(), acct(SYSTEM));
  const s2 = await scanProgram(fakeRpc(p2.accounts, [{ programId: SQUADS_V4, accounts: [Keypair.generate().publicKey, other], failed: true }]), p2.program, 'devnet');
  assert.equal(s2.authorityClass, 'other-pda');
});

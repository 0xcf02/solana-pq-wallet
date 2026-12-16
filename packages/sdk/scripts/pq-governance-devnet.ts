// SPDX-License-Identifier: BUSL-1.1
// Copyright (c) 2026 0xcf02. Licensed under the Business Source License 1.1
// (see LICENSE-BSL at the repository root). Change Date: 2030-12-16.
// Change License: Apache-2.0.
/**
 * Self-governance of the Solana PQ Wallet program on Devnet (SR-06), by a
 * PQ + Guardian hybrid wallet: the program's loader-v3 upgrade authority
 * moves from one Ed25519 key to a PQ wallet PDA of the program itself, with
 * that Ed25519 key kept as guardian (co-signer of every PQ action). After the
 * hand-off an upgrade needs a Merkle-Winternitz signature AND the guardian;
 * neither key alone can change the program.
 *
 * The wallet governs the very program that verifies its signatures, which
 * the governed-demo run (`governance:devnet`) did not exercise. `rehearse`
 * therefore runs the whole flow first on a throwaway copy of the exact ELF:
 *
 *   rehearse  deploy a copy of ELF_PATH (sha256 must be EXPECTED_SHA256,
 *             ProgramData sized exactly like the live program) -> PQ wallet of
 *             the copy -> SetGuardian -> SetAuthority(copy -> its own PQ PDA) ->
 *             attacks (Ed25519 upgrade, PQ without guardian) -> permissionless
 *             ExtendProgram -> hybrid PQ-signed self-upgrade to the same ELF ->
 *             the copy still executes -> PQ-signed SetAuthority back to the
 *             Ed25519 key (emergency path) -> Ed25519 closes the copy (rent back).
 *   handoff   the same on the live program, minus the extend, the return and the
 *             close: Initialize -> SetGuardian -> SetAuthority(PROGRAM_ID -> PQ PDA)
 *             -> attacks -> hybrid PQ-signed self-upgrade to the identical ELF
 *             (proves upgrades stay possible; the hash is unchanged).
 *             Requires CONFIRM_HANDOFF=<program id>. Irreversible for the
 *             Ed25519 key alone.
 *   status    print the program's authority and the governance wallet state.
 *
 * Upgrades after the hand-off (second review, item 13). The program governs
 * itself, so a build whose authorization path is broken would lose the
 * authority for good and freeze every wallet. Every upgrade is therefore
 * rehearsed first, and `upgrade` refuses a candidate without both records:
 *
 *   rehearse-upgrade  on a throwaway copy deployed from the ELF the live
 *             program serves (LIVE_ELF_PATH, default target/fixtures/live,
 *             from `node scripts/fetch-live-elf.mjs`), with the live
 *             ProgramData capacity: PQ + Guardian authority -> ExtendProgram
 *             if the candidate is larger (at least 10,240 B, the loader's
 *             minimum) -> upgrade to the candidate signed under the live code
 *             -> the candidate upgrades itself again, signed under its own
 *             code -> a PQ transfer under the candidate -> authority back to
 *             the Ed25519 key -> close the copy. Records
 *             `upgradeRehearsals[<candidate sha>]` in the evidence file.
 *   upgrade   the live program, only if docs/assurance/upgrade-rehearsal.json
 *             (LiteSVM, CI) and the Devnet rehearsal record both name the
 *             live hash as `from` and the candidate as `candidate`. Requires
 *             CONFIRM_UPGRADE=<program id> and the governance seed in
 *             SEEDS_FILE; extends the ProgramData first if needed.
 *   handoff-to-squads  stage 2: PQ + guardian SetAuthority(program -> the
 *             Squads vault created by `self-governance:devnet setup`, whose
 *             seeds are in SQUADS_SEEDS_FILE). Refused unless the multisig on
 *             chain is 2-of-3, has a time lock of at least 86,400 s, has no
 *             config authority, and its members are PQ wallets of this
 *             program. Requires CONFIRM_SQUADS_HANDOFF=<program id>.
 *
 * Env: RPC_URL (default Devnet; mainnet refused), PAYER_KEYPAIR (current
 * upgrade authority, fee payer and guardian), PROGRAM_ID, ELF_PATH,
 * EXPECTED_SHA256, SEEDS_FILE (the governance master seed is written there,
 * mode 600, before anything is sent; never commit it). Evidence is written to
 * docs/pq-governance-evidence.json.
 */
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  ComputeBudgetProgram,
  Keypair,
  PublicKey,
  SystemProgram,
  Transaction,
  TransactionInstruction,
  type Signer,
} from '@solana/web3.js';
import {
  createConnection,
  decodeProgramError,
  explorerAddressUrl,
  explorerTxUrl,
  PqWallet,
  PqWalletClient,
  randomBytes,
  sha256v,
  squadsMultisigPda,
  STATE_VERSION,
  StorageLeafTracker,
  squadsVaultPda,
  SQUADS_V4_PROGRAM_ID,
  toHex,
  type SendResult,
} from '../src/index.js';
import {
  BUFFER_METADATA_BYTES,
  closeIx,
  createBufferAccountIx,
  deployWithMaxDataLenIx,
  fetchProgramGovernance,
  initializeBufferIx,
  LOADER_V3_ID,
  PROGRAM_ACCOUNT_BYTES,
  PROGRAMDATA_METADATA_BYTES,
  PqUpgradeAuthority,
  programDataAddress,
  setAuthorityIx,
  upgradeIx,
  writeBufferIx,
  WRITE_CHUNK_BYTES,
} from '../src/governance.js';
import { FileKeyValueStore } from './file-store.js';

const here = dirname(fileURLToPath(import.meta.url));

/**
 * Leaves of a governance wallet are tracked next to its seed file, across
 * runs: a signature that reached an RPC node in a failed preflight leaves no
 * trace on chain, so an in-memory tracker would sign that leaf again.
 */
const fileTracker = (seedsPath: string) => new StorageLeafTracker(new FileKeyValueStore(`${seedsPath}.leaves.json`));
const evidencePath = resolve(here, '../../../docs/pq-governance-evidence.json');
const rpc = process.env.RPC_URL ?? 'https://api.devnet.solana.com';
if (/mainnet/i.test(rpc)) throw new Error('refusing to run against mainnet');
const conn = createConnection(rpc);
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const loadKey = (path: string) => Keypair.fromSecretKey(Uint8Array.from(JSON.parse(readFileSync(path, 'utf8')) as number[]));
const payer = loadKey(process.env.PAYER_KEYPAIR ?? `${process.env.HOME}/.config/solana/id.json`);
const LIVE_PROGRAM = new PublicKey(process.env.PROGRAM_ID ?? 'PqV5rUyp4YAwKAwkoezzbZJaM5N4kZ1AkKyB9pW9Hsp');

interface Evidence {
  step: string;
  signature: string;
  explorer: string;
  ok: boolean;
  txBytes?: number;
  computeUnits?: number | null;
  error?: string;
  note?: string;
}

const evidence: Evidence[] = [];
function log(e: Evidence) {
  evidence.push(e);
  const m = e.txBytes ? ` | ${e.txBytes} B | ${e.computeUnits ?? '?'} CU` : '';
  console.log(`${e.ok ? 'OK  ' : 'FAIL'} ${e.step}${m}${e.error ? ` | ${e.error}` : ''}\n     ${e.explorer}`);
  if (!e.ok) throw new Error(`step failed: ${e.step}`);
}
const record = (step: string, r: Pick<SendResult, 'signature' | 'txBytes' | 'computeUnits'>) =>
  log({ step, signature: r.signature, explorer: explorerTxUrl(r.signature), ok: true, txBytes: r.txBytes, computeUnits: r.computeUnits });

/** Retry an RPC read on rate limits and transient network errors. */
async function rpcRetry<T>(f: () => Promise<T>): Promise<T> {
  for (let attempt = 0; ; attempt++) {
    try {
      return await f();
    } catch (e) {
      if (attempt >= 8 || !/429|fetch failed|timed? ?out|ECONNRESET|socket/i.test(String(e))) throw e;
      await sleep(1_500 * (attempt + 1));
    }
  }
}

let cachedHash: { blockhash: string; lastValidBlockHeight: number; at: number } | null = null;
async function recentBlockhash() {
  if (!cachedHash || Date.now() - cachedHash.at > 20_000) {
    cachedHash = { ...(await rpcRetry(() => conn.getLatestBlockhash('confirmed'))), at: Date.now() };
  }
  return cachedHash;
}

/**
 * Confirm by polling signature status (no websocket subscriptions, which the
 * public Devnet RPC rate-limits) and rebroadcast until the blockhash expires.
 * Returns the transaction error, or null.
 */
async function confirmPolling(signature: string, raw: Buffer, lastValidBlockHeight: number): Promise<unknown> {
  for (let i = 0; ; i++) {
    await sleep(1_500);
    const st = (await rpcRetry(() => conn.getSignatureStatuses([signature]))).value[0];
    if (st && (st.confirmationStatus === 'confirmed' || st.confirmationStatus === 'finalized')) return st.err;
    if (i % 3 === 2) {
      const height = await rpcRetry(() => conn.getBlockHeight('confirmed'));
      if (height > lastValidBlockHeight) throw new Error(`blockhash expired before ${signature} confirmed`);
      await conn.sendRawTransaction(raw, { skipPreflight: true }).catch(() => undefined);
    }
  }
}

/** An Ed25519-only legacy transaction paid by the payer, with retries on transient RPC errors. */
async function sendPlain(ixs: TransactionInstruction[], signers: Signer[] = [], cuLimit?: number) {
  for (let attempt = 0; ; attempt++) {
    try {
      const { blockhash, lastValidBlockHeight } = await recentBlockhash();
      const tx = new Transaction({ feePayer: payer.publicKey, blockhash, lastValidBlockHeight });
      if (cuLimit) tx.add(ComputeBudgetProgram.setComputeUnitLimit({ units: cuLimit }));
      tx.add(...ixs);
      tx.sign(payer, ...signers);
      const raw = tx.serialize();
      const signature = await conn.sendRawTransaction(raw);
      const err = await confirmPolling(signature, raw, lastValidBlockHeight);
      if (err) throw new Error(`transaction ${signature} failed: ${JSON.stringify(err)}`);
      return { signature, txBytes: raw.length, computeUnits: null };
    } catch (e) {
      // Preflight errors from a stale blockhash or rate limits are retried; on-chain failures are not.
      if (attempt >= 5 || /failed: /.test(String(e)) || !/429|expired|blockhash|fetch failed|timed? ?out/i.test(String(e))) throw e;
      cachedHash = null;
      await sleep(2_000 * (attempt + 1));
    }
  }
}

/** Send a transaction that must fail on chain, and record why it failed. */
async function expectFailure(step: string, ixs: TransactionInstruction[], expect: RegExp, signers: Signer[] = []) {
  cachedHash = null;
  const { blockhash, lastValidBlockHeight } = await recentBlockhash();
  const tx = new Transaction({ feePayer: payer.publicKey, blockhash, lastValidBlockHeight }).add(...ixs);
  tx.sign(payer, ...signers);
  const raw = tx.serialize();
  const sig = await rpcRetry(() => conn.sendRawTransaction(raw, { skipPreflight: true }));
  let text = 'landed without error';
  try {
    const err = await confirmPolling(sig, raw, lastValidBlockHeight);
    if (err) text = JSON.stringify(err);
  } catch (e) {
    text = e instanceof Error ? e.message : String(e);
  }
  await sleep(1_500);
  const landed = await rpcRetry(() => conn.getTransaction(sig, { commitment: 'confirmed', maxSupportedTransactionVersion: 0 }));
  text += `\n${(landed?.meta?.logMessages ?? []).join('\n')}`;
  const decoded = decodeProgramError(text);
  const error = decoded ? `${decoded.name} (0x${decoded.code.toString(16)})` : (/incorrect authority|IncorrectAuthority/i.exec(text)?.[0] ?? text.split('\n')[0]!);
  log({
    step,
    signature: sig,
    explorer: explorerTxUrl(sig),
    ok: text !== 'landed without error' && landed?.meta?.err != null && expect.test(text),
    txBytes: raw.length,
    computeUnits: landed?.meta?.computeUnitsConsumed ?? null,
    error,
    note: 'expected failure',
  });
}

async function writeBuffer(elf: Uint8Array, authority: PublicKey): Promise<PublicKey> {
  const buf = Keypair.generate();
  const rent = await conn.getMinimumBalanceForRentExemption(BUFFER_METADATA_BYTES + elf.length);
  await sendPlain([createBufferAccountIx(payer.publicKey, buf.publicKey, elf.length, rent), initializeBufferIx(buf.publicKey, payer.publicKey)], [buf]);
  for (let o = 0; o < elf.length; o += WRITE_CHUNK_BYTES) {
    await sendPlain([writeBufferIx(buf.publicKey, payer.publicKey, o, elf.subarray(o, o + WRITE_CHUNK_BYTES))]);
    await sleep(250);
  }
  if (!authority.equals(payer.publicKey)) await sendPlain([setAuthorityIx(buf.publicKey, payer.publicKey, authority)]);
  console.log(`buffer ${buf.publicKey.toBase58()} (${elf.length} B, authority ${authority.toBase58()})`);
  return buf.publicKey;
}

function loadElf() {
  const elf = readFileSync(resolve(process.env.ELF_PATH ?? resolve(here, '../../../target/deploy/pq_wallet.so')));
  const sha = toHex(sha256v(elf));
  const want = process.env.EXPECTED_SHA256;
  if (!want || sha !== want) throw new Error(`ELF sha256 ${sha} does not match EXPECTED_SHA256 ${want}`);
  return { elf, sha };
}

/** The ELF stored in a program's ProgramData, trimmed to `len` bytes. */
async function deployedSha(program: PublicKey, len: number): Promise<string> {
  const pd = await conn.getAccountInfo(programDataAddress(program), 'confirmed');
  if (!pd) throw new Error('ProgramData not found');
  return toHex(sha256v(pd.data.subarray(PROGRAMDATA_METADATA_BYTES, PROGRAMDATA_METADATA_BYTES + len)));
}

function newSeed(path: string): Uint8Array {
  if (existsSync(path)) throw new Error(`${path} exists: refusing to overwrite a governance seed`);
  const seed = randomBytes(32);
  writeFileSync(path, JSON.stringify({ purpose: 'Solana PQ Wallet self-governance master seed (Devnet)', programId: '', masterSeedHex: Buffer.from(seed).toString('hex') }) + '\n', { mode: 0o600 });
  const back = JSON.parse(readFileSync(path, 'utf8')) as { masterSeedHex: string };
  if (back.masterSeedHex !== Buffer.from(seed).toString('hex')) throw new Error('seed backup did not read back');
  return seed;
}

function annotateSeed(path: string, fields: Record<string, string>) {
  const doc = JSON.parse(readFileSync(path, 'utf8')) as Record<string, string>;
  writeFileSync(path, JSON.stringify({ ...doc, ...fields }, null, 2) + '\n', { mode: 0o600 });
}

/**
 * Shared core: wallet of `program`, guardian on, authority handed to the PDA,
 * attacks refused, hybrid self-upgrade to the identical ELF.
 */
async function govern(program: PublicKey, seed: Uint8Array, elf: Uint8Array, sha: string, label: string, seedsPath: string) {
  const wallet = PqWallet.fromMasterSeed(seed, program);
  const client = new PqWalletClient(conn, wallet, payer, { guardian: payer, cluster: 'devnet', tracker: fileTracker(seedsPath) });
  const gov = new PqUpgradeAuthority(client);
  annotateSeed(seedsPath, { programId: program.toBase58(), walletPda: wallet.address.toBase58(), statePda: wallet.state.toBase58(), guardian: payer.publicKey.toBase58() });
  console.log(`${label}: governance wallet ${wallet.address.toBase58()} (state ${wallet.state.toBase58()})`);

  record(`${label}: Initialize the PQ governance wallet`, await client.initialize());
  record(`${label}: SetGuardian: hybrid mode ON, guardian = ${payer.publicKey.toBase58()} (deployer key, fee payer)`, await client.setGuardian(payer));
  const st = await client.requireState();
  if (!st.guardian?.equals(payer.publicKey)) throw new Error('guardian not set on chain');

  const before = await fetchProgramGovernance(conn, program);
  if (!before.authority?.equals(payer.publicKey)) throw new Error(`upgrade authority is ${before.authority?.toBase58()}, not ${payer.publicKey.toBase58()}`);
  record(
    `${label}: SetAuthority: upgrade authority ${payer.publicKey.toBase58()} -> PQ wallet PDA ${wallet.address.toBase58()} (last Ed25519-only act)`,
    await sendPlain([setAuthorityIx(programDataAddress(program), payer.publicKey, wallet.address)]),
  );
  const after = await fetchProgramGovernance(conn, program);
  if (!after.authority?.equals(wallet.address)) throw new Error('hand-off not visible on chain');

  // A buffer with the identical ELF, frozen under the PQ wallet.
  const buffer = await writeBuffer(elf, wallet.address);

  await expectFailure(
    `${label}: Attack: the former Ed25519 authority tries to upgrade (expected: incorrect authority)`,
    [upgradeIx(program, buffer, payer.publicKey, payer.publicKey)],
    /incorrect authority|IncorrectAuthority|0x/i,
  );
  {
    const { state, leaf, expirySlot } = await client.nextAuth();
    // The spill is the wallet's own treasury: were the guardian listed (for
    // example as spill), its fee-payer signature would count as the co-signature.
    const action = wallet.execute({ epoch: state.epoch, leaf, expirySlot, instruction: upgradeIx(program, buffer, wallet.address, wallet.address) });
    await client.tracker.markAttempted(wallet.state.toBase58(), state.epoch, leaf);
    await expectFailure(
      `${label}: Attack: valid PQ signature without the guardian (expected GuardianSignatureMissing)`,
      [action.instruction],
      /custom program error: 0xe|"Custom":14/,
    );
  }
  return { wallet, client, gov, buffer };
}

async function selfUpgrade(label: string, program: PublicKey, gov: PqUpgradeAuthority, buffer: PublicKey, sha: string, len: number) {
  const slotBefore = (await fetchProgramGovernance(conn, program)).lastDeploySlot;
  const up = await gov.upgrade(program, buffer, payer.publicKey, { expectedSha256: sha });
  record(`${label}: Hybrid PQ-signed self-upgrade (Execute -> loader-v3 Upgrade of this program, XMSS + guardian), ELF ${sha.slice(0, 8)}…`, up);
  const g = await fetchProgramGovernance(conn, program);
  if (g.lastDeploySlot <= slotBefore) throw new Error('lastDeploySlot did not advance');
  const now = await deployedSha(program, len);
  if (now !== sha) throw new Error(`deployed hash ${now} != ${sha}`);
  console.log(`deployed hash after self-upgrade ${now}, lastDeploySlot ${g.lastDeploySlot}`);
}

function writeEvidence(summary: Record<string, unknown>) {
  const prev = existsSync(evidencePath) ? (JSON.parse(readFileSync(evidencePath, 'utf8')) as Record<string, unknown>) : {};
  writeFileSync(evidencePath, JSON.stringify({ cluster: 'devnet', ...prev, ...summary }, null, 2) + '\n');
  console.log(`wrote ${evidencePath}`);
}

async function rehearse() {
  const { elf, sha } = loadElf();
  const seedsFile = process.env.SEEDS_FILE;
  if (!seedsFile) throw new Error('SEEDS_FILE is required');
  const seedsPath = `${seedsFile}.rehearsal-${Date.now()}.json`;
  const seed = newSeed(seedsPath);

  // A copy of the live program: same ELF, ProgramData sized to the ELF exactly.
  const programKp = Keypair.generate();
  const program = programKp.publicKey;
  const buf = await writeBuffer(elf, payer.publicKey);
  record(
    'Rehearsal: deploy a copy of the live ELF (max data len = ELF length, like the live program)',
    await sendPlain(
      [
        SystemProgram.createAccount({
          fromPubkey: payer.publicKey,
          newAccountPubkey: program,
          lamports: await conn.getMinimumBalanceForRentExemption(PROGRAM_ACCOUNT_BYTES),
          space: PROGRAM_ACCOUNT_BYTES,
          programId: LOADER_V3_ID,
        }),
        deployWithMaxDataLenIx({ payer: payer.publicKey, program, buffer: buf, authority: payer.publicKey, maxDataLen: elf.length }),
      ],
      [programKp],
      1_400_000,
    ),
  );
  console.log(`rehearsal program ${program.toBase58()}`);
  await sleep(3_000);

  const { client, gov, buffer, wallet } = await govern(program, seed, elf, sha, 'Rehearsal', seedsPath);

  // Anyone may extend ProgramData (loader-v3 ExtendProgram has no authority account).
  const extend = new TransactionInstruction({
    programId: LOADER_V3_ID,
    keys: [
      { pubkey: programDataAddress(program), isSigner: false, isWritable: true },
      { pubkey: program, isSigner: false, isWritable: true },
      { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
      { pubkey: payer.publicKey, isSigner: true, isWritable: true },
    ],
    data: Buffer.from([6, 0, 0, 0, ...new Uint8Array(new Uint32Array([10_240]).buffer)]),
  });
  record('Rehearsal: ExtendProgram +10,240 B while a PQ PDA holds the authority (room for a larger build)', await sendPlain([extend]));
  await sleep(2_000);

  await selfUpgrade('Rehearsal', program, gov, buffer, sha, elf.length);
  await sleep(3_000);

  // The upgraded copy still verifies PQ signatures: a second wallet initializes and rotates nothing.
  const probe = PqWallet.fromMasterSeed(randomBytes(32), program);
  record('Rehearsal: the self-upgraded copy still executes (Initialize a new wallet)', await new PqWalletClient(conn, probe, payer, { cluster: 'devnet' }).initialize());

  // Emergency path: PQ + guardian hand the authority back to an Ed25519 key.
  record('Rehearsal: hybrid PQ-signed SetAuthority back to the Ed25519 key (emergency path)', await gov.setAuthority(program, payer.publicKey));
  const back = await fetchProgramGovernance(conn, program);
  if (!back.authority?.equals(payer.publicKey)) throw new Error('return of the authority not visible');
  record('Rehearsal: close the copy, rent back to the payer', await sendPlain([closeIx(programDataAddress(program), payer.publicKey, payer.publicKey, program)]));
  void client;
  writeEvidence({
    rehearsal: {
      program: program.toBase58(),
      governanceWallet: wallet.address.toBase58(),
      elfSha256: sha,
      ranAt: new Date().toISOString(),
      evidence: [...evidence],
    },
  });
}

async function handoff() {
  const program = LIVE_PROGRAM;
  if (process.env.CONFIRM_HANDOFF !== program.toBase58()) throw new Error(`set CONFIRM_HANDOFF=${program.toBase58()}`);
  const { elf, sha } = loadElf();
  const live = await deployedSha(program, elf.length);
  if (live !== sha) throw new Error(`live program hash ${live} != ELF ${sha}: refusing`);
  const seedsFile = process.env.SEEDS_FILE;
  if (!seedsFile) throw new Error('SEEDS_FILE is required');
  const seed = newSeed(seedsFile);

  const { wallet, gov, buffer } = await govern(program, seed, elf, sha, 'PqV5', seedsFile);
  await sleep(2_000);
  await selfUpgrade('PqV5', program, gov, buffer, sha, elf.length);
  const g = await fetchProgramGovernance(conn, program);
  const handoffTx = evidence.find((e) => e.step.includes('SetAuthority: upgrade authority'))!.signature;
  writeEvidence({
    program: program.toBase58(),
    programData: programDataAddress(program).toBase58(),
    programExplorer: explorerAddressUrl(program.toBase58()),
    governanceWallet: wallet.address.toBase58(),
    governanceState: wallet.state.toBase58(),
    guardian: payer.publicKey.toBase58(),
    setAuthorityTx: handoffTx,
    elfSha256: await deployedSha(program, elf.length),
    upgradeAuthority: g.authority?.toBase58() ?? null,
    lastDeploySlot: g.lastDeploySlot.toString(),
    ranAt: new Date().toISOString(),
    evidence: [...evidence],
  });
}

async function status() {
  const g = await fetchProgramGovernance(conn, LIVE_PROGRAM);
  console.log(`program ${LIVE_PROGRAM.toBase58()} authority ${g.authority?.toBase58() ?? 'none (frozen)'} lastDeploySlot ${g.lastDeploySlot}`);
}

/** Smallest ExtendProgram the loader accepts (measured in upgrade_rehearsal.rs). */
const MIN_EXTEND_BYTES = 10_240;

function extendIx(program: PublicKey, bytes: number): TransactionInstruction {
  return new TransactionInstruction({
    programId: LOADER_V3_ID,
    keys: [
      { pubkey: programDataAddress(program), isSigner: false, isWritable: true },
      { pubkey: program, isSigner: false, isWritable: true },
      { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
      { pubkey: payer.publicKey, isSigner: true, isWritable: true },
    ],
    data: Buffer.from([6, 0, 0, 0, ...new Uint8Array(new Uint32Array([bytes]).buffer)]),
  });
}

/** Bytes of ELF the ProgramData of `program` can hold. */
async function capacity(program: PublicKey): Promise<number> {
  const pd = await rpcRetry(() => conn.getAccountInfo(programDataAddress(program), 'confirmed'));
  if (!pd) throw new Error('ProgramData not found');
  return pd.data.length - PROGRAMDATA_METADATA_BYTES;
}

/** Extend `program` so it can hold `elfLen` bytes (no authority needed). */
async function ensureCapacity(label: string, program: PublicKey, elfLen: number) {
  const have = await capacity(program);
  if (elfLen <= have) return;
  const bytes = Math.max(elfLen - have, MIN_EXTEND_BYTES);
  record(`${label}: ExtendProgram +${bytes} B (needs ${elfLen - have}; the loader's minimum is ${MIN_EXTEND_BYTES})`, await sendPlain([extendIx(program, bytes)]));
  await sleep(2_000);
}

function loadLive(): { elf: Uint8Array; sha: string } {
  const elf = readFileSync(resolve(process.env.LIVE_ELF_PATH ?? resolve(here, '../../../target/fixtures/live/pq_wallet.so')));
  return { elf, sha: toHex(sha256v(elf)) };
}

async function rehearseUpgrade() {
  const { elf: candidate, sha } = loadElf();
  const live = loadLive();
  const liveOnChain = await deployedSha(LIVE_PROGRAM, live.elf.length);
  if (liveOnChain !== live.sha) throw new Error(`LIVE_ELF ${live.sha} is not what ${LIVE_PROGRAM.toBase58()} serves (${liveOnChain})`);
  const seedsFile = process.env.SEEDS_FILE;
  if (!seedsFile) throw new Error('SEEDS_FILE is required');
  const seedsPath = `${seedsFile}.upgrade-rehearsal-${Date.now()}.json`;
  const seed = newSeed(seedsPath);
  const liveCapacity = await capacity(LIVE_PROGRAM);

  // A copy of the live program: the live ELF, the live ProgramData capacity.
  const programKp = Keypair.generate();
  const program = programKp.publicKey;
  const buf = await writeBuffer(live.elf, payer.publicKey);
  record(
    `Upgrade rehearsal: deploy a copy of the live ELF ${live.sha.slice(0, 8)}… (capacity ${liveCapacity} B, like the live program)`,
    await sendPlain(
      [
        SystemProgram.createAccount({
          fromPubkey: payer.publicKey,
          newAccountPubkey: program,
          lamports: await conn.getMinimumBalanceForRentExemption(PROGRAM_ACCOUNT_BYTES),
          space: PROGRAM_ACCOUNT_BYTES,
          programId: LOADER_V3_ID,
        }),
        deployWithMaxDataLenIx({ payer: payer.publicKey, program, buffer: buf, authority: payer.publicKey, maxDataLen: liveCapacity }),
      ],
      [programKp],
      1_400_000,
    ),
  );
  console.log(`rehearsal copy ${program.toBase58()}`);
  await sleep(3_000);

  // PQ + Guardian authority of the copy, attacks refused (same as the hand-off).
  // The buffer it writes holds the candidate and is used by the first upgrade.
  const { client, gov, wallet, buffer: b1 } = await govern(program, seed, candidate, sha, 'Upgrade rehearsal', seedsPath);
  await ensureCapacity('Upgrade rehearsal', program, candidate.length);
  // Signed under the live code, then under the candidate's own code.
  await selfUpgrade('Upgrade rehearsal (signed under the live ELF)', program, gov, b1, sha, candidate.length);
  await sleep(3_000);
  const b2 = await writeBuffer(candidate, wallet.address);
  await selfUpgrade('Upgrade rehearsal (signed under the candidate)', program, gov, b2, sha, candidate.length);
  await sleep(3_000);
  // The candidate still authorizes ordinary PQ actions of the governance wallet.
  // The wallet PDA starts empty: fund it above the rent-exempt minimum first,
  // or the 1-lamport transfer fails for lack of funds, not for the program.
  record(
    'Upgrade rehearsal: fund the governance wallet PDA (plain transfer)',
    await sendPlain([SystemProgram.transfer({ fromPubkey: payer.publicKey, toPubkey: wallet.address, lamports: 1_000_000 })]),
  );
  record(
    'Upgrade rehearsal: PQ + guardian transfer under the candidate',
    await client.transferSol(payer.publicKey, 1n),
  );
  record('Upgrade rehearsal: hybrid PQ-signed SetAuthority back to the Ed25519 key', await gov.setAuthority(program, payer.publicKey));
  record('Upgrade rehearsal: close the copy, rent back to the payer', await sendPlain([closeIx(programDataAddress(program), payer.publicKey, payer.publicKey, program)]));
  const prev = existsSync(evidencePath) ? (JSON.parse(readFileSync(evidencePath, 'utf8')) as { upgradeRehearsals?: Record<string, unknown> }) : {};
  writeEvidence({
    upgradeRehearsals: {
      ...(prev.upgradeRehearsals ?? {}),
      [sha]: { fromElfSha256: live.sha, candidateElfSha256: sha, copy: program.toBase58(), passed: true, ranAt: new Date().toISOString(), evidence: [...evidence] },
    },
  });
}

async function upgrade() {
  const program = LIVE_PROGRAM;
  if (process.env.CONFIRM_UPGRADE !== program.toBase58()) throw new Error(`set CONFIRM_UPGRADE=${program.toBase58()}`);
  const { elf, sha } = loadElf();
  const live = loadLive();
  const liveOnChain = await deployedSha(program, live.elf.length);
  if (liveOnChain !== live.sha) throw new Error(`the live program no longer serves ${live.sha}: fetch the live ELF and rehearse again`);
  // Both rehearsals must cover exactly this transition.
  const lite = JSON.parse(readFileSync(resolve(here, '../../../docs/assurance/upgrade-rehearsal.json'), 'utf8')) as Record<string, unknown>;
  if (lite.passed !== true || lite.fromElfSha256 !== live.sha || lite.candidateElfSha256 !== sha) {
    throw new Error(`docs/assurance/upgrade-rehearsal.json does not cover ${live.sha.slice(0, 8)} -> ${sha.slice(0, 8)}: run the LiteSVM rehearsal`);
  }
  const dev = (JSON.parse(readFileSync(evidencePath, 'utf8')) as { upgradeRehearsals?: Record<string, { fromElfSha256: string; passed: boolean }> })
    .upgradeRehearsals?.[sha];
  if (!dev?.passed || dev.fromElfSha256 !== live.sha) {
    throw new Error(`no passing Devnet rehearsal of ${live.sha.slice(0, 8)} -> ${sha.slice(0, 8)}: run rehearse-upgrade first`);
  }
  const seedsFile = process.env.SEEDS_FILE;
  if (!seedsFile) throw new Error('SEEDS_FILE is required (the governance seed)');
  const doc = JSON.parse(readFileSync(seedsFile, 'utf8')) as { masterSeedHex: string; programId: string };
  if (doc.programId !== program.toBase58()) throw new Error(`${seedsFile} is not the governance seed of ${program.toBase58()}`);
  const wallet = PqWallet.fromMasterSeed(Uint8Array.from(Buffer.from(doc.masterSeedHex, 'hex')), program);
  const client = new PqWalletClient(conn, wallet, payer, { guardian: payer, cluster: 'devnet', tracker: fileTracker(seedsFile) });
  const gov = new PqUpgradeAuthority(client);
  const g = await fetchProgramGovernance(conn, program);
  if (!g.authority?.equals(wallet.address)) throw new Error(`upgrade authority is ${g.authority?.toBase58()}, not the governance wallet`);

  await ensureCapacity('PqV5', program, elf.length);
  const buffer = await writeBuffer(elf, wallet.address);
  await selfUpgrade('PqV5 upgrade', program, gov, buffer, sha, elf.length);
  writeEvidence({ lastUpgrade: { fromElfSha256: live.sha, toElfSha256: sha, ranAt: new Date().toISOString(), evidence: [...evidence] } });
  await recordDeployment();
}

/**
 * Rewrite docs/deployment.json from the last upgrade's evidence and the chain
 * (read-only): the ELF must be the one the evidence names and the one
 * ProgramData serves; the extension is the capacity the chain shows minus the
 * capacity the previous record implies.
 */
async function recordDeployment() {
  const program = LIVE_PROGRAM;
  const { elf, sha } = loadElf();
  const depPath = resolve(here, '../../../docs/deployment.json');
  const prev = JSON.parse(readFileSync(depPath, 'utf8')) as Record<string, unknown> & {
    elfSha256: string;
    elfBytes: number;
    extendBytes?: number;
    deployTx: string;
    governance?: Record<string, unknown>;
  };
  if (prev.elfSha256 === sha) {
    // Same build, new authority: record the stage-2 hand-off, checked on chain.
    const st2 = (JSON.parse(readFileSync(evidencePath, 'utf8')) as {
      stage2?: { multisig: string; vault: string; members: string[]; threshold: number; timeLockSeconds: number; ranAt: string; evidence: Evidence[] };
    }).stage2;
    const g = await fetchProgramGovernance(conn, program);
    if (!st2 || !g.authority || g.authority.toBase58() !== st2.vault) {
      throw new Error(`docs/deployment.json already records ${sha.slice(0, 8)} and no stage-2 hand-off matches the chain (authority ${g.authority?.toBase58()})`);
    }
    if ((await deployedSha(program, elf.length)) !== sha) throw new Error('the program no longer serves the recorded ELF');
    if ((prev as { upgradeAuthority?: string }).upgradeAuthority === st2.vault) throw new Error('docs/deployment.json already records the stage-2 authority');
    const pkg = JSON.parse(readFileSync(resolve(here, '../package.json'), 'utf8')) as { version: string };
    const stage1 = prev.governance ?? {};
    const next = {
      ...prev,
      release: `v${pkg.version}`,
      upgradeAuthority: st2.vault,
      governance: {
        model: `Squads v4 ${st2.threshold}-of-${st2.members.length} multisig of PQ wallets of this program, time lock ${st2.timeLockSeconds} s (stage 2)`,
        multisig: st2.multisig,
        vault: st2.vault,
        members: st2.members,
        threshold: st2.threshold,
        timeLockSeconds: st2.timeLockSeconds,
        handoffTx: st2.evidence.find((e) => /SetAuthority/.test(e.step))?.signature,
        handedOffAt: st2.ranAt,
        lastDeploySlot: g.lastDeploySlot.toString(),
        stage1,
      },
    };
    writeFileSync(depPath, JSON.stringify(next, null, 2) + '\n');
    console.log(`wrote ${depPath}: upgrade authority -> ${st2.vault}`);
    return;
  }
  const last = (JSON.parse(readFileSync(evidencePath, 'utf8')) as {
    lastUpgrade?: { fromElfSha256: string; toElfSha256: string; ranAt: string; evidence: Evidence[] };
  }).lastUpgrade;
  if (!last || last.toElfSha256 !== sha || last.fromElfSha256 !== prev.elfSha256) {
    throw new Error(`lastUpgrade in ${evidencePath} is not ${prev.elfSha256.slice(0, 8)} -> ${sha.slice(0, 8)}`);
  }
  const onChain = await deployedSha(program, elf.length);
  if (onChain !== sha) throw new Error(`${program.toBase58()} serves ${onChain}, not ${sha}`);
  const upgradeTx = last.evidence.find((e) => /self-upgrade/.test(e.step))?.signature;
  if (!upgradeTx) throw new Error('lastUpgrade has no self-upgrade transaction');
  const extendTx = last.evidence.find((e) => /ExtendProgram/.test(e.step))?.signature;
  const g = await fetchProgramGovernance(conn, program);
  // The extension is read from the ExtendProgram instruction itself (u32 tag 6, u32 bytes).
  let extendBytes = 0;
  if (extendTx) {
    const tx = await rpcRetry(() => conn.getTransaction(extendTx, { commitment: 'confirmed', maxSupportedTransactionVersion: 0 }));
    const keys = tx?.transaction.message.staticAccountKeys ?? [];
    const ix = tx?.transaction.message.compiledInstructions.find((i) => keys[i.programIdIndex]?.equals(LOADER_V3_ID));
    const d = ix ? Buffer.from(ix.data) : null;
    if (!d || d.length < 8 || d.readUInt32LE(0) !== 6) throw new Error(`${extendTx} is not an ExtendProgram`);
    extendBytes = d.readUInt32LE(4);
  }
  if ((await capacity(program)) < elf.length) throw new Error('ProgramData cannot hold the ELF');
  const pkg = JSON.parse(readFileSync(resolve(here, '../package.json'), 'utf8')) as { version: string };
  const rest: Record<string, unknown> = { ...prev };
  for (const k of ['extendTx', 'extendBytes', 'previousBuild', 'governance']) delete rest[k];
  const next = {
    ...rest,
    release: `v${pkg.version}`,
    protocol: STATE_VERSION,
    upgradeAuthority: g.authority?.toBase58() ?? null,
    elfBytes: elf.length,
    elfSha256: sha,
    deployTx: upgradeTx,
    deployedAt: last.ranAt,
    ...(extendTx ? { extendTx, extendBytes } : {}),
    previousBuild: { elfSha256: prev.elfSha256, elfBytes: prev.elfBytes, deployTx: prev.deployTx },
    governance: { ...prev.governance, lastUpgradeTx: upgradeTx, lastDeploySlot: g.lastDeploySlot.toString() },
  };
  writeFileSync(depPath, JSON.stringify(next, null, 2) + '\n');
  console.log(`wrote ${depPath}: ${prev.elfSha256.slice(0, 8)} -> ${sha.slice(0, 8)}, extend ${extendBytes} B`);
}

/** Fields of a Squads v4 `Multisig` account this hand-off depends on. */
function parseMultisig(d: Uint8Array) {
  const v = new DataView(d.buffer, d.byteOffset, d.byteLength);
  const configAuthority = new PublicKey(d.subarray(40, 72));
  const threshold = v.getUint16(72, true);
  const timeLock = v.getUint32(74, true);
  let o = 94; // after transaction_index and stale_transaction_index
  o += d[o] === 1 ? 33 : 1; // rent_collector: Option<Pubkey>
  o += 1; // bump
  const n = v.getUint32(o, true);
  o += 4;
  const members: PublicKey[] = [];
  for (let i = 0; i < n; i++, o += 33) members.push(new PublicKey(d.subarray(o, o + 32)));
  return { configAuthority, threshold, timeLock, members };
}

async function handoffToSquads() {
  const program = LIVE_PROGRAM;
  if (process.env.CONFIRM_SQUADS_HANDOFF !== program.toBase58()) throw new Error(`set CONFIRM_SQUADS_HANDOFF=${program.toBase58()}`);
  const squadsFile = process.env.SQUADS_SEEDS_FILE;
  if (!squadsFile) throw new Error('SQUADS_SEEDS_FILE is required (written by self-governance:devnet setup)');
  const sq = JSON.parse(readFileSync(squadsFile, 'utf8')) as { createKey: number[]; seeds: string[] };
  const createKey = Keypair.fromSecretKey(Uint8Array.from(sq.createKey)).publicKey;
  const multisig = squadsMultisigPda(createKey);
  const vault = squadsVaultPda(multisig, 0);
  const acc = await rpcRetry(() => conn.getAccountInfo(multisig, 'confirmed'));
  if (!acc || !acc.owner.equals(SQUADS_V4_PROGRAM_ID)) throw new Error(`multisig ${multisig.toBase58()} not found`);
  const m = parseMultisig(acc.data);
  const expected = sq.seeds.map((h) => PqWallet.fromMasterSeed(Uint8Array.from(Buffer.from(h, 'hex')), program).address.toBase58()).sort();
  const actual = m.members.map((k) => k.toBase58()).sort();
  if (m.threshold !== 2 || m.members.length !== 3) throw new Error(`multisig is ${m.threshold}-of-${m.members.length}, expected 2-of-3`);
  if (m.timeLock < 86_400) throw new Error(`time lock is ${m.timeLock} s, expected at least 86,400 s`);
  if (!m.configAuthority.equals(PublicKey.default)) throw new Error(`multisig has a config authority (${m.configAuthority.toBase58()}): it must be autonomous`);
  if (JSON.stringify(expected) !== JSON.stringify(actual)) throw new Error('multisig members are not the PQ wallets of SQUADS_SEEDS_FILE under this program');

  const seedsFile = process.env.SEEDS_FILE;
  if (!seedsFile) throw new Error('SEEDS_FILE is required (the stage-1 governance seed)');
  const doc = JSON.parse(readFileSync(seedsFile, 'utf8')) as { masterSeedHex: string; programId: string };
  if (doc.programId !== program.toBase58()) throw new Error(`${seedsFile} is not the governance seed of ${program.toBase58()}`);
  const wallet = PqWallet.fromMasterSeed(Uint8Array.from(Buffer.from(doc.masterSeedHex, 'hex')), program);
  const gov = new PqUpgradeAuthority(new PqWalletClient(conn, wallet, payer, { guardian: payer, cluster: 'devnet', tracker: fileTracker(seedsFile) }));
  const g = await fetchProgramGovernance(conn, program);
  if (!g.authority?.equals(wallet.address)) throw new Error(`upgrade authority is ${g.authority?.toBase58()}, not the stage-1 governance wallet`);
  record(
    `Stage 2: PQ + guardian SetAuthority(program -> Squads vault ${vault.toBase58()}, 2-of-3 PQ wallets, time lock ${m.timeLock} s)`,
    await gov.setAuthority(program, vault),
  );
  const after = await fetchProgramGovernance(conn, program);
  if (!after.authority?.equals(vault)) throw new Error('stage-2 hand-off not visible on chain');
  writeEvidence({
    stage2: { multisig: multisig.toBase58(), vault: vault.toBase58(), members: actual, threshold: 2, timeLockSeconds: m.timeLock, ranAt: new Date().toISOString(), evidence: [...evidence] },
  });
}

const cmd = process.argv[2];
const commands: Record<string, () => Promise<void>> = {
  rehearse,
  handoff,
  status,
  'record-deployment': recordDeployment,
  'rehearse-upgrade': rehearseUpgrade,
  upgrade,
  'handoff-to-squads': handoffToSquads,
};
(commands[cmd ?? ''] ?? (() => Promise.reject(new Error(`usage: ${Object.keys(commands).join(' | ')}`))))().catch(
  (e) => {
    console.error(e instanceof Error ? e.message : e);
    if (evidence.length) console.error(JSON.stringify(evidence, null, 2));
    process.exit(1);
  },
);

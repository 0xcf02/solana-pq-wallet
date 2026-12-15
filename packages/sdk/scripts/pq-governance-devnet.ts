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

const here = dirname(fileURLToPath(import.meta.url));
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
  const client = new PqWalletClient(conn, wallet, payer, { guardian: payer, cluster: 'devnet' });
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

const cmd = process.argv[2];
(cmd === 'rehearse' ? rehearse() : cmd === 'handoff' ? handoff() : cmd === 'status' ? status() : Promise.reject(new Error('usage: rehearse | handoff | status'))).catch(
  (e) => {
    console.error(e instanceof Error ? e.message : e);
    if (evidence.length) console.error(JSON.stringify(evidence, null, 2));
    process.exit(1);
  },
);

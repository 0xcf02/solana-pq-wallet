/**
 * Self-governance on Devnet (gap 4 / SR-06): move the Solana PQ Wallet
 * program's own loader-v3 upgrade authority from one Ed25519 key to a 2-of-3
 * Squads v4 multisig whose members are three PQ wallet PDAs, with a Squads
 * time lock. From then on an upgrade (or the final freeze) needs two PQ
 * signatures and the time lock; no Ed25519 key can change the program.
 *
 * NEVER run on mainnet. Every subcommand spends Devnet SOL and needs the
 * operator's explicit approval. `handoff` is irreversible for the Ed25519 key.
 *
 *   setup             create 3 PQ wallets (seeds -> SEEDS_FILE, mode 600) and the multisig
 *   handoff           SetAuthority(program -> Squads vault), signed by the current authority
 *                     while that is an Ed25519 key (requires CONFIRM_HANDOFF=<program id>).
 *                     Since the stage-1 hand-off (PQ + Guardian), use
 *                     `pq-governance:devnet handoff-to-squads` instead.
 *   propose-upgrade   write ELF_PATH to a buffer, give it to the vault, check its SHA-256,
 *                     wallet 1 proposes the upgrade and approves it; refused unless
 *                     docs/assurance/upgrade-rehearsal.json passed for live -> ELF_PATH
 *   propose-freeze    wallet 1 proposes SetAuthority(program -> none) and approves it
 *   propose-memo      wallet 1 proposes a harmless SPL Memo signed by the vault and approves it
 *   approve <index>   wallet 2 approves proposal <index>
 *   execute <index>   wallet 1 executes proposal <index> after the time lock
 *   try-execute <index>  wallet 1 executes proposal <index> with preflight off and expects the
 *                     time lock to refuse it on chain (recorded as a rejected attempt)
 *   mark-exposed <w> <leaf>  record leaf <leaf> of PQ wallet <w> as exposed (never signed again)
 *   setup-twin        a second multisig of the same three PQ wallets, 2-of-3, time lock 0, so the
 *                     full propose -> approve -> execute path is proven with these members today;
 *                     TWIN=1 points every other command at it
 *
 * Env: RPC_URL (default Devnet), PAYER_KEYPAIR (fees and rent),
 * UPGRADE_AUTHORITY_KEYPAIR (current authority, for `handoff`; default
 * PAYER_KEYPAIR), PROGRAM_ID (default the Devnet program), SEEDS_FILE,
 * TIME_LOCK_SECONDS (default 86,400), ELF_PATH. Evidence is appended to
 * docs/self-governance-evidence.json.
 */
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { Keypair, PublicKey, Transaction, TransactionInstruction } from '@solana/web3.js';
import { FileKeyValueStore } from './file-store.js';
import {
  checkUpgradeBuffer,
  createBufferAccountIx,
  createConnection,
  explorerTxUrl,
  fetchProgramGovernance,
  initializeBufferIx,
  inspectBuffer,
  MAX_SUPPORTED_TX_VERSION,
  PROGRAM_ID,
  PqWallet,
  PqWalletClient,
  programDataAddress,
  randomBytes,
  setAuthorityIx,
  sha256v,
  StorageLeafTracker,
  squadsMultisigCreateIx,
  squadsMultisigPda,
  squadsProgramConfigPda,
  squadsProposalApproveIx,
  squadsProposalCreateIx,
  squadsTransactionIndex,
  squadsTreasuryFromConfig,
  squadsVaultMessage,
  squadsVaultPda,
  squadsVaultTransactionCreateIx,
  squadsVaultTransactionExecuteIx,
  toHex,
  upgradeIx,
  writeBufferIx,
  type SendResult,
} from '../src/index.js';

const here = dirname(fileURLToPath(import.meta.url));
const evidencePath = resolve(here, '../../../docs/self-governance-evidence.json');
const rpc = process.env.RPC_URL ?? 'https://api.devnet.solana.com';
if (/mainnet/i.test(rpc)) throw new Error('refusing to run against mainnet');
const conn = createConnection(rpc);
const program = new PublicKey(process.env.PROGRAM_ID ?? PROGRAM_ID.toBase58());
const loadKey = (path: string) => Keypair.fromSecretKey(Uint8Array.from(JSON.parse(readFileSync(path, 'utf8')) as number[]));
const payer = loadKey(process.env.PAYER_KEYPAIR ?? `${process.env.HOME}/.config/solana/id.json`);
const seedsFile = process.env.SEEDS_FILE;
if (!seedsFile) throw new Error('SEEDS_FILE is required (where the three PQ master seeds are kept; never commit it)');

interface Seeds {
  createKey: number[];
  seeds: string[];
  /** Create key of the time-lock-0 twin multisig (setup-twin). */
  twinCreateKey?: number[];
}
const twin = process.env.TWIN === '1';
const MEMO_PROGRAM = new PublicKey('MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr');
function loadSeeds(): Seeds {
  return JSON.parse(readFileSync(seedsFile!, 'utf8')) as Seeds;
}

function evidence(step: string, res: Pick<SendResult, 'signature' | 'txBytes' | 'computeUnits'> & { format?: string }, extra: Record<string, unknown> = {}) {
  const doc = existsSync(evidencePath) ? (JSON.parse(readFileSync(evidencePath, 'utf8')) as { evidence: unknown[] }) : { evidence: [] };
  const label = twin ? 'Twin multisig (time lock 0)' : 'Governance multisig';
  const entry = { step: `${label}: ${step}`, signature: res.signature, explorer: explorerTxUrl(res.signature), ok: true, txBytes: res.txBytes, computeUnits: res.computeUnits, format: res.format, ...extra };
  doc.evidence.push(entry);
  writeFileSync(evidencePath, JSON.stringify({ cluster: 'devnet', program: program.toBase58(), ...doc }, null, 2) + '\n');
  console.log(`OK   ${step}\n     ${entry.explorer}`);
}

async function sendLegacy(ixs: TransactionInstruction[], signers: Keypair[]) {
  const { blockhash, lastValidBlockHeight } = await conn.getLatestBlockhash('confirmed');
  const tx = new Transaction({ feePayer: payer.publicKey, blockhash, lastValidBlockHeight }).add(...ixs);
  tx.sign(payer, ...signers);
  const raw = tx.serialize();
  const signature = await conn.sendRawTransaction(raw);
  await conn.confirmTransaction({ signature, blockhash, lastValidBlockHeight }, 'confirmed');
  return { signature, txBytes: raw.length, computeUnits: null };
}

function wallets() {
  const s = loadSeeds();
  const ws = s.seeds.map((hex) => PqWallet.fromMasterSeed(Uint8Array.from(Buffer.from(hex, 'hex')), program));
  if (twin && !s.twinCreateKey) throw new Error('no twin multisig: run setup-twin first');
  const createKey = Keypair.fromSecretKey(Uint8Array.from(twin ? s.twinCreateKey! : s.createKey));
  const multisig = squadsMultisigPda(createKey.publicKey);
  return { ws, createKey, multisig, vault: squadsVaultPda(multisig, 0) };
}

/**
 * Each PQ wallet signs its Squads calls with PQ-signed Execute in v1
 * transactions. Leaves are tracked in `${SEEDS_FILE}.leaves.json` across runs
 * (scripts/file-store.ts), never only in memory.
 */
const tracker = new StorageLeafTracker(new FileKeyValueStore(`${seedsFile}.leaves.json`));
const client = (w: PqWallet) => new PqWalletClient(conn, w, payer, { tracker, txFormat: 'v1', cluster: 'devnet' });

async function nextIndex(multisig: PublicKey): Promise<bigint> {
  const acc = await conn.getAccountInfo(multisig, 'confirmed');
  if (!acc) throw new Error('multisig not found: run setup first');
  return squadsTransactionIndex(acc.data) + 1n;
}

async function propose(label: string, ixs: TransactionInstruction[]) {
  const { ws, multisig, vault } = wallets();
  const index = await nextIndex(multisig);
  const { message } = squadsVaultMessage(vault, ixs);
  const a = client(ws[0]!);
  evidence(`${label}: PQ wallet 1 creates vault transaction ${index}`, await a.execute(squadsVaultTransactionCreateIx({ multisig, index, creator: ws[0]!.address, rentPayer: payer.publicKey, message })));
  evidence(`${label}: PQ wallet 1 creates proposal ${index}`, await a.execute(squadsProposalCreateIx({ multisig, index, creator: ws[0]!.address, rentPayer: payer.publicKey })));
  evidence(`${label}: PQ wallet 1 approves proposal ${index} (1 of 2)`, await a.execute(squadsProposalApproveIx({ multisig, index, member: ws[0]!.address })));
  writeFileSync(`${seedsFile}${twin ? '.twin' : ''}.proposal-${index}.json`, JSON.stringify({ index: index.toString(), ixs: ixs.map((ix) => ({ programId: ix.programId.toBase58(), keys: ix.keys.map((k) => ({ ...k, pubkey: k.pubkey.toBase58() })), data: toHex(ix.data) })) }, null, 2));
  console.log(`proposal ${index} needs a second approval: approve ${index}`);
}

async function main() {
  const [cmd, arg] = process.argv.slice(2);
  if (cmd === 'setup') {
    if (existsSync(seedsFile!)) throw new Error(`${seedsFile} exists: refusing to overwrite PQ seeds`);
    const createKey = Keypair.generate();
    const seeds = [0, 1, 2].map(() => Buffer.from(randomBytes(32)).toString('hex'));
    writeFileSync(seedsFile!, JSON.stringify({ createKey: [...createKey.secretKey], seeds }), { mode: 0o600 });
    const { ws, multisig, vault } = wallets();
    for (const [i, w] of ws.entries()) evidence(`Initialize PQ wallet ${i + 1} (${w.address.toBase58()})`, await client(w).initialize());
    const cfg = await conn.getAccountInfo(squadsProgramConfigPda(), 'confirmed');
    if (!cfg) throw new Error('Squads ProgramConfig not found on this cluster');
    const timeLock = Number(process.env.TIME_LOCK_SECONDS ?? 86_400);
    const ix = squadsMultisigCreateIx({
      treasury: squadsTreasuryFromConfig(cfg.data),
      createKey: createKey.publicKey,
      creator: payer.publicKey,
      members: ws.map((w) => w.address),
      threshold: 2,
      timeLockSeconds: timeLock,
    });
    evidence(`Create 2-of-3 Squads multisig of PQ wallets, time lock ${timeLock} s (vault ${vault.toBase58()})`, await sendLegacy([ix], [createKey]), { multisig: multisig.toBase58(), vault: vault.toBase58(), members: ws.map((w) => w.address.toBase58()), timeLockSeconds: timeLock });
    return;
  }
  if (cmd === 'mark-exposed') {
    // A leaf whose signature reached an RPC node (for example in a failed
    // preflight) must never be signed again: record it before anything else.
    const [, w, leafArg] = process.argv.slice(2);
    const wallet = wallets().ws[Number(w) - 1];
    const leaf = Number(leafArg);
    if (!wallet || !Number.isInteger(leaf) || leaf < 0 || leaf > 63) throw new Error('usage: mark-exposed <wallet 1-3> <leaf 0-63>');
    const st = await client(wallet).requireState();
    await tracker.markAttempted(wallet.state.toBase58(), st.epoch, leaf);
    console.log(`wallet ${w} (${wallet.address.toBase58()}): leaf ${leaf} of tree ${st.epoch} recorded as exposed; attempted now ${JSON.stringify(await tracker.attempted(wallet.state.toBase58(), st.epoch))}`);
    return;
  }
  if (cmd === 'setup-twin') {
    const s = loadSeeds();
    if (s.twinCreateKey) throw new Error('the twin multisig exists already');
    if (!twin) throw new Error('set TWIN=1 for setup-twin');
    const createKey = Keypair.generate();
    writeFileSync(seedsFile!, JSON.stringify({ ...s, twinCreateKey: [...createKey.secretKey] }), { mode: 0o600 });
    const back = loadSeeds();
    if (JSON.stringify(back.twinCreateKey) !== JSON.stringify([...createKey.secretKey]) || JSON.stringify(back.seeds) !== JSON.stringify(s.seeds)) {
      throw new Error('seeds file did not read back');
    }
    const { ws, multisig, vault } = wallets();
    const cfg = await conn.getAccountInfo(squadsProgramConfigPda(), 'confirmed');
    if (!cfg) throw new Error('Squads ProgramConfig not found on this cluster');
    const ix = squadsMultisigCreateIx({
      treasury: squadsTreasuryFromConfig(cfg.data),
      createKey: createKey.publicKey,
      creator: payer.publicKey,
      members: ws.map((w) => w.address),
      threshold: 2,
      timeLockSeconds: 0,
    });
    evidence(`Create the same 2-of-3 multisig of the same PQ wallets with time lock 0 (vault ${vault.toBase58()})`, await sendLegacy([ix], [createKey]), { multisig: multisig.toBase58(), vault: vault.toBase58(), timeLockSeconds: 0 });
    return;
  }
  if (cmd === 'propose-memo') {
    const { vault } = wallets();
    const memo = new TransactionInstruction({
      programId: MEMO_PROGRAM,
      keys: [{ pubkey: vault, isSigner: true, isWritable: false }],
      data: Buffer.from('Solana PQ Wallet: harmless test proposal executed by the Squads vault of PQ wallets'),
    });
    await propose('Harmless test (SPL Memo signed by the vault)', [memo]);
    return;
  }
  if (cmd === 'try-execute') {
    const index = BigInt(arg ?? NaN);
    const { ws, multisig, vault } = wallets();
    const saved = JSON.parse(readFileSync(`${seedsFile}${twin ? '.twin' : ''}.proposal-${index}.json`, 'utf8')) as { ixs: { programId: string; keys: { pubkey: string; isSigner: boolean; isWritable: boolean }[]; data: string }[] };
    const ixs = saved.ixs.map((i) => new TransactionInstruction({ programId: new PublicKey(i.programId), keys: i.keys.map((k) => ({ ...k, pubkey: new PublicKey(k.pubkey) })), data: Buffer.from(i.data, 'hex') }));
    const { remaining } = squadsVaultMessage(vault, ixs);
    const c = client(ws[0]!);
    const { state, leaf, expirySlot } = await c.nextAuth();
    const action = ws[0]!.execute({ epoch: state.epoch, leaf, expirySlot, instruction: squadsVaultTransactionExecuteIx({ multisig, index, member: ws[0]!.address, remaining }) });
    const tx = await c.buildTx([action.instruction]);
    const raw = tx.serialize();
    const signature = await conn.sendRawTransaction(raw, { skipPreflight: true });
    const landed = await c.confirmWithRebroadcast(signature, raw, tx.lastValidBlockHeight!).then(() => null, (e: unknown) => (e instanceof Error ? e.message : String(e)));
    if (landed === null) throw new Error(`proposal ${index} EXECUTED inside the time lock: ${signature}`);
    // Read the reason from the program logs, as tests/integration/tests/squads.rs does.
    let logs: string[] = [];
    for (let i = 0; i < 10 && logs.length === 0; i++) {
      const t = await conn.getTransaction(signature, { commitment: 'confirmed', maxSupportedTransactionVersion: MAX_SUPPORTED_TX_VERSION });
      logs = t?.meta?.logMessages ?? [];
      if (logs.length === 0) await new Promise((r) => setTimeout(r, 1500));
    }
    const reason = logs.find((l) => /Error Code: /.test(l)) ?? landed;
    if (!/TimeLockNotReleased/.test(reason)) throw new Error(`refused, but not by the time lock: ${reason}`);
    evidence(`Attack: execute approved proposal ${index} inside the time lock (expected TimeLockNotReleased)`, { signature, txBytes: raw.length, computeUnits: null }, { error: 'TimeLockNotReleased', note: 'expected failure', log: reason });
    return;
  }
  if (cmd === 'handoff') {
    if (process.env.CONFIRM_HANDOFF !== program.toBase58()) throw new Error(`set CONFIRM_HANDOFF=${program.toBase58()} to hand the upgrade authority to the Squads vault`);
    const authority = loadKey(process.env.UPGRADE_AUTHORITY_KEYPAIR ?? process.env.PAYER_KEYPAIR ?? `${process.env.HOME}/.config/solana/id.json`);
    const { vault } = wallets();
    const before = await fetchProgramGovernance(conn, program);
    if (!before.authority?.equals(authority.publicKey)) throw new Error(`upgrade authority is ${before.authority?.toBase58()}, not ${authority.publicKey.toBase58()}`);
    evidence(`SetAuthority: program upgrade authority ${authority.publicKey.toBase58()} -> Squads vault ${vault.toBase58()} (last Ed25519 act)`, await sendLegacy([setAuthorityIx(programDataAddress(program), authority.publicKey, vault)], [authority]));
    const after = await fetchProgramGovernance(conn, program);
    if (!after.authority?.equals(vault)) throw new Error('hand-off did not land');
    return;
  }
  if (cmd === 'propose-upgrade') {
    const elf = readFileSync(process.env.ELF_PATH ?? resolve(here, '../../../target/deploy/pq_wallet.so'));
    const { vault } = wallets();
    const buffer = Keypair.generate();
    const lamports = await conn.getMinimumBalanceForRentExemption(37 + elf.length);
    await sendLegacy([createBufferAccountIx(payer.publicKey, buffer.publicKey, elf.length, lamports), initializeBufferIx(buffer.publicKey, payer.publicKey)], [buffer]);
    for (let off = 0; off < elf.length; off += 950) await sendLegacy([writeBufferIx(buffer.publicKey, payer.publicKey, off, elf.subarray(off, off + 950))], []);
    await sendLegacy([setAuthorityIx(buffer.publicKey, payer.publicKey, vault)], []);
    const expected = toHex(sha256v(elf));
    // Item 13: the members sign through the program they govern, so a build
    // whose self-upgrade path is broken would freeze it. Require the LiteSVM
    // rehearsal (live ELF -> candidate -> candidate) for exactly this pair.
    const reh = JSON.parse(readFileSync(resolve(here, '../../../docs/assurance/upgrade-rehearsal.json'), 'utf8')) as Record<string, unknown>;
    const pd = await conn.getAccountInfo(programDataAddress(program), 'confirmed');
    const liveLen = Number(reh.fromElfBytes);
    const liveSha = pd ? toHex(sha256v(pd.data.subarray(45, 45 + liveLen))) : '';
    if (reh.passed !== true || reh.candidateElfSha256 !== expected || reh.fromElfSha256 !== liveSha) {
      throw new Error(`no passing upgrade rehearsal of ${liveSha.slice(0, 8)} -> ${expected.slice(0, 8)} (docs/assurance/upgrade-rehearsal.json)`);
    }
    const b = checkUpgradeBuffer(await inspectBuffer(conn, buffer.publicKey, 'confirmed'), vault, expected);
    console.log(`buffer ${buffer.publicKey.toBase58()} holds SHA-256 ${b.sha256}, authority = vault`);
    await propose(`Upgrade to ${expected.slice(0, 16)}`, [upgradeIx(program, buffer.publicKey, payer.publicKey, vault)]);
    return;
  }
  if (cmd === 'propose-freeze') {
    const { vault } = wallets();
    await propose('Freeze the program (SetAuthority -> none)', [setAuthorityIx(programDataAddress(program), vault, null)]);
    return;
  }
  if (cmd === 'approve' || cmd === 'execute') {
    const index = BigInt(arg ?? NaN);
    const { ws, multisig } = wallets();
    if (cmd === 'approve') {
      evidence(`PQ wallet 2 approves proposal ${index} (2 of 2)`, await client(ws[1]!).execute(squadsProposalApproveIx({ multisig, index, member: ws[1]!.address })));
      return;
    }
    const saved = JSON.parse(readFileSync(`${seedsFile}${twin ? '.twin' : ''}.proposal-${index}.json`, 'utf8')) as { ixs: { programId: string; keys: { pubkey: string; isSigner: boolean; isWritable: boolean }[]; data: string }[] };
    const ixs = saved.ixs.map((i) => new TransactionInstruction({ programId: new PublicKey(i.programId), keys: i.keys.map((k) => ({ ...k, pubkey: new PublicKey(k.pubkey) })), data: Buffer.from(i.data, 'hex') }));
    const { remaining } = squadsVaultMessage(wallets().vault, ixs);
    evidence(`PQ wallet 1 executes proposal ${index} after the time lock`, await client(ws[0]!).execute(squadsVaultTransactionExecuteIx({ multisig, index, member: ws[0]!.address, remaining })));
    console.log(JSON.stringify(await fetchProgramGovernance(conn, program), (_k, v) => (v instanceof PublicKey ? v.toBase58() : typeof v === 'bigint' ? v.toString() : v), 2));
    return;
  }
  throw new Error('usage: setup | setup-twin | handoff | propose-upgrade | propose-freeze | propose-memo | approve <index> | execute <index> | try-execute <index>');
}

main().catch((e) => {
  console.error(e instanceof Error ? e.message : e);
  process.exit(1);
});

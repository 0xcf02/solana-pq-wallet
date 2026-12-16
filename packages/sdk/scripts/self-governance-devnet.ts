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
 *   approve <index>   wallet 2 approves proposal <index>
 *   execute <index>   wallet 1 executes proposal <index> after the time lock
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
import { Keypair, PublicKey, Transaction, type TransactionInstruction } from '@solana/web3.js';
import {
  checkUpgradeBuffer,
  createBufferAccountIx,
  createConnection,
  explorerTxUrl,
  fetchProgramGovernance,
  initializeBufferIx,
  inspectBuffer,
  MemoryLeafTracker,
  PROGRAM_ID,
  PqWallet,
  PqWalletClient,
  programDataAddress,
  randomBytes,
  setAuthorityIx,
  sha256v,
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
}
function loadSeeds(): Seeds {
  return JSON.parse(readFileSync(seedsFile!, 'utf8')) as Seeds;
}

function evidence(step: string, res: Pick<SendResult, 'signature' | 'txBytes' | 'computeUnits'> & { format?: string }, extra: Record<string, unknown> = {}) {
  const doc = existsSync(evidencePath) ? (JSON.parse(readFileSync(evidencePath, 'utf8')) as { evidence: unknown[] }) : { evidence: [] };
  const entry = { step, signature: res.signature, explorer: explorerTxUrl(res.signature), txBytes: res.txBytes, computeUnits: res.computeUnits, format: res.format, ...extra };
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
  const createKey = Keypair.fromSecretKey(Uint8Array.from(s.createKey));
  const multisig = squadsMultisigPda(createKey.publicKey);
  return { ws, createKey, multisig, vault: squadsVaultPda(multisig, 0) };
}

/** Each PQ wallet signs its Squads calls with PQ-signed Execute in v1 transactions. */
const client = (w: PqWallet) => new PqWalletClient(conn, w, payer, { tracker: new MemoryLeafTracker(), txFormat: 'v1', cluster: 'devnet' });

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
  writeFileSync(`${seedsFile}.proposal-${index}.json`, JSON.stringify({ index: index.toString(), ixs: ixs.map((ix) => ({ programId: ix.programId.toBase58(), keys: ix.keys.map((k) => ({ ...k, pubkey: k.pubkey.toBase58() })), data: toHex(ix.data) })) }, null, 2));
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
    const saved = JSON.parse(readFileSync(`${seedsFile}.proposal-${index}.json`, 'utf8')) as { ixs: { programId: string; keys: { pubkey: string; isSigner: boolean; isWritable: boolean }[]; data: string }[] };
    const { TransactionInstruction: Ix } = await import('@solana/web3.js');
    const ixs = saved.ixs.map((i) => new Ix({ programId: new PublicKey(i.programId), keys: i.keys.map((k) => ({ ...k, pubkey: new PublicKey(k.pubkey) })), data: Buffer.from(i.data, 'hex') }));
    const { remaining } = squadsVaultMessage(wallets().vault, ixs);
    evidence(`PQ wallet 1 executes proposal ${index} after the time lock`, await client(ws[0]!).execute(squadsVaultTransactionExecuteIx({ multisig, index, member: ws[0]!.address, remaining })));
    console.log(JSON.stringify(await fetchProgramGovernance(conn, program), (_k, v) => (v instanceof PublicKey ? v.toBase58() : v), 2));
    return;
  }
  throw new Error('usage: setup | handoff | propose-upgrade | propose-freeze | approve <index> | execute <index>');
}

main().catch((e) => {
  console.error(e instanceof Error ? e.message : e);
  process.exit(1);
});

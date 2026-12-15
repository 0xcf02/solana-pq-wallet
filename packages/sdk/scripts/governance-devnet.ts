// SPDX-License-Identifier: BUSL-1.1
// Copyright (c) 2026 0xcf02. Licensed under the Business Source License 1.1
// (see LICENSE-BSL at the repository root). Change Date: 2030-12-16.
// Change License: Apache-2.0.
/**
 * Live Devnet demonstration of post-quantum program governance:
 *
 *   institution Ed25519 key deploys governed-demo v1 -> PQ wallet created ->
 *   upgrade authority handed to the PQ wallet PDA -> hybrid mode enabled
 *   (institution key = guardian = fee payer) -> v2 staged in a buffer owned
 *   by the PQ wallet -> the old Ed25519 authority tries to upgrade (must
 *   fail) -> a PQ signature without the guardian tries (must fail:
 *   GuardianSignatureMissing) -> hybrid PQ-signed upgrade -> the program now
 *   logs v2 -> PQ-signed hand-off of the authority to a second PQ wallet.
 *
 * Env: RPC_URL, PAYER_KEYPAIR (funds the run), GOVERNED_V1_SO, GOVERNED_V2_SO.
 * Writes docs/governance-evidence.json.
 */
import { readFileSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  Keypair,
  LAMPORTS_PER_SOL,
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
  createBufferAccountIx,
  deployWithMaxDataLenIx,
  fetchProgramGovernance,
  initializeBufferIx,
  PROGRAM_ACCOUNT_BYTES,
  PqUpgradeAuthority,
  programDataAddress,
  setAuthorityIx,
  upgradeIx,
  writeBufferIx,
  LOADER_V3_ID,
  WRITE_CHUNK_BYTES,
} from '../src/governance.js';

const here = dirname(fileURLToPath(import.meta.url));
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

interface Evidence {
  step: string;
  signature: string;
  explorer: string;
  ok: boolean;
  txBytes?: number;
  computeUnits?: number | null;
  error?: string;
  note?: string;
  logs?: string[];
}

async function main() {
  const rpc = process.env.RPC_URL ?? 'https://api.devnet.solana.com';
  const conn = createConnection(rpc);
  const funder = Keypair.fromSecretKey(
    Uint8Array.from(JSON.parse(readFileSync(process.env.PAYER_KEYPAIR ?? '', 'utf8')) as number[]),
  );
  const v1 = readFileSync(resolve(process.env.GOVERNED_V1_SO ?? resolve(here, '../../../target/deploy/governed_demo_v1.so')));
  const v2 = readFileSync(resolve(process.env.GOVERNED_V2_SO ?? resolve(here, '../../../target/deploy/governed_demo_v2.so')));

  const evidence: Evidence[] = [];
  const log = (e: Evidence) => {
    evidence.push(e);
    const m = e.txBytes ? ` | ${e.txBytes} B | ${e.computeUnits ?? '?'} CU` : '';
    console.log(`${e.ok ? 'OK  ' : 'FAIL'} ${e.step}${m}${e.error ? ` | ${e.error}` : ''}\n     ${e.explorer}`);
    if (!e.ok) throw new Error(`step failed: ${e.step}`);
  };
  const record = (step: string, r: SendResult, logs?: string[]) =>
    log({ step, signature: r.signature, explorer: r.explorerUrl, ok: true, txBytes: r.txBytes, computeUnits: r.computeUnits, logs });

  // The institution's hot Ed25519 key: deployer, then fee payer and guardian.
  const institution = Keypair.generate();
  const funderClient = new PqWalletClient(conn, PqWallet.fromMasterSeed(new Uint8Array(32)), funder);
  const fund = await funderClient.send([
    SystemProgram.transfer({ fromPubkey: funder.publicKey, toPubkey: institution.publicKey, lamports: 0.35 * LAMPORTS_PER_SOL }),
  ]);
  log({ step: 'Fund the institution Ed25519 key (deployer, later fee payer + guardian)', signature: fund.signature, explorer: fund.explorerUrl, ok: true });

  // A plain client for Ed25519-only setup transactions (no PQ action).
  const plain = new PqWalletClient(conn, PqWallet.fromMasterSeed(new Uint8Array(32)), institution);
  const sendPlain = async (ixs: TransactionInstruction[], signers: Signer[] = []) => {
    for (let attempt = 0; ; attempt++) {
      try {
        return await plain.send(ixs, signers);
      } catch (e) {
        if (attempt >= 5 || !/429|expired|blockhash/i.test(String(e))) throw e;
        await sleep(2_000 * (attempt + 1));
      }
    }
  };

  const writeBuffer = async (elf: Uint8Array, label: string): Promise<PublicKey> => {
    const buf = Keypair.generate();
    const rent = await conn.getMinimumBalanceForRentExemption(BUFFER_METADATA_BYTES + elf.length);
    const r = await sendPlain(
      [createBufferAccountIx(institution.publicKey, buf.publicKey, elf.length, rent), initializeBufferIx(buf.publicKey, institution.publicKey)],
      [buf],
    );
    console.log(`buffer ${label} ${buf.publicKey.toBase58()} (${r.signature})`);
    for (let o = 0; o < elf.length; o += WRITE_CHUNK_BYTES) {
      await sendPlain([writeBufferIx(buf.publicKey, institution.publicKey, o, elf.subarray(o, o + WRITE_CHUNK_BYTES))]);
    }
    return buf.publicKey;
  };

  // 1. Deploy governed-demo v1 with the Ed25519 key as upgrade authority.
  const programKp = Keypair.generate();
  const program = programKp.publicKey;
  const programData = programDataAddress(program);
  const buf1 = await writeBuffer(v1, 'v1');
  const deploy = await sendPlain(
    [
      SystemProgram.createAccount({
        fromPubkey: institution.publicKey,
        newAccountPubkey: program,
        lamports: await conn.getMinimumBalanceForRentExemption(PROGRAM_ACCOUNT_BYTES),
        space: PROGRAM_ACCOUNT_BYTES,
        programId: LOADER_V3_ID,
      }),
      deployWithMaxDataLenIx({ payer: institution.publicKey, program, buffer: buf1, authority: institution.publicKey, maxDataLen: v1.length * 2 }),
    ],
    [programKp],
  );
  record('Deploy governed-demo v1 (upgrade authority: institution Ed25519 key)', deploy);
  await sleep(2_000);

  const callProgram = async (label: string, expect: string) => {
    const ix = new TransactionInstruction({ programId: program, keys: [], data: Buffer.alloc(0) });
    const r = await sendPlain([ix]);
    const tx = await conn.getTransaction(r.signature, { commitment: 'confirmed', maxSupportedTransactionVersion: 0 });
    const logs = (tx?.meta?.logMessages ?? []).filter((l) => l.includes('governed-demo'));
    if (!logs.some((l) => l.includes(expect))) throw new Error(`expected "${expect}" in logs: ${JSON.stringify(tx?.meta?.logMessages)}`);
    record(label, r, logs);
  };
  await callProgram('Invoke governed-demo: logs v1', 'governed-demo v1');

  // 2. The PQ governance wallet (fees and guardian: the institution key).
  const wallet = PqWallet.fromMasterSeed(randomBytes(32));
  const client = new PqWalletClient(conn, wallet, institution, { guardian: institution });
  console.log(`governance wallet ${wallet.address.toBase58()} (state ${wallet.state.toBase58()})`);
  record('Initialize the PQ governance wallet', await client.initialize());

  // 3. Hand the upgrade authority to the PQ wallet PDA (last Ed25519 act).
  record(
    'SetAuthority: upgrade authority -> PQ wallet PDA (signed by the Ed25519 deployer)',
    await sendPlain([setAuthorityIx(programData, institution.publicKey, wallet.address)]),
  );

  // 4. Hybrid mode: the institution key must now co-sign every PQ action.
  record('SetGuardian: hybrid mode ON, guardian = institution key = fee payer', await client.setGuardian(institution));

  // 5. Stage v2 in a buffer owned by the PQ wallet.
  const buf2 = await writeBuffer(v2, 'v2');
  record('Stage v2 buffer; buffer authority -> PQ wallet PDA', await sendPlain([setAuthorityIx(buf2, institution.publicKey, wallet.address)]));

  const expectFailure = async (step: string, ixs: TransactionInstruction[], expect: RegExp) => {
    const tx = await plain.buildTx(ixs);
    const raw = tx.serialize();
    const sig = await conn.sendRawTransaction(raw, { skipPreflight: true });
    let failure: unknown = null;
    try {
      await plain.confirmWithRebroadcast(sig, raw, tx.lastValidBlockHeight!);
    } catch (e) {
      failure = e;
    }
    await sleep(1_500);
    const landed = await conn.getTransaction(sig, { commitment: 'confirmed', maxSupportedTransactionVersion: 0 });
    const text = `${failure instanceof Error ? failure.message : 'landed without error'}\n${(landed?.meta?.logMessages ?? []).join('\n')}`;
    const decoded = decodeProgramError(text);
    const error = decoded ? `${decoded.name} (0x${decoded.code.toString(16)})` : (/incorrect authority|IncorrectAuthority/i.exec(text)?.[0] ?? text.split('\n')[0]!);
    log({
      step,
      signature: sig,
      explorer: explorerTxUrl(sig),
      ok: failure !== null && expect.test(text),
      txBytes: raw.length,
      computeUnits: landed?.meta?.computeUnitsConsumed ?? null,
      error,
      note: 'expected failure',
    });
  };

  // 6. Attacks that must fail on chain.
  await expectFailure(
    'Attack: the former Ed25519 authority tries to upgrade (expected: incorrect authority)',
    [upgradeIx(program, buf2, institution.publicKey, institution.publicKey)],
    /incorrect authority|IncorrectAuthority|0x/i,
  );
  {
    const { state, leaf, expirySlot } = await client.nextAuth();
    // Valid PQ signature, guardian deliberately left out.
    const action = wallet.execute({ epoch: state.epoch, leaf, expirySlot, instruction: upgradeIx(program, buf2, wallet.address, wallet.address) });
    await client.tracker.markAttempted(wallet.state.toBase58(), state.epoch, leaf);
    await expectFailure(
      'Attack: valid PQ signature without the guardian (expected GuardianSignatureMissing)',
      [action.instruction],
      /custom program error: 0xe|"Custom":14/,
    );
  }

  // 7. Hybrid PQ-signed upgrade.
  const gov = new PqUpgradeAuthority(client);
  // The buffer's rent is refunded to the PQ treasury itself. (Were the
  // guardian listed as spill, its fee-payer signature would count as the
  // co-signature, which is the intended semantics.)
  // The buffer is checked before anything is signed: its authority must be
  // the PQ wallet and its SHA-256 must be the audited v2 ELF's.
  const upgrade = await gov.upgrade(program, buf2, wallet.address, { expectedSha256: toHex(sha256v(v2)) });
  console.log(`buffer SHA-256 ${upgrade.bufferSha256} (${upgrade.bufferElfBytes} bytes)`);
  record('PQ-signed upgrade v1 -> v2 (Execute(loader-v3 Upgrade), hybrid: XMSS + guardian)', upgrade);
  await sleep(2_000);
  await callProgram('Invoke governed-demo: logs v2', 'governed-demo v2');

  // 8. PQ -> PQ hand-off of the upgrade authority.
  const successor = PqWallet.fromMasterSeed(randomBytes(32));
  record('Initialize successor PQ wallet', await new PqWalletClient(conn, successor, institution).initialize());
  record('PQ-signed SetAuthority: upgrade authority -> successor PQ wallet PDA (hybrid)', await gov.setAuthority(program, successor.address));

  const final = await fetchProgramGovernance(conn, program);
  if (!final.authority?.equals(successor.address)) throw new Error('authority hand-off not visible on chain');
  console.log(`final upgrade authority ${final.authority.toBase58()} (successor PQ wallet)`);

  const summary = {
    cluster: 'devnet',
    pqWalletProgram: wallet.programId.toBase58(),
    program: program.toBase58(),
    programData: programData.toBase58(),
    programExplorer: explorerAddressUrl(program.toBase58()),
    institutionKey: institution.publicKey.toBase58(),
    governanceWallet: wallet.address.toBase58(),
    authorityWallet: successor.address.toBase58(),
    upgradeTx: upgrade.signature,
    finalAuthority: final.authority.toBase58(),
    lastDeploySlot: final.lastDeploySlot.toString(),
    ranAt: new Date().toISOString(),
    evidence,
  };
  writeFileSync(resolve(here, '../../../docs/governance-evidence.json'), JSON.stringify(summary, null, 2) + '\n');
  console.log('wrote docs/governance-evidence.json');
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});

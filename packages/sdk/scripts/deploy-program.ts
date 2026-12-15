/**
 * Deterministic deploy / upgrade of the SBPFv3 program through the
 * upgradeable BPF loader (loader-v3), written against @solana/web3.js so it
 * does not depend on the local Solana CLI's ELF parser (CLI 3.x cannot parse
 * SBPFv3 headers, while Devnet on Agave 4.5 only accepts SBPFv3 deployments).
 *
 * Env:
 *   RPC_URL          default https://api.devnet.solana.com
 *   PAYER_KEYPAIR    JSON keypair paying for the deploy (upgrade authority)
 *   PROGRAM_KEYPAIR  JSON keypair of the program id (first deploy only)
 *   PROGRAM_SO       default ../../target/deploy/pq_wallet.so
 *
 * Usage: npm run deploy:devnet -w packages/sdk
 */
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  ComputeBudgetProgram,
  Connection,
  Keypair,
  PublicKey,
  SystemProgram,
  SYSVAR_CLOCK_PUBKEY,
  SYSVAR_RENT_PUBKEY,
  Transaction,
  TransactionInstruction,
  sendAndConfirmTransaction,
} from '@solana/web3.js';
import { Buffer } from 'buffer';
import { createConnection } from '../src/connection.js';

const here = dirname(fileURLToPath(import.meta.url));
const LOADER = new PublicKey('BPFLoaderUpgradeab1e11111111111111111111111');
const BUFFER_META = 37;
const PROGRAM_LEN = 36;
const PROGRAMDATA_META = 45;
const CHUNK = 950;

const rpc = process.env.RPC_URL ?? 'https://api.devnet.solana.com';
const conn = createConnection(rpc);
const loadKp = (p: string) => Keypair.fromSecretKey(Uint8Array.from(JSON.parse(readFileSync(p, 'utf8')) as number[]));

function u32(n: number) {
  const b = Buffer.alloc(4);
  b.writeUInt32LE(n);
  return b;
}
function u64(n: number) {
  const b = Buffer.alloc(8);
  b.writeBigUInt64LE(BigInt(n));
  return b;
}
const priority = () => ComputeBudgetProgram.setComputeUnitPrice({ microLamports: 10_000 });

async function main() {
  const payer = loadKp(process.env.PAYER_KEYPAIR ?? '');
  const soPath = resolve(process.env.PROGRAM_SO ?? resolve(here, '../../../target/deploy/pq_wallet.so'));
  const elf = readFileSync(soPath);
  const sha = createHash('sha256').update(elf).digest('hex');
  const programKp = process.env.PROGRAM_KEYPAIR ? loadKp(process.env.PROGRAM_KEYPAIR) : null;
  const programId = programKp?.publicKey ?? new PublicKey(process.env.PROGRAM_ID ?? '');
  const [programData] = PublicKey.findProgramAddressSync([programId.toBytes()], LOADER);
  console.log(`program ${programId.toBase58()}\nelf     ${soPath} (${elf.length} bytes, sha256 ${sha})\npayer   ${payer.publicKey.toBase58()}`);

  // 1. Buffer account (keypair saved so an interrupted deploy can resume).
  const bufferPath = resolve(process.env.BUFFER_KEYPAIR ?? resolve(here, '../../../target/deploy/buffer-keypair.json'));
  let buffer: Keypair;
  let resume = false;
  try {
    buffer = loadKp(bufferPath);
    resume = (await conn.getAccountInfo(buffer.publicKey)) !== null;
  } catch {
    buffer = Keypair.generate();
  }
  if (!resume) {
    buffer = Keypair.generate();
    mkdirSync(dirname(bufferPath), { recursive: true });
    writeFileSync(bufferPath, JSON.stringify(Array.from(buffer.secretKey)));
  }
  const bufLen = BUFFER_META + elf.length;
  const initTx = new Transaction().add(
    priority(),
    SystemProgram.createAccount({
      fromPubkey: payer.publicKey,
      newAccountPubkey: buffer.publicKey,
      lamports: await conn.getMinimumBalanceForRentExemption(bufLen),
      space: bufLen,
      programId: LOADER,
    }),
    new TransactionInstruction({
      programId: LOADER,
      keys: [
        { pubkey: buffer.publicKey, isSigner: false, isWritable: true },
        { pubkey: payer.publicKey, isSigner: false, isWritable: false },
      ],
      data: u32(0),
    }),
  );
  if (!resume) {
    const initSig = await sendAndConfirmTransaction(conn, initTx, [payer, buffer]);
    console.log(`buffer  ${buffer.publicKey.toBase58()} (${initSig})`);
  } else {
    console.log(`buffer  ${buffer.publicKey.toBase58()} (resumed)`);
  }

  // 2. Write chunks, a few in parallel, with retries. On resume, chunks that
  // already hold the right bytes are skipped.
  const existingBuf = resume ? (await conn.getAccountInfo(buffer.publicKey))?.data : undefined;
  const offsets: number[] = [];
  for (let o = 0; o < elf.length; o += CHUNK) {
    const want = elf.subarray(o, o + CHUNK);
    const have = existingBuf?.subarray(BUFFER_META + o, BUFFER_META + o + want.length);
    if (have && Buffer.compare(Buffer.from(have), want) === 0) continue;
    offsets.push(o);
  }
  if (resume) console.log(`resume: ${offsets.length} chunk(s) left to write`);
  const writeChunk = async (offset: number) => {
    const bytes = elf.subarray(offset, offset + CHUNK);
    const data = Buffer.concat([u32(1), u32(offset), u64(bytes.length), bytes]);
    for (let attempt = 0; ; attempt++) {
      try {
        const tx = new Transaction().add(
          priority(),
          new TransactionInstruction({
            programId: LOADER,
            keys: [
              { pubkey: buffer.publicKey, isSigner: false, isWritable: true },
              { pubkey: payer.publicKey, isSigner: true, isWritable: false },
            ],
            data,
          }),
        );
        await sendAndConfirmTransaction(conn, tx, [payer]);
        return;
      } catch (e) {
        if (attempt >= 12) throw e;
        await new Promise((r) => setTimeout(r, 2000 * (attempt + 1)));
      }
    }
  };
  // Public RPCs rate-limit aggressively: keep concurrency low.
  const PAR = Number(process.env.WRITE_CONCURRENCY ?? 2);
  for (let i = 0; i < offsets.length; i += PAR) {
    await Promise.all(offsets.slice(i, i + PAR).map(writeChunk));
    process.stdout.write(`\rwrote   ${Math.min(i + PAR, offsets.length)}/${offsets.length} chunks`);
  }
  process.stdout.write('\n');

  // 3. Deploy (first time) or upgrade (program already exists).
  const existing = await conn.getAccountInfo(programId);
  let sig: string;
  if (!existing) {
    if (!programKp) throw new Error('PROGRAM_KEYPAIR is required for the first deployment');
    const maxDataLen = elf.length * 2;
    const tx = new Transaction().add(
      priority(),
      ComputeBudgetProgram.setComputeUnitLimit({ units: 1_400_000 }),
      SystemProgram.createAccount({
        fromPubkey: payer.publicKey,
        newAccountPubkey: programId,
        lamports: await conn.getMinimumBalanceForRentExemption(PROGRAM_LEN),
        space: PROGRAM_LEN,
        programId: LOADER,
      }),
      new TransactionInstruction({
        programId: LOADER,
        keys: [
          { pubkey: payer.publicKey, isSigner: true, isWritable: true },
          { pubkey: programData, isSigner: false, isWritable: true },
          { pubkey: programId, isSigner: false, isWritable: true },
          { pubkey: buffer.publicKey, isSigner: false, isWritable: true },
          { pubkey: SYSVAR_RENT_PUBKEY, isSigner: false, isWritable: false },
          { pubkey: SYSVAR_CLOCK_PUBKEY, isSigner: false, isWritable: false },
          { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
          { pubkey: payer.publicKey, isSigner: true, isWritable: false },
        ],
        data: Buffer.concat([u32(2), u64(maxDataLen)]),
      }),
    );
    sig = await sendAndConfirmTransaction(conn, tx, [payer, programKp]);
    console.log(`deployed ${programId.toBase58()} (max data len ${maxDataLen})\ntx       ${sig}`);
  } else {
    // A larger ELF needs a larger ProgramData account first (loader-v3
    // ExtendProgram, tag 6; SIMD-0431 asks for at least 10,240 bytes).
    const pd = await conn.getAccountInfo(programData);
    const need = PROGRAMDATA_META + elf.length - (pd?.data.length ?? 0);
    if (need > 0) {
      const additional = Math.max(need, 10_240);
      const ext = new Transaction().add(
        priority(),
        new TransactionInstruction({
          programId: LOADER,
          keys: [
            { pubkey: programData, isSigner: false, isWritable: true },
            { pubkey: programId, isSigner: false, isWritable: true },
            { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
            { pubkey: payer.publicKey, isSigner: true, isWritable: true },
          ],
          data: Buffer.concat([u32(6), u32(additional)]),
        }),
      );
      const extSig = await sendAndConfirmTransaction(conn, ext, [payer]);
      console.log(`extended ProgramData by ${additional} bytes
tx       ${extSig}`);
    }
    const tx = new Transaction().add(
      priority(),
      ComputeBudgetProgram.setComputeUnitLimit({ units: 1_400_000 }),
      new TransactionInstruction({
        programId: LOADER,
        keys: [
          { pubkey: programData, isSigner: false, isWritable: true },
          { pubkey: programId, isSigner: false, isWritable: true },
          { pubkey: buffer.publicKey, isSigner: false, isWritable: true },
          { pubkey: payer.publicKey, isSigner: false, isWritable: true },
          { pubkey: SYSVAR_RENT_PUBKEY, isSigner: false, isWritable: false },
          { pubkey: SYSVAR_CLOCK_PUBKEY, isSigner: false, isWritable: false },
          { pubkey: payer.publicKey, isSigner: true, isWritable: false },
        ],
        data: u32(3),
      }),
    );
    sig = await sendAndConfirmTransaction(conn, tx, [payer]);
    console.log(`upgraded ${programId.toBase58()}\ntx       ${sig}`);
  }

  const out = resolve(here, '../../../docs/deployment.json');
  mkdirSync(dirname(out), { recursive: true });
  writeFileSync(
    out,
    JSON.stringify(
      {
        cluster: 'devnet',
        programId: programId.toBase58(),
        programData: programData.toBase58(),
        upgradeAuthority: payer.publicKey.toBase58(),
        elfBytes: elf.length,
        elfSha256: sha,
        sbpfVersion: 'v3',
        deployTx: sig,
        deployedAt: new Date().toISOString(),
      },
      null,
      2,
    ) + '\n',
  );
  console.log(`wrote ${out}`);
}

// Public RPCs answer bursts with HTTP 429; a confirmation poller of
// sendAndConfirmTransaction can reject outside the retry loop. Log it instead
// of crashing: the write loop retries and the resume logic skips done chunks.
process.on('unhandledRejection', (e) => console.warn(`\nwarning: ${(e as Error)?.message ?? e}`));

main().catch((e) => {
  console.error(e);
  process.exit(1);
});

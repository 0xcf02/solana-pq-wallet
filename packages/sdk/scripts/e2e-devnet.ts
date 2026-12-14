/**
 * End-to-end Devnet run that produces verifiable transaction evidence:
 *
 *   gas burner -> initialize -> fund SOL + SPL -> 3 PQ SOL transfers ->
 *   on-chain replay attempt (must fail: LeafAlreadySpent) -> tampered intent
 *   (must fail: InvalidSignature) -> PQ SPL transfer -> arbitrary CPI (SPL Memo
 *   signed by the wallet PDA) -> rotate_root -> spend from the new tree.
 *
 * Env: RPC_URL, PAYER_KEYPAIR (funds the burner; any Devnet keypair).
 * Writes docs/devnet-evidence.json and docs/DEVNET.md.
 */
import { readFileSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  Connection,
  Keypair,
  LAMPORTS_PER_SOL,
  PublicKey,
  sendAndConfirmTransaction,
  SystemProgram,
  Transaction,
  TransactionInstruction,
} from '@solana/web3.js';
import {
  createAssociatedTokenAccountIdempotentInstruction,
  createInitializeMint2Instruction,
  createMintToInstruction,
  getMinimumBalanceForRentExemptMint,
  MINT_SIZE,
  TOKEN_PROGRAM_ID,
} from '@solana/spl-token';
import { Buffer } from 'buffer';
import {
  bitmaskString,
  createConnection,
  decodeProgramError,
  explorerAddressUrl,
  explorerTxUrl,
  PqWallet,
  PqWalletClient,
  randomBytes,
  remainingLeaves,
  SIG_BYTES,
  AUTH_PATH_BYTES,
  toHex,
  type SendResult,
} from '../src/index.js';

const here = dirname(fileURLToPath(import.meta.url));
const MEMO_PROGRAM = new PublicKey('MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr');

interface Evidence {
  step: string;
  signature: string;
  explorer: string;
  ok: boolean;
  txBytes?: number;
  computeUnits?: number | null;
  leaf?: number;
  epoch?: number;
  error?: string;
  note?: string;
}

async function main() {
  const rpc = process.env.RPC_URL ?? 'https://api.devnet.solana.com';
  const conn = createConnection(rpc);
  const funder = Keypair.fromSecretKey(
    Uint8Array.from(JSON.parse(readFileSync(process.env.PAYER_KEYPAIR ?? '', 'utf8')) as number[]),
  );
  const evidence: Evidence[] = [];
  const log = (e: Evidence) => {
    evidence.push(e);
    const metrics = e.txBytes ? ` | ${e.txBytes} B | ${e.computeUnits ?? '?'} CU` : '';
    console.log(`${e.ok ? 'OK  ' : 'FAIL'} ${e.step}${metrics}${e.error ? ` | ${e.error}` : ''}\n     ${e.explorer}`);
  };
  const record = (step: string, r: SendResult, note?: string) =>
    log({
      step,
      signature: r.signature,
      explorer: r.explorerUrl,
      ok: true,
      txBytes: r.txBytes,
      computeUnits: r.computeUnits,
      leaf: r.action?.leaf,
      epoch: r.action?.epoch,
      note,
    });

  // Ed25519 gas burner: pays fees, has zero authority over the PQ wallet.
  const burner = Keypair.generate();
  const funderClient = new PqWalletClient(conn, PqWallet.fromMasterSeed(new Uint8Array(32)), funder);
  const fundSig = (
    await funderClient.send([
      SystemProgram.transfer({ fromPubkey: funder.publicKey, toPubkey: burner.publicKey, lamports: 0.3 * LAMPORTS_PER_SOL }),
    ])
  ).signature;
  log({ step: 'Fund ephemeral Ed25519 gas burner (fees only)', signature: fundSig, explorer: explorerTxUrl(fundSig), ok: true });

  const masterSeed = randomBytes(32);
  const t0 = performance.now();
  const wallet = PqWallet.fromMasterSeed(masterSeed);
  const keygenMs = Math.round(performance.now() - t0);
  const client = new PqWalletClient(conn, wallet, burner);
  console.log(`wallet  ${wallet.address.toBase58()}\nstate   ${wallet.state.toBase58()}\nkeygen  ${keygenMs} ms (64 leaves)`);

  record('Initialize wallet (binds the persistent PDA to Merkle root #0)', await client.initialize());

  const fundWallet = (
    await client.send([
      SystemProgram.transfer({ fromPubkey: burner.publicKey, toPubkey: wallet.address, lamports: 0.1 * LAMPORTS_PER_SOL }),
    ])
  ).signature;
  log({ step: 'Fund the wallet PDA with 0.1 SOL (plain transfer)', signature: fundWallet, explorer: explorerTxUrl(fundWallet), ok: true });

  const recipient = Keypair.generate().publicKey;
  // Rent-exempt amount so the brand-new recipient account can be created.
  const first = await client.transferSol(recipient, 1_000_000n);
  record('PQ transfer #1: 0.001 SOL', first);
  record('PQ transfer #2: 0.0005 SOL', await client.transferSol(recipient, 500_000n));
  record('PQ transfer #3: 0.00025 SOL', await client.transferSol(recipient, 250_000n));

  // Replay: resend the byte-identical PQ instruction of transfer #1 with a
  // new blockhash. Preflight is skipped so the failure lands on chain.
  const sendExpectFailure = async (step: string, ix: TransactionInstruction) => {
    const tx = await client.buildTx([ix]);
    const raw = tx.serialize();
    const sig = await conn.sendRawTransaction(raw, { skipPreflight: true });
    let failure: unknown = null;
    try {
      await client.confirmWithRebroadcast(sig, raw, tx.lastValidBlockHeight!);
    } catch (e) {
      failure = e;
    }
    const text = failure instanceof Error ? failure.message : 'landed without error';
    const err = decodeProgramError(text);
    log({
      step,
      signature: sig,
      explorer: explorerTxUrl(sig),
      ok: failure !== null && err !== null,
      txBytes: raw.length,
      error: err ? `${err.name} (0x${err.code.toString(16)})` : text,
      note: 'expected failure',
    });
  };
  await sendExpectFailure('Replay attack: resubmit transfer #1 (expected LeafAlreadySpent)', first.action!.instruction);

  const tampered = new TransactionInstruction({
    programId: first.action!.instruction.programId,
    keys: first.action!.instruction.keys,
    data: Buffer.from(first.action!.instruction.data),
  });
  // Same leaf would be rejected as spent; use an unspent leaf index but keep
  // the old signature, then raise the amount: the signature cannot verify.
  tampered.data.writeUInt32LE(40, 1);
  tampered.data.writeBigUInt64LE(50_000_000n, tampered.data.length - 8);
  await sendExpectFailure('Tampered intent: forged leaf + amount (expected InvalidSignature)', tampered);

  // SPL token: mint 1,000 test tokens to the wallet's ATA, then send 125.
  const mintKp = Keypair.generate();
  const mint = mintKp.publicKey;
  const walletAta = wallet.tokenAccount(mint);
  const mintSetup = await client.send(
    [
      SystemProgram.createAccount({
        fromPubkey: burner.publicKey,
        newAccountPubkey: mint,
        lamports: await getMinimumBalanceForRentExemptMint(conn),
        space: MINT_SIZE,
        programId: TOKEN_PROGRAM_ID,
      }),
      createInitializeMint2Instruction(mint, 6, burner.publicKey, null),
      createAssociatedTokenAccountIdempotentInstruction(burner.publicKey, walletAta, wallet.address, mint),
      createMintToInstruction(mint, walletAta, burner.publicKey, 1_000_000_000n),
    ],
    [mintKp],
  );
  log({ step: 'Create test SPL mint and mint 1,000 tokens to the wallet PDA', signature: mintSetup.signature, explorer: mintSetup.explorerUrl, ok: true });
  console.log(`mint    ${mint.toBase58()} (wallet ATA ${walletAta.toBase58()})`);
  record(
    'PQ SPL transfer: 125 test tokens (TransferChecked CPI)',
    await client.transferToken({ mint, recipient, amount: 125_000_000n, decimals: 6 }),
  );

  // Arbitrary CPI: SPL Memo requires its listed accounts to be signers, and
  // the only signer is the wallet PDA (signed by the program after PQ verify).
  const memo = new TransactionInstruction({
    programId: MEMO_PROGRAM,
    keys: [{ pubkey: wallet.address, isSigner: true, isWritable: false }],
    data: Buffer.from('Solana PQ Wallet: this memo was authorized by a Merkle-Winternitz signature'),
  });
  record('Arbitrary CPI: SPL Memo signed by the wallet PDA', await client.execute(memo));

  const before = await client.requireState();
  const rot = await client.rotateRoot();
  record(`rotate_root: epoch ${before.epoch} -> ${rot.nextEpoch} (same address)`, rot);
  record('PQ transfer from tree #1 after rotation', await client.transferSol(recipient, 100_000n));

  const st = await client.requireState();
  const summary = {
    cluster: 'devnet',
    programId: wallet.programId.toBase58(),
    wallet: wallet.address.toBase58(),
    state: wallet.state.toBase58(),
    walletExplorer: explorerAddressUrl(wallet.address.toBase58()),
    mint: mint.toBase58(),
    recipient: recipient.toBase58(),
    gasBurner: burner.publicKey.toBase58(),
    keygenMs,
    signatureBytes: SIG_BYTES,
    authPathBytes: AUTH_PATH_BYTES,
    final: {
      epoch: st.epoch,
      actions: Number(st.actions),
      spentBitmask: bitmaskString(st.spent),
      remainingLeaves: remainingLeaves(st.spent),
      root: toHex(st.root),
    },
    ranAt: new Date().toISOString(),
    evidence,
  };
  writeFileSync(resolve(here, '../../../docs/devnet-evidence.json'), JSON.stringify(summary, null, 2) + '\n');

  const rows = evidence
    .map(
      (e) =>
        `| ${e.step} | ${e.ok ? (e.note ? 'rejected as expected' : 'success') : 'unexpected'} | ${e.txBytes ?? ''} | ${e.computeUnits ?? ''} | ${e.error ?? ''} | [${e.signature.slice(0, 8)}...](${e.explorer}) |`,
    )
    .join('\n');
  const md = `# Devnet evidence

Generated by \`npm run e2e:devnet\` on ${summary.ranAt}.

- Program: [\`${summary.programId}\`](${explorerAddressUrl(summary.programId)})
- Wallet PDA (persistent address): [\`${summary.wallet}\`](${summary.walletExplorer})
- State PDA: \`${summary.state}\`
- Ed25519 gas burner (fees only): \`${summary.gasBurner}\`
- Key generation (64 leaves, Node.js): ${keygenMs} ms
- Final state: epoch ${st.epoch}, ${Number(st.actions)} PQ actions, ${remainingLeaves(st.spent)} regular leaves left in the current tree

| Step | Result | Tx bytes | CU | Error | Transaction |
|------|--------|---------:|---:|-------|-------------|
${rows}
`;
  writeFileSync(resolve(here, '../../../docs/DEVNET.md'), md);
  console.log('wrote docs/devnet-evidence.json and docs/DEVNET.md');
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});

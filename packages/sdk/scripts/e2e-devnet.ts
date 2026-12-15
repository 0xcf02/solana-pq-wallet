/**
 * End-to-end Devnet run that produces verifiable transaction evidence:
 *
 *   gas burner -> initialize -> fund SOL + SPL -> 3 PQ SOL transfers ->
 *   on-chain replay attempt (must fail: LeafAlreadySpent) -> tampered intent
 *   (must fail: InvalidSignature) -> PQ SPL transfer -> arbitrary CPI (SPL Memo
 *   signed by the wallet PDA) -> rotate_root -> spend from the new tree ->
 *   hybrid mode (SetGuardian, hybrid transfer, PQ-only attempt rejected,
 *   disable) -> optionally, a wallet driven entirely through the gas relayer.
 *
 * Env: RPC_URL, PAYER_KEYPAIR (funds the burner; any Devnet keypair),
 *      RELAY_URL (optional, e.g. http://localhost:3000/api/relay).
 * Writes docs/devnet-evidence.json and docs/DEVNET.md (which also renders
 * docs/deployment.json and docs/governance-evidence.json).
 */
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { selfGovernanceSection } from './devnet-md.js';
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
  RelayFeePayer,
  remainingLeaves,
  SIG_BYTES,
  AUTH_PATH_BYTES,
  toHex,
  type SendResult,
} from '../src/index.js';

const here = dirname(fileURLToPath(import.meta.url));
const MEMO_PROGRAM = new PublicKey('MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr');

interface Evidence {
  section?: string;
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
  let section = 'Core wallet';
  const log = (e: Evidence) => {
    e.section = section;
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
  if (rot.staged) record(`RotateRoot: stage tree ${rot.nextEpoch} (leaf 63 of tree ${before.epoch})`, rot.staged);
  record(`ConfirmRotation: epoch ${before.epoch} -> ${rot.nextEpoch}, proof of possession by leaf 0 of the new tree (same address)`, rot);
  record('PQ transfer from tree #1 after rotation', await client.transferSol(recipient, 100_000n));

  // Protocol v3: a signature that failed on chain is public; revoke its leaf.
  section = 'Protocol v3';
  {
    const { state, leaf, expirySlot } = await client.nextAuth();
    const leaked = wallet.transferSol({ epoch: state.epoch, leaf, expirySlot, destination: recipient, lamports: 1_000n * BigInt(LAMPORTS_PER_SOL) });
    const tx = await client.buildTx([leaked.instruction]);
    const raw = tx.serialize();
    const sig = await conn.sendRawTransaction(raw, { skipPreflight: true });
    const failed = await client.confirmWithRebroadcast(sig, raw, tx.lastValidBlockHeight!).then(() => false, () => true);
    log({ step: `Transfer that fails on chain (insufficient funds): leaf ${leaf} is public but not spent`, signature: sig, explorer: explorerTxUrl(sig), ok: failed, txBytes: raw.length, note: 'expected failure' });
    record(`RevokeLeaves: burn leaf ${leaf} on chain`, await client.revokeLeaves([leaf]));
    await sendExpectFailure('Replay of the leaked, revoked signature (expected LeafAlreadySpent)', leaked.instruction);
  }
  {
    const v1 = new PqWalletClient(conn, wallet, burner, { tracker: client.tracker, txFormat: 'v1' });
    record('PQ transfer in a v1 transaction (SIMD-0385)', await v1.transferSol(recipient, 100_000n));
  }

  // Hybrid mode: a separate Ed25519 guardian must co-sign every PQ action.
  section = 'Hybrid Ed25519 + XMSS';
  const guardian = Keypair.generate();
  record('SetGuardian: hybrid mode ON (separate guardian key, must co-sign)', await client.setGuardian(guardian));
  record('Hybrid PQ transfer: XMSS signature + guardian co-signature', await client.transferSol(recipient, 100_000n));
  {
    const { state, leaf, expirySlot } = await client.nextAuth();
    const pqOnly = wallet.transferSol({ epoch: state.epoch, leaf, expirySlot, destination: recipient, lamports: 100_000n });
    await client.tracker.markAttempted(wallet.state.toBase58(), state.epoch, leaf);
    await sendExpectFailure('Attack: valid PQ signature without the guardian (expected GuardianSignatureMissing)', pqOnly.instruction);
  }
  record('SetGuardian: hybrid mode OFF (PQ + current guardian sign)', await client.setGuardian(null));
  record('PQ-only transfer after disabling hybrid mode', await client.transferSol(recipient, 100_000n));

  // A second wallet driven entirely through the gas relayer: no Ed25519 key.
  let relayInfo: { url: string; relayer: string } | null = null;
  if (process.env.RELAY_URL) {
    section = 'Gas relayer (/api/relay)';
    const relay = await RelayFeePayer.connect(process.env.RELAY_URL);
    relayInfo = { url: process.env.RELAY_URL, relayer: relay.publicKey.toBase58() };
    const rWallet = PqWallet.fromMasterSeed(randomBytes(32));
    const rClient = new PqWalletClient(conn, rWallet, relay);
    console.log(`relayer ${relay.publicKey.toBase58()}
relay wallet ${rWallet.address.toBase58()}`);
    record('Relay-sponsored Initialize (relayer pays rent and fees)', await rClient.initialize());
    const drip = await relay.drip(rWallet.state, rWallet.address);
    await rClient.confirmWithRebroadcast(drip.signature, new Uint8Array(), Number.MAX_SAFE_INTEGER);
    log({ step: `Relayer drip: ${drip.lamports / LAMPORTS_PER_SOL} SOL to the initialized PQ wallet`, signature: drip.signature, explorer: explorerTxUrl(drip.signature), ok: true });
    record('Relay-sponsored PQ transfer (user holds no Ed25519 key)', await rClient.transferSol(recipient, 1_000_000n));
    const memo2 = new TransactionInstruction({
      programId: MEMO_PROGRAM,
      keys: [{ pubkey: rWallet.address, isSigner: true, isWritable: false }],
      data: Buffer.from('Relay-sponsored, Merkle-Winternitz authorized'),
    });
    record('Relay-sponsored arbitrary CPI (SPL Memo signed by the wallet PDA)', await rClient.execute(memo2));
    // The relayer refuses to sponsor anything that could spend its own key.
    const drainAttempt = rWallet.execute({
      epoch: 0,
      leaf: 60,
      expirySlot: BigInt((await conn.getSlot()) + 300),
      instruction: SystemProgram.transfer({ fromPubkey: relay.publicKey, toPubkey: recipient, lamports: 1_000_000 }),
    });
    // The relayer sees this signature even though it refuses it: burn the leaf.
    await rClient.tracker.markAttempted(rWallet.state.toBase58(), 0, 60);
    try {
      await rClient.send([drainAttempt.instruction]);
      throw new Error('relayer sponsored a drain attempt');
    } catch (e) {
      const msg = (e as Error).message;
      if (!/policy/.test(msg)) throw e;
      console.log(`OK   relayer refused a drain attempt: ${msg}`);
    }
  }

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
    relay: relayInfo,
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

  const docs = resolve(here, '../../../docs');
  const deployment = JSON.parse(readFileSync(resolve(docs, 'deployment.json'), 'utf8')) as Record<string, string | number>;
  const gov = existsSync(resolve(docs, 'governance-evidence.json'))
    ? (JSON.parse(readFileSync(resolve(docs, 'governance-evidence.json'), 'utf8')) as {
        program: string;
        governanceWallet: string;
        authorityWallet: string;
        institutionKey: string;
        ranAt: string;
        evidence: Evidence[];
      })
    : null;
  const table = (rows: Evidence[]) =>
    `| Step | Result | Tx bytes | CU | Error | Transaction |\n|------|--------|---------:|---:|-------|-------------|\n` +
    rows
      .map(
        (e) =>
          `| ${e.step} | ${e.ok ? (e.note ? 'rejected as expected' : 'success') : 'unexpected'} | ${e.txBytes ?? ''} | ${e.computeUnits ?? ''} | ${e.error ?? ''} | [${e.signature.slice(0, 8)}...](${e.explorer}) |`,
      )
      .join('\n');
  const sections = [...new Set(evidence.map((e) => e.section ?? 'Core wallet'))];
  const md = `# Devnet evidence

Generated by \`npm run e2e:devnet\` on ${summary.ranAt}${gov ? ` and \`npm run governance:devnet\` on ${gov.ranAt}` : ''}.
Every row links to a real Devnet transaction. Rows marked "rejected as expected" are attacks that
were sent with preflight disabled so that the failure is recorded on chain.

## Program (protocol v3)

- Program: [\`${summary.programId}\`](${explorerAddressUrl(summary.programId)}), SBPFv3, ${deployment.elfBytes} bytes, sha256 \`${deployment.elfSha256}\`
- Upgrade to protocol v3: [${String(deployment.deployTx).slice(0, 8)}...](${explorerTxUrl(String(deployment.deployTx))}) on ${deployment.deployedAt}
- The on-chain ProgramData bytes match the local build (\`scripts/verify-build.sh\` / \`scripts/onchain-program-hash.mjs\`).

## Wallet

- Wallet PDA (persistent address): [\`${summary.wallet}\`](${summary.walletExplorer})
- State PDA: \`${summary.state}\`
- Ed25519 gas burner (fees only): \`${summary.gasBurner}\`
- Key generation (64 leaves, Node.js): ${keygenMs} ms
- Final state: epoch ${st.epoch}, ${Number(st.actions)} PQ actions, ${remainingLeaves(st.spent)} regular leaves left in the current tree
${relayInfo ? `- Relayer (fee payer of the relay section): \`${relayInfo.relayer}\`\n` : ''}
${sections.map((name) => `## ${name}\n\n${table(evidence.filter((e) => (e.section ?? 'Core wallet') === name))}\n`).join('\n')}
${
  gov
    ? `## Program governance: PQ upgrade authority

- Governed program: [\`${gov.program}\`](${explorerAddressUrl(gov.program)}) (governed-demo, logs its release)
- Institution Ed25519 key (deployer, then fee payer + guardian): \`${gov.institutionKey}\`
- PQ governance wallet: \`${gov.governanceWallet}\`
- Current upgrade authority (successor PQ wallet PDA): \`${gov.authorityWallet}\`

${table(gov.evidence)}
`
    : ''
}
${selfGovernanceSection(docs)}`;
  writeFileSync(resolve(here, '../../../docs/DEVNET.md'), md);
  console.log('wrote docs/devnet-evidence.json and docs/DEVNET.md');
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});

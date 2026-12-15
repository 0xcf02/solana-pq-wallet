/**
 * Regression tests for the security review findings SR-01, SR-02, SR-04 and
 * SR-05 (docs/SECURITY_REVIEW.md). Each test replays the finding's exploit
 * path and asserts it is now blocked. SR-03 (relayer policy) is covered in
 * apps/web/test/relay-policy.test.ts.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { Keypair, PublicKey, SystemProgram, Transaction, TransactionInstruction } from '@solana/web3.js';
import { Buffer } from 'buffer';
import {
  bs58,
  DappPlanError,
  HistoryScanError,
  MemoryLeafTracker,
  planDappTransaction,
  PqWallet,
  PqWalletClient,
  RelayFeePayer,
  ROTATION_EXPIRY_SLOTS,
  ROTATION_LEAF,
  scanLeafExposures,
  sha256v,
  StorageLeafTracker,
  Tag,
  toHex,
  verifyRelayReply,
  type TransactionSubmitter,
} from '../src/index.js';
import { BUFFER_METADATA_BYTES, LOADER_V3_ID, PqUpgradeAuthority } from '../src/governance.js';
import { fakeChain, slowStore, SLOT } from './fake-chain.js';

const seed = new Uint8Array(32).fill(11);
const payer = Keypair.generate();
const dest = Keypair.generate().publicKey;
const fast = { pollIntervalMs: 1 };
const leafOf = (ix: TransactionInstruction) => ix.data.readUInt32LE(1);
const pqIx = (tx: Transaction) => tx.instructions.at(-1)!;

/** A second install of the same seed: same wallet, empty local leaf record. */
const restoredDevice = (chain: ReturnType<typeof fakeChain>, wallet: PqWallet) =>
  new PqWalletClient(chain.conn, PqWallet.fromMasterSeed(seed, wallet.programId), payer, { tracker: new MemoryLeafTracker(), ...fast });

// ---------------------------------------------------------------- SR-01

test('SR-01: a restored device finds the leaf exposed by a failed transaction and never signs it again', async () => {
  const wallet = PqWallet.fromMasterSeed(seed);
  const chain = fakeChain(wallet);
  // Device A: TransferSol on leaf 0 lands but fails on chain. Its WOTS+
  // signature is public, and the leaf's spent bit stays 0.
  const a = new PqWalletClient(chain.conn, wallet, payer, { tracker: new MemoryLeafTracker(), ...fast });
  await a.transferSol(dest, 1n);
  assert.equal(leafOf(pqIx(chain.sent[0]!)), 0);
  chain.publish(chain.sent[0]!, { failed: true });

  // Device B: the seed restored on a new install, no local leaf record.
  const b = restoredDevice(chain, wallet);
  const auth = await b.nextAuth();
  assert.notEqual(auth.leaf, 0, 'leaf 0 already carries a public signature: signing it again would allow a forgery');
  assert.equal(auth.leaf, 1);
  assert.deepEqual((await b.tracker.attempted(wallet.state.toBase58(), 0)).sort((x, y) => x - y), [0, 1]);
});

test('SR-01: look-alike instructions from other keys cannot burn the wallet\'s leaves', async () => {
  const wallet = PqWallet.fromMasterSeed(seed);
  const chain = fakeChain(wallet);
  // Anyone can submit a failing instruction that names the victim's state
  // and claims leaf 5. It is not signed by the victim's key, so it is ignored.
  const attacker = PqWallet.fromMasterSeed(new Uint8Array(32).fill(99));
  const fake = attacker.transferSol({ epoch: 0, expirySlot: 1_000n, leaf: 5, destination: dest, lamports: 1n }).instruction;
  fake.keys[0] = { pubkey: wallet.state, isSigner: false, isWritable: true };
  const tx = new Transaction({ feePayer: payer.publicKey, blockhash: new PublicKey(new Uint8Array(32).fill(7)).toBase58(), lastValidBlockHeight: 1 }).add(fake);
  chain.publish(tx, { failed: true });

  const scan = await scanLeafExposures(chain.conn, wallet, 0);
  assert.equal(scan.scannedTransactions, 1);
  assert.deepEqual(scan.exposures, []);
  assert.equal((await restoredDevice(chain, wallet).nextAuth()).leaf, 0);
});

test('SR-01: rotation is deterministic, so a second device re-signs leaf 63 with byte-identical bytes', async () => {
  const wallet = PqWallet.fromMasterSeed(seed);
  const chain = fakeChain(wallet);
  // Device A signs the rotation; the broadcast fails (dropped, never on chain).
  const a = new PqWalletClient(chain.conn, wallet, payer, { tracker: new MemoryLeafTracker(), ...fast });
  chain.failSends = 1;
  await assert.rejects(a.rotateRoot(), /network timeout/);
  // Device B, much later and without A's record, rotates as well.
  chain.slot += 10 * ROTATION_EXPIRY_SLOTS;
  const b = restoredDevice(chain, wallet);
  const res = await b.rotateRoot();
  assert.equal(res.nextEpoch, 1);
  const first = pqIx(chain.sent[0]!);
  const second = pqIx(chain.sent[1]!);
  assert.equal(leafOf(second), ROTATION_LEAF);
  assert.equal(second.data.readBigUInt64LE(5), 0n, 'expiry 0: the digest depends only on seed, tree and leaf');
  assert.equal(toHex(second.data), toHex(first.data), 'one message per one-time key, on every device');
});

test('SR-01: a published rotation that did not land is found on chain and resent byte for byte', async () => {
  const wallet = PqWallet.fromMasterSeed(seed);
  const chain = fakeChain(wallet);
  const a = new PqWalletClient(chain.conn, wallet, payer, { tracker: new MemoryLeafTracker(), ...fast });
  chain.landRotations = false;
  await assert.rejects(a.rotateRoot(), /staged tree is not on chain/);
  chain.publish(chain.sent[0]!, { failed: true });

  chain.landRotations = true;
  const b = restoredDevice(chain, wallet);
  const res = await b.rotateRoot();
  assert.equal(res.resumed, true, 'the intent found on chain is resumed, not re-signed');
  const stages = chain.sent.filter((t) => pqIx(t).data[0] === Tag.RotateRoot);
  assert.equal(toHex(pqIx(stages.at(-1)!).data), toHex(pqIx(stages[0]!).data));
  // Protocol v3: the resumed stage is followed by ConfirmRotation on leaf 0 of the new tree.
  assert.equal(pqIx(chain.sent.at(-1)!).data[0], Tag.ConfirmRotation);
  assert.equal(chain.epoch, 1);
});

test('SR-01: an expired v0.3.0 leaf-63 rotation found on chain is never re-signed; a fallback leaf rotates', async () => {
  const wallet = PqWallet.fromMasterSeed(seed);
  const chain = fakeChain(wallet, (1n << 61n) - 1n);
  // A v0.3.0 rotation on leaf 63 with an expiring intent, published and failed.
  const legacy = wallet.rotateRoot({ epoch: 0, expirySlot: BigInt(SLOT + 100) });
  const tx = new Transaction({ feePayer: payer.publicKey, blockhash: new PublicKey(new Uint8Array(32).fill(7)).toBase58(), lastValidBlockHeight: 1 }).add(legacy.instruction);
  chain.publish(tx, { failed: true });
  chain.slot += 1_000;

  const b = restoredDevice(chain, wallet);
  const res = await b.rotateRoot();
  assert.equal(res.resumed, false);
  assert.equal(leafOf(pqIx(chain.sent[0]!)), 61, 'leaf 63 already signed a different digest');
});

test('SR-01: an unreadable history aborts before anything is reserved or signed', async () => {
  const wallet = PqWallet.fromMasterSeed(seed);
  const chain = fakeChain(wallet);
  chain.historyUnavailable = true;
  const tracker = new MemoryLeafTracker();
  const client = new PqWalletClient(chain.conn, wallet, payer, { tracker, ...fast });
  await assert.rejects(client.transferSol(dest, 1n), HistoryScanError);
  assert.equal(chain.sent.length, 0);
  assert.deepEqual(await tracker.attempted(wallet.state.toBase58(), 0), []);
});

test('SR-01: the scan runs once per tree and its completion is stored with the leaf record', async () => {
  const wallet = PqWallet.fromMasterSeed(seed);
  const chain = fakeChain(wallet);
  const tracker = new StorageLeafTracker(slowStore());
  const client = new PqWalletClient(chain.conn, wallet, payer, { tracker, ...fast });
  await client.nextAuth();
  assert.equal(await tracker.historySynced(wallet.state.toBase58(), 0), true);
  chain.historyUnavailable = true; // a second client on the same storage does not need the history again
  await new PqWalletClient(chain.conn, wallet, payer, { tracker, ...fast }).nextAuth();
});

// ---------------------------------------------------------------- SR-02

const relayKey = Keypair.generate();
function relayTx(wallet: PqWallet, leaf = 0): Transaction {
  const ix = wallet.transferSol({ epoch: 0, expirySlot: 1_000n, leaf, destination: dest, lamports: 1n }).instruction;
  return new Transaction({ feePayer: relayKey.publicKey, blockhash: new PublicKey(new Uint8Array(32).fill(7)).toBase58(), lastValidBlockHeight: 1 }).add(ix);
}
function honestReply(tx: Transaction) {
  const signed = Transaction.from(tx.serialize({ requireAllSignatures: false, verifySignatures: false }));
  signed.partialSign(relayKey);
  return { signature: bs58.encode(signed.signature!), transaction: Buffer.from(signed.serialize()).toString('base64') };
}

test('SR-02: relay replies are rejected unless they carry the submitted message and its own signature', async () => {
  const wallet = PqWallet.fromMasterSeed(seed);
  const tx = relayTx(wallet);
  const good = honestReply(tx);
  assert.ok(verifyRelayReply(tx, relayKey.publicKey, good).length > 0);

  // An unrelated confirmed transaction's signature (the SR-02 exploit).
  const unrelated = honestReply(relayTx(wallet, 7));
  assert.throws(() => verifyRelayReply(tx, relayKey.publicKey, { ...good, signature: unrelated.signature }), /reported signature/);
  // Another transaction altogether.
  assert.throws(() => verifyRelayReply(tx, relayKey.publicKey, unrelated), /changed the transaction message/);
  // Signed by another key than the relayer's.
  assert.throws(() => verifyRelayReply(tx, Keypair.generate().publicKey, good), /fee-payer signature/);
  // A forged fee-payer signature.
  const forged = Transaction.from(Buffer.from(good.transaction, 'base64'));
  forged.signatures[0]!.signature = Buffer.alloc(64, 1);
  assert.throws(
    () => verifyRelayReply(tx, relayKey.publicKey, { signature: bs58.encode(Buffer.alloc(64, 1)), transaction: forged.serialize({ verifySignatures: false }).toString('base64') }),
    /does not verify/,
  );

  // Through RelayFeePayer.submit, end to end.
  const replies = [good, { ...good, signature: unrelated.signature }];
  const fetchImpl = async (_url: string, init?: { method?: string }) => ({
    ok: true,
    status: 200,
    json: async () =>
      init?.method === 'POST'
        ? replies.shift()
        : { relayer: relayKey.publicKey.toBase58(), cluster: 'devnet', programId: wallet.programId.toBase58(), dripLamports: 0, policy: [] },
  });
  const relay = await RelayFeePayer.connect('https://relay.example/api/relay', fetchImpl);
  assert.equal((await relay.submit(tx)).signature, good.signature);
  await assert.rejects(relay.submit(tx), /relay reply rejected/);
});

test('SR-02: fake confirmations can neither clear a pending rotation nor exhaust the fallback leaves', async () => {
  const wallet = PqWallet.fromMasterSeed(seed);
  const chain = fakeChain(wallet, (1n << 61n) - 1n); // leaves 0-60 used: only 61, 62, 63 can rotate
  chain.landRotations = false; // the relayer withholds every transaction...
  // ...and reports each one as sent; the RPC status says confirmed.
  const withholding: TransactionSubmitter = {
    publicKey: payer.publicKey,
    submit: async (tx: Transaction) => {
      chain.sent.push(tx);
      return { signature: 'unrelated-confirmed-signature', raw: tx.serialize({ requireAllSignatures: false, verifySignatures: false }) };
    },
  };
  const tracker = new MemoryLeafTracker();
  const client = new PqWalletClient(chain.conn, wallet, withholding, { tracker, ...fast });
  for (let attempt = 0; attempt < 4; attempt++) {
    await assert.rejects(client.rotateRoot(), /staged tree is not on chain/);
  }
  const leaves = chain.sent.map((t) => leafOf(pqIx(t)));
  assert.deepEqual(leaves, [63, 63, 63, 63], 'every retry resends the same leaf-63 intent');
  assert.equal(new Set(chain.sent.map((t) => toHex(pqIx(t).data))).size, 1, 'byte-identical PQ data');
  const stateKey = wallet.state.toBase58();
  assert.ok(await tracker.loadPendingRotation(stateKey), 'the intent is kept until the epoch advances');
  assert.deepEqual(await tracker.attempted(stateKey, 0), [63], 'fallback leaves 61 and 62 are untouched');

  // Once the transaction really lands, the same intent completes the rotation.
  chain.landRotations = true;
  const local = new PqWalletClient(chain.conn, wallet, payer, { tracker, ...fast });
  const res = await local.rotateRoot();
  assert.equal(res.resumed, true);
  assert.equal(await tracker.loadPendingRotation(stateKey), null);
});

// ---------------------------------------------------------------- SR-04

const burner = Keypair.generate().publicKey;
const attackerKey = Keypair.generate().publicKey;

test('SR-04: dApp setup instructions that list the gas burner are refused, whatever signer flag they declare', () => {
  const wallet = PqWallet.fromMasterSeed(seed);
  const target = SystemProgram.transfer({ fromPubkey: wallet.address, toPubkey: dest, lamports: 1 });
  // The burner named as a non-signer: as fee payer it still signs the message.
  const drain = new TransactionInstruction({
    programId: SystemProgram.programId,
    keys: [
      { pubkey: burner, isSigner: false, isWritable: true },
      { pubkey: attackerKey, isSigner: false, isWritable: true },
    ],
    data: SystemProgram.transfer({ fromPubkey: burner, toPubkey: attackerKey, lamports: 1e9 }).data,
  });
  const assign = SystemProgram.assign({ accountPubkey: burner, programId: attackerKey });
  assign.keys[0]!.isSigner = false;
  for (const setup of [drain, assign]) {
    assert.throws(() => planDappTransaction(wallet.address, [setup, target], burner), DappPlanError);
  }
  // The burner inside the wallet instruction itself is refused too.
  const viaTarget = SystemProgram.transfer({ fromPubkey: wallet.address, toPubkey: burner, lamports: 1 });
  assert.throws(() => planDappTransaction(wallet.address, [viaTarget], burner), /gas burner/);
});

test('SR-04: every setup instruction is reviewed and listed for the approval screen', () => {
  const wallet = PqWallet.fromMasterSeed(seed);
  const memo = new TransactionInstruction({
    programId: new PublicKey('MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr'),
    keys: [],
    data: Buffer.from('hello'),
  });
  const target = SystemProgram.transfer({ fromPubkey: wallet.address, toPubkey: dest, lamports: 1 });
  const plan = planDappTransaction(wallet.address, [memo, target], burner);
  assert.equal(plan.pre.length, 1);
  assert.equal(plan.target, target);
  assert.equal(plan.setup.length, 1);
  assert.equal(plan.setup[0]!.findings[0]!.title, 'Memo');
  // Extra signers and trailing instructions stay refused.
  const extra = SystemProgram.transfer({ fromPubkey: attackerKey, toPubkey: dest, lamports: 1 });
  assert.throws(() => planDappTransaction(wallet.address, [extra, target], burner), /extra signer/);
  assert.throws(() => planDappTransaction(wallet.address, [target, memo], burner), /after the wallet instruction/);
});

// ---------------------------------------------------------------- SR-05

function bufferAccount(authority: PublicKey | null, elf: Uint8Array) {
  const data = Buffer.alloc(BUFFER_METADATA_BYTES + elf.length);
  data.writeUInt32LE(1, 0);
  if (authority) {
    data[4] = 1;
    data.set(authority.toBytes(), 5);
  }
  data.set(elf, BUFFER_METADATA_BYTES);
  return { owner: LOADER_V3_ID, data, lamports: 1, executable: false };
}

test('SR-05: an upgrade from a buffer the PQ wallet does not control is refused before a leaf is reserved', async () => {
  const wallet = PqWallet.fromMasterSeed(seed);
  const chain = fakeChain(wallet);
  const tracker = new MemoryLeafTracker();
  const gov = new PqUpgradeAuthority(new PqWalletClient(chain.conn, wallet, payer, { tracker, ...fast }));
  const buffer = Keypair.generate().publicKey;
  const program = Keypair.generate().publicKey;
  const staging = Keypair.generate().publicKey; // the Ed25519 key that wrote the ELF
  chain.accounts.set(buffer.toBase58(), bufferAccount(staging, Uint8Array.of(0x7f, 0x45, 0x4c, 0x46)));
  await assert.rejects(gov.upgrade(program, buffer, wallet.address), /buffer authority is .* not this PQ wallet/);
  assert.equal(chain.sent.length, 0);
  assert.deepEqual(await tracker.attempted(wallet.state.toBase58(), 0), [], 'no one-time key was reserved');
});

test('SR-05: the buffer SHA-256 is checked against the expected ELF and returned with the upgrade', async () => {
  const wallet = PqWallet.fromMasterSeed(seed);
  const chain = fakeChain(wallet);
  const tracker = new MemoryLeafTracker();
  const gov = new PqUpgradeAuthority(new PqWalletClient(chain.conn, wallet, payer, { tracker, ...fast }));
  const buffer = Keypair.generate().publicKey;
  const program = Keypair.generate().publicKey;
  const elf = new Uint8Array(300).map((_, i) => i % 251);
  const audited = toHex(sha256v(elf));
  chain.accounts.set(buffer.toBase58(), bufferAccount(wallet.address, elf));

  const swapped = toHex(sha256v(Uint8Array.of(1, 2, 3)));
  await assert.rejects(gov.upgrade(program, buffer, wallet.address, { expectedSha256: swapped }), /expected/);
  assert.equal(chain.sent.length, 0);

  const res = await gov.upgrade(program, buffer, wallet.address, { expectedSha256: audited.toUpperCase() });
  assert.equal(res.bufferSha256, audited);
  assert.equal(res.bufferElfBytes, elf.length);
  assert.equal(chain.sent.length, 1);
  const inspected = await gov.verifyBuffer(buffer);
  assert.equal(inspected.sha256, audited);
});


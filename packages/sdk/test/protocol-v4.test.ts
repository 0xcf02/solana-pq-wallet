/**
 * SDK side of protocol v4 and the second external review (v0.5.0):
 * - the leaf-history scan sees every PQ tag and stops at the rotation that
 *   installed the tree, not at a v3 stage (found while reviewing the v3 delta);
 * - a rotation that must replace a foreign pending tree uses a spare leaf with
 *   an expiry, because a leaf-63 stage cannot replace one (I7);
 * - an exposed leaf stays burned after its intent expires (item 9);
 * - wallet events are decoded only from the wallet program's own frames
 *   (item 7 watcher).
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { Keypair, PublicKey, Transaction, type TransactionInstruction } from '@solana/web3.js';
import { Buffer } from 'buffer';
import {
  alertFor,
  checkWalletAlerts,
  DEFAULT_EXPIRY_SLOTS,
  MemoryLeafTracker,
  parseWalletEvents,
  PqWallet,
  PqWalletClient,
  ROTATION_LEAF,
  scanLeafExposures,
  Tag,
} from '../src/index.js';
import { fakeChain, SLOT } from './fake-chain.js';

const seed = new Uint8Array(32).fill(21);
const payer = Keypair.generate();
const dest = Keypair.generate().publicKey;
const fast = { pollIntervalMs: 1 };
const leafOf = (ix: TransactionInstruction) => ix.data.readUInt32LE(1);
const expiryOf = (ix: TransactionInstruction) => ix.data.readBigUInt64LE(5);
const blockhash = new PublicKey(new Uint8Array(32).fill(7)).toBase58();
const txOf = (ix: TransactionInstruction) => new Transaction({ feePayer: payer.publicKey, blockhash, lastValidBlockHeight: 1 }).add(ix);

test('history scan: leaves exposed by failed RevokeLeaves, GuardianEscape and SetEscapeDelay are found', async () => {
  const wallet = PqWallet.fromMasterSeed(seed);
  const chain = fakeChain(wallet);
  const g = Keypair.generate().publicKey;
  chain.publish(txOf(wallet.revokeLeaves({ epoch: 0, leaf: 4, leaves: [5], expirySlot: 0n }).instruction), { failed: true });
  chain.publish(txOf(wallet.guardianEscape({ epoch: 0, leaf: 6, expirySlot: 2_000_000n, currentGuardian: g }).instruction), { failed: true });
  chain.publish(txOf(wallet.setEscapeDelay({ epoch: 0, leaf: 7, expirySlot: 2_000_000n, guardian: g, delaySecs: 86_400n }).instruction), {
    failed: true,
  });
  const scan = await scanLeafExposures(chain.conn, wallet, 0);
  // v0.4.0 skipped every tag above SetGuardian: a restored device could sign leaves 4, 6 and 7 again.
  assert.deepEqual(scan.exposures.map((e) => e.leaf).sort((a, b) => a - b), [4, 6, 7]);
});

test('history scan: a v3 stage does not end the tree; exposures older than it are still found', async () => {
  const wallet = PqWallet.fromMasterSeed(seed);
  const chain = fakeChain(wallet);
  chain.publish(txOf(wallet.transferSol({ epoch: 0, leaf: 2, expirySlot: 2_000_000n, destination: dest, lamports: 1n }).instruction), {
    failed: true,
    slot: SLOT,
  });
  // A stage that landed later in the same tree (protocol v3/v4: four accounts).
  chain.publish(txOf(wallet.rotateRoot({ epoch: 0 }).instruction), { failed: false, slot: SLOT + 5 });
  // One transaction per batch, so the boundary applies before the transfer is examined.
  const scan = await scanLeafExposures(chain.conn, wallet, 0, { concurrency: 1 });
  // v0.4.0 treated the stage as the start of a new tree and stopped before leaf 2.
  assert.ok(scan.exposures.some((e) => e.leaf === 2 && e.failed), JSON.stringify(scan.exposures.map((e) => e.leaf)));
  assert.equal(scan.exposures.find((e) => e.leaf === ROTATION_LEAF)?.intent ?? null, null, 'a landed stage is not resent');
});

test('rotation: a foreign pending tree is replaced from a spare leaf with an expiry (I7)', async () => {
  const wallet = PqWallet.fromMasterSeed(seed);
  const chain = fakeChain(wallet);
  chain.pending = { nextEpoch: 1, root: new Uint8Array(16).fill(0x42), pubSeed: new Uint8Array(16).fill(0x43) };
  const client = new PqWalletClient(chain.conn, wallet, payer, { tracker: new MemoryLeafTracker(), historyScan: false, ...fast });
  const res = await client.rotateRoot();
  assert.equal(res.nextEpoch, 1);
  const stage = chain.sent[0]!.instructions.at(-1)!;
  assert.equal(stage.data[0], Tag.RotateRoot);
  assert.notEqual(leafOf(stage), ROTATION_LEAF, 'a leaf-63 stage cannot replace a pending rotation');
  const exp = expiryOf(stage);
  assert.ok(exp > BigInt(SLOT) && exp <= BigInt(SLOT + DEFAULT_EXPIRY_SLOTS), `spare-leaf stage carries an expiry (${exp})`);
  assert.equal(chain.epoch, 1);
});

test('rotation: with nothing staged, leaf 63 signs with expiry 0 (identical bytes on every device)', async () => {
  const wallet = PqWallet.fromMasterSeed(seed);
  const chain = fakeChain(wallet);
  const client = new PqWalletClient(chain.conn, wallet, payer, { tracker: new MemoryLeafTracker(), historyScan: false, ...fast });
  await client.rotateRoot();
  const stage = chain.sent[0]!.instructions.at(-1)!;
  assert.equal(leafOf(stage), ROTATION_LEAF);
  assert.equal(expiryOf(stage), 0n);
});

test('item 9: an exposed leaf stays burned after its intent expires', async () => {
  const wallet = PqWallet.fromMasterSeed(seed);
  const chain = fakeChain(wallet);
  const client = new PqWalletClient(chain.conn, wallet, payer, { tracker: new MemoryLeafTracker(), historyScan: false, ...fast });
  chain.failSends = 1;
  await assert.rejects(client.transferSol(dest, 1n), /network timeout/);
  const exposed = chain.sent[0]!.instructions.at(-1)!;
  assert.equal(leafOf(exposed), 0);
  assert.ok(expiryOf(exposed) <= BigInt(SLOT + DEFAULT_EXPIRY_SLOTS), 'default expiry is minutes, not days');
  // Long after the intent expired, leaf 0 is still never handed out again.
  chain.slot += 100 * DEFAULT_EXPIRY_SLOTS;
  assert.equal((await client.nextAuth()).leaf, 1);
  assert.deepEqual(await client.exposedLeaves(), [0, 1]);
});

const b64 = (b: Uint8Array | string) => Buffer.from(b).toString('base64');
const u64le = (v: bigint) => {
  const b = Buffer.alloc(8);
  b.writeBigUInt64LE(v);
  return b;
};

test('monitor: escape events are decoded only from the wallet program frame', () => {
  const wallet = PqWallet.fromMasterSeed(seed);
  const id = wallet.programId.toBase58();
  const guardian = Keypair.generate().publicKey;
  const data = `Program data: ${b64('pq:guardian-escape-started')} ${b64(u64le(1_797_465_600n))} ${b64(guardian.toBytes())}`;
  const evs = parseWalletEvents([`Program ${id} invoke [1]`, 'Program log: x', data, `Program ${id} consumed 40000 of 200000 compute units`, `Program ${id} success`], wallet.programId);
  assert.equal(evs.length, 1);
  assert.equal(evs[0]!.severity, 'critical');
  assert.equal(evs[0]!.readyAt, 1_797_465_600n);
  assert.ok(evs[0]!.guardian!.equals(guardian));
  const alert = alertFor(evs[0]!, wallet.address, 'sig');
  assert.match(alert!.message, /Guardian escape STARTED/);
  // A program called through Execute cannot forge a wallet event.
  const evil = Keypair.generate().publicKey.toBase58();
  const forged = parseWalletEvents(
    [`Program ${id} invoke [1]`, `Program ${evil} invoke [2]`, data, `Program ${evil} success`, `Program ${id} success`],
    wallet.programId,
  );
  assert.deepEqual(forged, []);
  // Opt-in and opt-out are warnings.
  const opt = parseWalletEvents([`Program ${id} invoke [1]`, `Program data: ${b64('pq:escape-delay-set')} ${b64(u64le(0n))} ${b64(guardian.toBytes())}`, `Program ${id} success`], wallet.programId);
  assert.match(alertFor(opt[0]!, wallet.address, null)!.message, /turned off/);
});

test('rotation: a stored leaf-63 intent is not resent over a foreign pending tree (I7); a spare leaf restages', async () => {
  const wallet = PqWallet.fromMasterSeed(seed);
  const chain = fakeChain(wallet);
  const tracker = new MemoryLeafTracker();
  const client = new PqWalletClient(chain.conn, wallet, payer, { tracker, historyScan: false, ...fast });
  // An earlier attempt stored a leaf-63 stage that never landed...
  chain.landRotations = false;
  await assert.rejects(client.rotateRoot(), /staged tree is not on chain/);
  assert.equal(leafOf(chain.sent[0]!.instructions.at(-1)!), ROTATION_LEAF);
  // ...and meanwhile a foreign tree was staged.
  chain.landRotations = true;
  chain.pending = { nextEpoch: 1, root: new Uint8Array(16).fill(0x42), pubSeed: new Uint8Array(16).fill(0x43) };
  const res = await client.rotateRoot();
  assert.equal(res.resumed, false, 'the leaf-63 intent is not resent');
  const restage = chain.sent[1]!.instructions.at(-1)!;
  assert.notEqual(leafOf(restage), ROTATION_LEAF);
  assert.ok(expiryOf(restage) > 0n);
  assert.equal(chain.epoch, 1);
});

// Found on Devnet (v0.5.0-rc.1): the SDK sends SIMD-0385 v1 transactions, but the
// history scan and the watcher asked the RPC for version 0 at most. The RPC
// refuses a v1 transaction then, so a restored device could not sign for a
// wallet that had ever sent one, and the watcher stopped at the first one.
test('history scan: a v1 transaction in the history is read, not a scan failure', async () => {
  const wallet = PqWallet.fromMasterSeed(seed);
  const chain = fakeChain(wallet);
  chain.publish(txOf(wallet.transferSol({ epoch: 0, leaf: 3, expirySlot: 2_000_000n, destination: dest, lamports: 1n }).instruction), {
    failed: true,
    version: 1,
  });
  const scan = await scanLeafExposures(chain.conn, wallet, 0);
  assert.deepEqual(scan.exposures.map((e) => e.leaf), [3]);
});

test('watcher: an escape started in a v1 transaction raises a critical alert', async () => {
  const wallet = PqWallet.fromMasterSeed(seed);
  const chain = fakeChain(wallet);
  const id = wallet.programId.toBase58();
  const guardian = Keypair.generate().publicKey;
  const started = `Program data: ${b64('pq:guardian-escape-started')} ${b64(u64le(1_797_465_600n))} ${b64(guardian.toBytes())}`;
  chain.publish(txOf(wallet.guardianEscape({ epoch: 0, leaf: 2, expirySlot: 2_000_000n, currentGuardian: guardian }).instruction), {
    failed: false,
    version: 1,
    logs: [`Program ${id} invoke [1]`, started, `Program ${id} success`],
  });
  const { alerts } = await checkWalletAlerts(chain.conn, { programId: wallet.programId, state: wallet.state, wallet: wallet.address });
  assert.equal(alerts.length, 1);
  assert.equal(alerts[0]!.severity, 'critical');
  assert.match(alerts[0]!.message, /Guardian escape STARTED/);
});

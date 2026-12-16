/**
 * Client-side one-time-key safety: atomic leaf reservation under
 * concurrency, storage failures aborting before signing, rotation intents
 * resent byte for byte, and the approval-screen instruction inspector.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { Keypair, SystemProgram, TransactionInstruction } from '@solana/web3.js';
import {
  createApproveInstruction,
  createCloseAccountInstruction,
  createSetAuthorityInstruction,
  AuthorityType,
} from '@solana/spl-token';
import { Buffer } from 'buffer';
import {
  inspectWalletInstruction,
  LeafStateError,
  MemoryLeafTracker,
  PqWallet,
  PqWalletClient,
  pickNextLeaf,
  actionToPending,
  ROTATION_EXPIRY_SLOTS,
  DEFAULT_EXPIRY_SLOTS,
  ROTATION_LEAF,
  StorageLeafTracker,
  toHex,
  worstRisk,
  type KeyValueStore,
  type LeafTracker,
} from '../src/index.js';
import { setAuthorityIx, upgradeIx } from '../src/governance.js';
import { fakeChain, slowStore, SLOT } from './fake-chain.js';

const wallet = PqWallet.fromMasterSeed(new Uint8Array(32).fill(3));
const payer = Keypair.generate();
const stateKey = wallet.state.toBase58();

test('concurrent nextAuth calls always reserve distinct leaves (shared storage tracker)', async () => {
  const store = slowStore();
  const tracker = new StorageLeafTracker(store);
  const chain = fakeChain(wallet);
  // One client per request, as the extension service worker does, sharing one tracker.
  const auths = await Promise.all(
    Array.from({ length: 12 }, () => new PqWalletClient(chain.conn, wallet, payer, { tracker }).nextAuth()),
  );
  const leaves = auths.map((a) => a.leaf);
  assert.equal(new Set(leaves).size, leaves.length, `duplicate leaf reserved: ${leaves}`);
  assert.deepEqual((await tracker.attempted(stateKey, 0)).sort((a, b) => a - b), [...leaves].sort((a, b) => a - b));
});

test('concurrent markAttempted calls never lose an update', async () => {
  const tracker = new StorageLeafTracker(slowStore());
  await Promise.all([5, 9, 2, 40, 17, 33].map((l) => tracker.markAttempted(stateKey, 0, l)));
  assert.deepEqual(await tracker.attempted(stateKey, 0), [2, 5, 9, 17, 33, 40]);
});

test('custom trackers without reserve() are serialized by the client lock', async () => {
  const inner = new StorageLeafTracker(slowStore());
  const tracker: LeafTracker = {
    attempted: (s, e) => inner.attempted(s, e),
    markAttempted: (s, e, l) => inner.markAttempted(s, e, l),
  };
  const chain = fakeChain(wallet);
  const auths = await Promise.all(Array.from({ length: 8 }, () => new PqWalletClient(chain.conn, wallet, payer, { tracker }).nextAuth()));
  assert.equal(new Set(auths.map((a) => a.leaf)).size, 8);
});

test('a storage write failure aborts before anything is signed or sent', async () => {
  for (const store of [
    { getItem: () => null, setItem: () => { throw new Error('QuotaExceededError'); } },
    { getItem: () => null, setItem: () => undefined }, // silently dropped write
  ] satisfies KeyValueStore[]) {
    const chain = fakeChain(wallet);
    const client = new PqWalletClient(chain.conn, wallet, payer, { tracker: new StorageLeafTracker(store) });
    await assert.rejects(client.transferSol(payer.publicKey, 1n), LeafStateError);
    assert.equal(chain.sent.length, 0, 'nothing may be broadcast');
  }
});

test('regular actions keep two fallback leaves for rotation', async () => {
  assert.equal(pickNextLeaf(0n, [], 2), 0);
  const upTo60 = (1n << 61n) - 1n; // leaves 0..60 spent
  assert.equal(pickNextLeaf(upTo60, [], 2), null);
  assert.equal(pickNextLeaf(upTo60, []), 61);
  const chain = fakeChain(wallet, upTo60);
  const client = new PqWalletClient(chain.conn, wallet, payer, { tracker: new MemoryLeafTracker() });
  await assert.rejects(client.nextAuth(), /rotate the root/);
  const rot = await client.nextAuth({ rotation: true });
  assert.equal(rot.leaf, ROTATION_LEAF);
  assert.equal(rot.expirySlot, 0n, 'rotations never expire, so a retry re-signs identical bytes (SR-01)');
});

test('a failed rotation is resent with the identical PQ-signed bytes, never re-signed', async () => {
  const tracker = new StorageLeafTracker(slowStore());
  const chain = fakeChain(wallet);
  const client = new PqWalletClient(chain.conn, wallet, payer, { tracker });
  chain.failSends = 1;
  await assert.rejects(client.rotateRoot(), /network timeout/);
  const first = chain.sent[0]!.instructions.at(-1)!;
  assert.ok(await tracker.loadPendingRotation(stateKey), 'intent persisted before broadcast');

  chain.slot += 5_000; // later, new blockhash: same signed intent
  const res = await client.rotateRoot();
  assert.equal(res.resumed, true);
  const second = chain.sent[1]!.instructions.at(-1)!;
  assert.equal(toHex(second.data), toHex(first.data), 'PQ instruction bytes must be identical');
  assert.equal(second.data.readUInt32LE(1), ROTATION_LEAF);
  assert.equal(await tracker.loadPendingRotation(stateKey), null, 'cleared after landing');
});

test('an expired v0.3.0 rotation intent is dropped and a fresh fallback leaf signs the retry', async () => {
  const tracker = new MemoryLeafTracker();
  const chain = fakeChain(wallet, (1n << 61n) - 1n);
  const client = new PqWalletClient(chain.conn, wallet, payer, { tracker, pollIntervalMs: 1 });
  // A v0.3.0 client signed leaf 63 with an expiring intent that never landed.
  const legacy = wallet.rotateRoot({ epoch: 0, expirySlot: BigInt(SLOT + ROTATION_EXPIRY_SLOTS) });
  await tracker.markAttempted(stateKey, 0, ROTATION_LEAF);
  await tracker.savePendingRotation(stateKey, actionToPending(legacy));
  chain.slot += ROTATION_EXPIRY_SLOTS + 1;
  const res = await client.rotateRoot();
  assert.equal(res.resumed, false);
  const sentIx = chain.sent[0]!.instructions.at(-1)!;
  assert.equal(sentIx.data.readUInt32LE(1), 61, 'leaf 63 already carries a public signature: never signed again');
  // Protocol v4: a stage from a spare leaf carries an expiry (only leaf 63 may omit it).
  const expiry = sentIx.data.readBigUInt64LE(5);
  assert.ok(expiry > BigInt(chain.slot) && expiry <= BigInt(chain.slot + DEFAULT_EXPIRY_SLOTS), `expiry ${expiry}`);
});

// ------------------------------------------------------------ inspector

const w = wallet.address;
const other = Keypair.generate().publicKey;
const level = (ix: TransactionInstruction) => worstRisk(inspectWalletInstruction(ix, w));

test('inspector blocks Assign / Allocate of the wallet PDA', () => {
  assert.equal(level(SystemProgram.assign({ accountPubkey: w, programId: other })), 'block');
  assert.equal(level(SystemProgram.allocate({ accountPubkey: w, space: 8 })), 'block');
  const withSeed = SystemProgram.assign({ accountPubkey: w, basePubkey: w, seed: 'x', programId: other });
  assert.equal(level(withSeed), 'block');
  assert.equal(level(SystemProgram.assign({ accountPubkey: other, programId: other })), 'high');
});

test('inspector flags authority changes, closes, delegations and upgrades as high risk', () => {
  const acct = Keypair.generate().publicKey;
  assert.equal(level(createSetAuthorityInstruction(acct, w, AuthorityType.AccountOwner, other)), 'high');
  assert.equal(level(createCloseAccountInstruction(acct, other, w)), 'high');
  assert.equal(level(createApproveInstruction(acct, other, w, 5n)), 'high');
  assert.equal(level(upgradeIx(other, acct, w, w)), 'high');
  assert.match(inspectWalletInstruction(setAuthorityIx(acct, w, null), w)[0]!.detail, /immutable/);
});

test('inspector labels unknown programs as Unverified CPI and grades transfers', () => {
  const unknown = new TransactionInstruction({ programId: other, keys: [{ pubkey: w, isSigner: true, isWritable: true }], data: Buffer.from([1]) });
  const f = inspectWalletInstruction(unknown, w);
  assert.equal(f[0]!.level, 'high');
  assert.equal(f[0]!.title, 'Unverified CPI (High Risk)');
  const t = inspectWalletInstruction(SystemProgram.transfer({ fromPubkey: w, toPubkey: other, lamports: 1_500_000_000 }), w);
  assert.equal(t[0]!.level, 'warn');
  assert.match(t[0]!.detail, /1\.5 SOL/);
});

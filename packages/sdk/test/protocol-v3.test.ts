/**
 * SDK side of protocol v3 (v0.4.0): two-phase rotation with proof of
 * possession (SR-11) and its recovery, atomic v1 rotation, the rotation lock
 * and pending store (SR-14), compare-and-set leaf reservation across hosts
 * (SR-16), revocation (gap 9), guardian escape (gap 10), bounded expiry
 * (SR-10) and relay replies for v0 / v1 transactions (SR-02 for gap 6).
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { Keypair, PublicKey, SystemProgram } from '@solana/web3.js';
import { Buffer } from 'buffer';
import {
  expiryFrom,
  MAX_EXPIRY_HORIZON_SLOTS,
  MemoryKeyValueStore,
  MemoryLeafTracker,
  PqWallet,
  PqWalletClient,
  StorageLeafTracker,
  Tag,
  type KeyValueStore,
  type LeafTracker,
} from '../src/index.js';
import { buildTransaction, serializeTransaction, signTransaction } from '../src/tx-format.js';
import { verifyBuiltRelayReply } from '../src/relay.js';
import bs58 from '../src/bs58.js';
import { fakeChain } from './fake-chain.js';

const seed = new Uint8Array(32).fill(33);
const payer = Keypair.generate();
const fast = { pollIntervalMs: 1 };
const pqTags = (chain: ReturnType<typeof fakeChain>, wallet: PqWallet) =>
  chain.sent.flatMap((t) => t.instructions.filter((ix) => ix.programId.equals(wallet.programId)).map((ix) => ix.data[0]));
const leafOf = (data: Buffer) => data.readUInt32LE(1);

test('rotation is staged, then confirmed by leaf 0 of the new tree', async () => {
  const wallet = PqWallet.fromMasterSeed(seed);
  const chain = fakeChain(wallet);
  const tracker = new MemoryLeafTracker();
  const client = new PqWalletClient(chain.conn, wallet, payer, { tracker, ...fast });
  const res = await client.rotateRoot();
  assert.deepEqual(pqTags(chain, wallet), [Tag.RotateRoot, Tag.ConfirmRotation]);
  assert.equal(res.nextEpoch, 1);
  assert.equal(chain.epoch, 1);
  assert.equal(chain.spent, 1n, 'the confirming leaf 0 is burned in the new tree');
  assert.equal(chain.pending, null);
  assert.ok(res.staged, 'two transactions in legacy format');
  assert.deepEqual(await tracker.attempted(wallet.state.toBase58(), 1), [0]);
  assert.equal(await tracker.loadPendingRotation(wallet.state.toBase58()), null);
});

test('SR-11: a staged tree that is not ours is restaged from a spare leaf, never confirmed', async () => {
  const wallet = PqWallet.fromMasterSeed(seed);
  const chain = fakeChain(wallet, 1n << 63n); // leaf 63 already signed a (bad) stage
  chain.pending = { nextEpoch: 1, root: new Uint8Array(16).fill(0x42), pubSeed: wallet.keys(1).pubSeed };
  const client = new PqWalletClient(chain.conn, wallet, payer, { tracker: new MemoryLeafTracker(), ...fast });
  await client.rotateRoot();
  const stage = chain.sent[0]!.instructions.find((ix) => ix.programId.equals(wallet.programId))!;
  assert.equal(stage.data[0], Tag.RotateRoot);
  assert.notEqual(leafOf(stage.data), 63, 'leaf 63 already signed the bad stage: never re-signed');
  assert.equal(chain.epoch, 1);
  assert.ok(chain.spent === 1n, 'the new tree, confirmed by its leaf 0');
});

test('v1: stage and confirm travel in one atomic transaction', async () => {
  const wallet = PqWallet.fromMasterSeed(seed);
  const chain = fakeChain(wallet);
  const client = new PqWalletClient(chain.conn, wallet, payer, { tracker: new MemoryLeafTracker(), txFormat: 'v1', ...fast });
  const res = await client.rotateRoot();
  assert.equal(chain.sent.length, 1);
  assert.deepEqual(pqTags(chain, wallet), [Tag.RotateRoot, Tag.ConfirmRotation]);
  assert.equal(res.format, 'v1');
  assert.ok(res.txBytes > 1232 && res.txBytes <= 4096, `${res.txBytes} B`);
  assert.equal(chain.epoch, 1);
});

test('rotation refuses to sign when the wallet cannot pay the pending rent', async () => {
  const wallet = PqWallet.fromMasterSeed(seed);
  const chain = fakeChain(wallet);
  chain.walletBalance = 0;
  const tracker = new MemoryLeafTracker();
  const client = new PqWalletClient(chain.conn, wallet, payer, { tracker, ...fast });
  await assert.rejects(client.rotateRoot(), /rotation needs \d+ lamports/);
  assert.equal(chain.sent.length, 0);
  assert.deepEqual(await tracker.attempted(wallet.state.toBase58(), 0), [], 'no leaf reserved');
});

test('SR-14: rotateRoot needs a pending store and serializes concurrent calls', async () => {
  const wallet = PqWallet.fromMasterSeed(seed);
  const chain = fakeChain(wallet);
  const bare: LeafTracker = {
    attempted: async () => [],
    markAttempted: async () => undefined,
  };
  await assert.rejects(
    new PqWalletClient(chain.conn, wallet, payer, { tracker: bare, ...fast }).rotateRoot(),
    /stores the pending rotation intent \(SR-14\)/,
  );
  const tracker = new MemoryLeafTracker();
  const a = new PqWalletClient(chain.conn, wallet, payer, { tracker, ...fast });
  const b = new PqWalletClient(chain.conn, wallet, payer, { tracker, ...fast });
  const results = await Promise.allSettled([a.rotateRoot(), b.rotateRoot()]);
  const stages = chain.sent.flatMap((t) => t.instructions).filter((ix) => ix.programId.equals(wallet.programId) && ix.data[0] === Tag.RotateRoot);
  assert.equal(new Set(stages.map((ix) => leafOf(ix.data))).size, 1, 'one stage leaf for both calls');
  assert.ok(results.some((r) => r.status === 'fulfilled'));
  assert.ok(chain.epoch >= 1);
});

test('SR-16: compare-and-set reservation never hands one leaf to two hosts', async () => {
  // Host B reserves leaf 0 between host A's read and A's write.
  const shared = new MemoryKeyValueStore();
  let interleaved = false;
  const racing = (withCas: boolean): KeyValueStore => ({
    getItem: (k) => shared.getItem(k),
    setItem: (k, v) => {
      if (!interleaved) {
        interleaved = true;
        shared.setItem(k, JSON.stringify([0])); // host B's write lands first...
      }
      shared.setItem(k, v); // ...and host A's blind write erases it
    },
    ...(withCas
      ? {
          compareAndSet: (k: string, expected: string | null, next: string) => {
            if (!interleaved) {
              interleaved = true;
              shared.setItem(k, JSON.stringify([0]));
            }
            return shared.compareAndSet(k, expected, next);
          },
        }
      : {}),
  });
  const pickLowest = (attempted: number[]) => [0, 1, 2].find((l) => !attempted.includes(l)) ?? null;

  // Without compare-and-set (the v0.3.1 behavior across hosts): both get leaf 0.
  const lost = await new StorageLeafTracker(racing(false)).reserve('state', 0, pickLowest);
  assert.equal(lost, 0, 'host A also took leaf 0: the second signature on one leaf');

  shared.setItem('pqw:leaves:state:0', '');
  interleaved = false;
  const safe = await new StorageLeafTracker(racing(true)).reserve('state', 0, pickLowest);
  assert.equal(safe, 1, 'the failed compare-and-set re-reads and picks the next leaf');
  assert.equal(shared.getItem('pqw:leaves:state:0'), JSON.stringify([0, 1]));
});

test('gap 9: exposed leaves are listed and revoked on chain with expiry 0', async () => {
  const wallet = PqWallet.fromMasterSeed(seed);
  const chain = fakeChain(wallet, 0b1n);
  const tracker = new MemoryLeafTracker();
  const stateKey = wallet.state.toBase58();
  await tracker.markAttempted(stateKey, 0, 0);
  await tracker.markAttempted(stateKey, 0, 5); // failed on chain: public, not spent
  await tracker.markHistorySynced(stateKey, 0);
  const client = new PqWalletClient(chain.conn, wallet, payer, { tracker, ...fast });
  assert.deepEqual(await client.exposedLeaves(), [5]);
  await client.revokeLeaves([5]);
  const ix = chain.sent[0]!.instructions[0]!;
  assert.equal(ix.data[0], Tag.RevokeLeaves);
  assert.equal(ix.data.readBigUInt64LE(5), 0n, 'expiry 0');
  assert.equal(ix.data.readBigUInt64LE(ix.data.length - 8), 1n << 5n, 'mask');
});

test('gap 10 (v4): guardian escape refuses to sign without an opt-in or before the delay', async () => {
  const wallet = PqWallet.fromMasterSeed(seed);
  const chain = fakeChain(wallet);
  const guardian = Keypair.generate().publicKey;
  const data = Buffer.from((await chain.conn.getAccountInfo(wallet.state))!.data);
  data[1] = 4;
  guardian.toBuffer().copy(data, 88);
  const now = 1_797_379_200n;
  data.writeBigUInt64LE(now + 10n, 120);
  chain.accounts.set(wallet.state.toBase58(), { owner: wallet.programId, data, lamports: 1, executable: false });
  const clock = Buffer.alloc(40);
  clock.writeBigInt64LE(now, 32);
  const sysvarClock = 'SysvarC1ock11111111111111111111111111111111';
  chain.accounts.set(sysvarClock, { owner: wallet.programId, data: clock, lamports: 1, executable: false });
  const client = new PqWalletClient(chain.conn, wallet, payer, { tracker: new MemoryLeafTracker(), historyScan: false, ...fast });
  // No opt-in: nothing is signed (the program would refuse with EscapeDisabled).
  await assert.rejects(client.guardianEscape(), /never opted in/);
  // An opt-in made with another guardian does not count.
  const policy = Buffer.alloc(48);
  policy[0] = 0x45;
  policy[1] = 1;
  policy.writeBigUInt64LE(86_400n, 8);
  Keypair.generate().publicKey.toBuffer().copy(policy, 16);
  chain.accounts.set(wallet.escape.toBase58(), { owner: wallet.programId, data: policy, lamports: 1, executable: false });
  await assert.rejects(client.guardianEscape(), /never opted in/);
  guardian.toBuffer().copy(policy, 16);
  // Opted in, timer running: the cluster clock decides (seconds, not slots).
  chain.slot += 10_000_000;
  await assert.rejects(client.guardianEscape(), /completes at unix time/);
  assert.equal(chain.sent.length, 0);
  clock.writeBigInt64LE(now + 10n, 32);
  const res = await client.guardianEscape();
  assert.equal(res.completed, true);
  const ix = chain.sent[0]!.instructions[0]!;
  assert.equal(ix.data[0], Tag.GuardianEscape);
  assert.ok(!ix.keys.some((k) => k.isSigner), 'the guardian does not sign an escape');
});

test('SR-10: expiries are capped at the program horizon', () => {
  assert.equal(expiryFrom(1_000, 300), 1_300n);
  assert.equal(expiryFrom(1_000, 10_000_000), 1_000n + BigInt(MAX_EXPIRY_HORIZON_SLOTS));
  assert.equal(expiryFrom(1_000, 0), 1_001n);
});

test('SR-02 for v0 and v1: relay replies must keep the message and the client signatures', () => {
  const relayer = Keypair.generate();
  const guardian = Keypair.generate();
  const ix = SystemProgram.transfer({ fromPubkey: relayer.publicKey, toPubkey: guardian.publicKey, lamports: 1 });
  ix.keys.push({ pubkey: guardian.publicKey, isSigner: true, isWritable: false });
  for (const format of ['v0', 'v1'] as const) {
    const unsigned = buildTransaction([ix], { format, feePayer: relayer.publicKey, recentBlockhash: relayer.publicKey.toBase58() });
    const submitted = signTransaction(unsigned, [guardian]);
    const honest = signTransaction(submitted, [relayer]);
    const reply = { signature: bs58.encode(honest.signatures[0]!), transaction: Buffer.from(serializeTransaction(honest)).toString('base64') };
    assert.ok(verifyBuiltRelayReply(submitted, relayer.publicKey, reply).length > 0, format);

    const other = signTransaction(
      buildTransaction([SystemProgram.transfer({ fromPubkey: relayer.publicKey, toPubkey: Keypair.generate().publicKey, lamports: 9 })], {
        format,
        feePayer: relayer.publicKey,
        recentBlockhash: relayer.publicKey.toBase58(),
      }),
      [relayer],
    );
    const swapped = { signature: bs58.encode(other.signatures[0]!), transaction: Buffer.from(serializeTransaction(other)).toString('base64') };
    assert.throws(() => verifyBuiltRelayReply(submitted, relayer.publicKey, swapped), /changed the transaction message/, format);
    assert.throws(
      () => verifyBuiltRelayReply(submitted, relayer.publicKey, { ...reply, signature: bs58.encode(new Uint8Array(64).fill(1)) }),
      /reported signature/,
      format,
    );
    const forged = { ...honest, signatures: [honest.signatures[0]!, new Uint8Array(64).fill(3)] };
    const forgedReply = { signature: reply.signature, transaction: Buffer.from(serializeTransaction(forged)).toString('base64') };
    assert.throws(() => verifyBuiltRelayReply(submitted, relayer.publicKey, forgedReply), /was altered/, format);
  }
  void PublicKey;
});

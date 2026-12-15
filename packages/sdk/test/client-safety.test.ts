/**
 * Client-side one-time-key safety: atomic leaf reservation under
 * concurrency, storage failures aborting before signing, rotation intents
 * resent byte for byte, and the approval-screen instruction inspector.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { Keypair, PublicKey, SystemProgram, Transaction, TransactionInstruction, type Connection } from '@solana/web3.js';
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
  ROTATION_EXPIRY_SLOTS,
  ROTATION_LEAF,
  StorageLeafTracker,
  toHex,
  worstRisk,
  type KeyValueStore,
  type LeafTracker,
} from '../src/index.js';
import { setAuthorityIx, upgradeIx } from '../src/governance.js';

const SLOT = 1_000_000;
const tick = () => new Promise((r) => setTimeout(r, Math.random() * 3));

/** Async store with random latency, so unlocked read-modify-write would interleave. */
function slowStore(): KeyValueStore & { data: Map<string, string> } {
  const data = new Map<string, string>();
  return {
    data,
    getItem: async (k) => {
      await tick();
      return data.get(k) ?? null;
    },
    setItem: async (k, v) => {
      await tick();
      data.set(k, v);
    },
  };
}

function stateAccount(wallet: PqWallet, epoch = 0, spent = 0n): Buffer {
  const d = Buffer.alloc(128);
  d[0] = 0x50;
  d[1] = 2;
  d.writeUInt32LE(epoch, 4);
  d.writeBigUInt64LE(spent, 8);
  d.set(wallet.vaultId, 24);
  return d;
}

interface FakeChain {
  conn: Connection;
  sent: Transaction[];
  setSpent(spent: bigint): void;
  failSends: number;
  slot: number;
}

function fakeChain(wallet: PqWallet, spent = 0n): FakeChain {
  const chain = { sent: [] as Transaction[], failSends: 0, slot: SLOT, spent } as FakeChain & { spent: bigint };
  chain.setSpent = (s) => void (chain.spent = s);
  chain.conn = {
    getAccountInfo: async () => {
      await tick();
      return { owner: wallet.programId, data: stateAccount(wallet, 0, chain.spent), lamports: 1, executable: false };
    },
    getSlot: async () => chain.slot,
    getLatestBlockhash: async () => ({ blockhash: new PublicKey(new Uint8Array(32).fill(7)).toBase58(), lastValidBlockHeight: 10 }),
    sendRawTransaction: async (raw: Uint8Array) => {
      chain.sent.push(Transaction.from(raw));
      if (chain.failSends > 0) {
        chain.failSends -= 1;
        throw new Error('fetch failed: network timeout');
      }
      return 'sig' + chain.sent.length;
    },
    getSignatureStatuses: async () => ({ value: [{ confirmationStatus: 'confirmed', err: null }] }),
    getBlockHeight: async () => 1,
    getTransaction: async () => ({ slot: SLOT, meta: { computeUnitsConsumed: 1 } }),
  } as unknown as Connection;
  return chain;
}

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
  assert.equal(rot.expirySlot, BigInt(SLOT + ROTATION_EXPIRY_SLOTS));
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

test('an expired rotation intent is dropped and a fresh fallback leaf signs the retry', async () => {
  const tracker = new MemoryLeafTracker();
  const chain = fakeChain(wallet, (1n << 61n) - 1n);
  const client = new PqWalletClient(chain.conn, wallet, payer, { tracker });
  chain.failSends = 1;
  await assert.rejects(client.rotateRoot());
  chain.slot += ROTATION_EXPIRY_SLOTS + 1;
  const res = await client.rotateRoot();
  assert.equal(res.resumed, false);
  const leaf = chain.sent[1]!.instructions.at(-1)!.data.readUInt32LE(1);
  assert.equal(leaf, 61, 'leaf 63 already carries a public signature: never signed again');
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

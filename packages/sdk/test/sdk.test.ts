import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { Keypair, PublicKey, SystemProgram, Transaction, TransactionInstruction } from '@solana/web3.js';
import { getAssociatedTokenAddressSync, TOKEN_PROGRAM_ID } from '@solana/spl-token';
import { transferSolBody } from '../src/message.js';
import { u64le } from '../src/bytes.js';

const concatBody = (dest: PublicKey, lamports: bigint) => transferSolBody(dest, lamports);
import {
  AUTH_HEADER_BYTES,
  baseWWithChecksum,
  bitmaskString,
  bs58,
  decodeProgramError,
  decodeState,
  fromHex,
  adrs,
  AdrsType,
  messageDigest,
  pickNextLeaf,
  treeCtx,
  wireSize,
  PqWallet,
  remainingLeaves,
  ROTATION_LEAF,
  SIG_BYTES,
  AUTH_PATH_BYTES,
  toHex,
  TX_PACKET_LIMIT,
  verify,
  XmssKeypair,
  type Tag,
} from '../src/index.js';

interface Vector {
  epoch: number;
  leaf: number;
  expirySlot: string;
  tag: number;
  bodyHex: string;
  randomizer: string;
  pubSeed: string;
  tweakSeed: string;
  adrsChain7Step9: string;
  root: string;
  leafNode: string;
  digest: string;
  digits: number[];
  signature: string;
  authPath: string;
}

const vectors = JSON.parse(readFileSync(new URL('./vectors.json', import.meta.url), 'utf8')) as {
  masterSeed: string;
  version: number;
  programId: string;
  state: string;
  wallet: string;
  cases: Vector[];
};

test('TypeScript matches the Rust reference implementation bit for bit', () => {
  const master = fromHex(vectors.masterSeed);
  const programId = new PublicKey(fromHex(vectors.programId));
  const state = new PublicKey(fromHex(vectors.state));
  const wallet = new PublicKey(fromHex(vectors.wallet));
  assert.equal(vectors.version, 2);
  assert.equal(vectors.cases.length, 4);
  for (const c of vectors.cases) {
    const kp = XmssKeypair.fromMasterSeed(master, c.epoch, programId.toBytes());
    assert.equal(toHex(kp.pubSeed), c.pubSeed, 'pub seed');
    assert.equal(toHex(kp.ctx.seed), c.tweakSeed, 'tweak seed');
    assert.equal(toHex(adrs(AdrsType.WotsHash, 7, 9, 0, c.epoch, c.leaf, 0)), c.adrsChain7Step9, 'ADRS');
    assert.equal(toHex(kp.root), c.root, 'root');
    assert.equal(toHex(kp.leaf(c.leaf)), c.leafNode, 'leaf');
    const body = fromHex(c.bodyHex);
    const r = kp.randomizer(c.leaf, programId.toBytes(), state.toBytes(), wallet.toBytes(), u64le(BigInt(c.expirySlot)), Uint8Array.of(c.tag), body);
    assert.equal(toHex(r), c.randomizer, 'randomizer');
    const digest = messageDigest(r, programId, state, wallet, c.epoch, c.leaf, BigInt(c.expirySlot), c.tag as Tag, body);
    assert.equal(toHex(digest), c.digest, 'digest');
    assert.deepEqual(baseWWithChecksum(digest), c.digits, 'digits');
    assert.equal(toHex(kp.sign(c.leaf, digest)), c.signature, 'signature');
    assert.equal(toHex(kp.authPath(c.leaf)), c.authPath, 'auth path');
    assert.ok(verify(kp.root, kp.ctx, c.leaf, digest, fromHex(c.signature), fromHex(c.authPath)));
  }
});

test('domain separation: every context field changes the tweak seed and kills signatures', () => {
  const master = new Uint8Array(32).fill(4);
  const pid = new Uint8Array(32).fill(0xab);
  const kp = XmssKeypair.fromMasterSeed(master, 0, pid);
  const digest = new Uint8Array(16).fill(0x21);
  const sig = kp.sign(7, digest);
  const path = kp.authPath(7);
  assert.ok(verify(kp.root, kp.ctx, 7, digest, sig, path));
  const variants = [
    treeCtx(new Uint8Array(32).fill(0xcd), kp.pubSeed, kp.pubSeed, 0),
    treeCtx(pid, new Uint8Array(16).fill(1), kp.pubSeed, 0),
    treeCtx(pid, kp.pubSeed, new Uint8Array(16).fill(1), 0),
    { seed: kp.ctx.seed, epoch: 1 },
  ];
  for (const ctx of variants) assert.ok(!verify(kp.root, ctx, 7, digest, sig, path));
  // Same master seed, other deployment: different keys altogether.
  assert.notEqual(toHex(XmssKeypair.fromMasterSeed(master, 0, new Uint8Array(32)).root), toHex(kp.root));
});

test('intent digest binds program, state, wallet, epoch, leaf, expiry, tag and body', () => {
  const k = (b: number) => new PublicKey(new Uint8Array(32).fill(b));
  const body = Uint8Array.of(1, 2, 3);
  const r = new Uint8Array(16).fill(4);
  const base = toHex(messageDigest(r, k(1), k(2), k(3), 0, 1, 99n, 1, body));
  const changed = [
    messageDigest(new Uint8Array(16).fill(5), k(1), k(2), k(3), 0, 1, 99n, 1, body),
    messageDigest(r, k(9), k(2), k(3), 0, 1, 99n, 1, body),
    messageDigest(r, k(1), k(9), k(3), 0, 1, 99n, 1, body),
    messageDigest(r, k(1), k(2), k(9), 0, 1, 99n, 1, body),
    messageDigest(r, k(1), k(2), k(3), 1, 1, 99n, 1, body),
    messageDigest(r, k(1), k(2), k(3), 0, 2, 99n, 1, body),
    messageDigest(r, k(1), k(2), k(3), 0, 1, 98n, 1, body),
    messageDigest(r, k(1), k(2), k(3), 0, 1, 99n, 2, body),
    messageDigest(r, k(1), k(2), k(3), 0, 1, 99n, 1, Uint8Array.of(1, 2, 4)),
  ];
  for (const d of changed) assert.notEqual(toHex(d), base);
});

test('sign / verify round trip and rejection', () => {
  const kp = XmssKeypair.fromMasterSeed(new Uint8Array(32).fill(9));
  const digest = new Uint8Array(16).fill(0x3c);
  const sig = kp.sign(11, digest);
  const path = kp.authPath(11);
  assert.equal(sig.length, SIG_BYTES);
  assert.equal(path.length, AUTH_PATH_BYTES);
  assert.ok(verify(kp.root, kp.ctx, 11, digest, sig, path));
  const bad = digest.slice();
  bad[15] ^= 1;
  assert.ok(!verify(kp.root, kp.ctx, 11, bad, sig, path));
  assert.ok(!verify(kp.root, kp.ctx, 12, digest, sig, path));
});

test('instruction layouts and transaction sizes fit one packet', () => {
  const wallet = PqWallet.fromMasterSeed(new Uint8Array(32).fill(1));
  const payer = Keypair.generate();
  const dest = Keypair.generate().publicKey;
  const mint = Keypair.generate().publicKey;
  const blockhash = bs58.encode(new Uint8Array(32).fill(7));
  const size = (ix: TransactionInstruction) => {
    const tx = new Transaction({ feePayer: payer.publicKey, blockhash, lastValidBlockHeight: 1 }).add(ix);
    tx.sign(payer);
    return tx.serialize().length;
  };

  const sol = wallet.transferSol({ epoch: 0, expirySlot: 1_000n, leaf: 0, expirySlot: 123n, destination: dest, lamports: 1n });
  assert.equal(sol.instructionDataBytes, AUTH_HEADER_BYTES + 8);
  assert.equal(size(sol.instruction), 995);

  const destAta = getAssociatedTokenAddressSync(mint, dest, true);
  const tok = wallet.transferToken({ epoch: 0, expirySlot: 1_000n, leaf: 1, mint, destination: destAta, amount: 5n, decimals: 6 });
  assert.equal(tok.instructionDataBytes, AUTH_HEADER_BYTES + 9);
  assert.equal(size(tok.instruction), 1062);
  assert.ok(tok.instruction.keys[2]!.pubkey.equals(getAssociatedTokenAddressSync(mint, wallet.address, true, TOKEN_PROGRAM_ID)));

  const inner = SystemProgram.transfer({ fromPubkey: wallet.address, toPubkey: dest, lamports: 1 });
  const exe = wallet.execute({ epoch: 0, expirySlot: 1_000n, leaf: 2, instruction: inner });
  assert.equal(size(exe.instruction), 1005);
  assert.equal(exe.instruction.keys.filter((k) => k.isSigner).length, 0, 'wallet PDA never signs outside');

  // Protocol v3 two-phase rotation; sizes match docs/benchmarks.json.
  const rot = wallet.rotateRoot({ epoch: 0 });
  assert.equal(rot.leaf, ROTATION_LEAF);
  assert.equal(rot.nextEpoch, 1);
  assert.equal(size(rot.instruction), 1019, 'stage: + pending, wallet and system accounts');
  const conf = wallet.confirmRotation({ epoch: 0 });
  assert.equal(conf.leaf, 0);
  assert.equal(conf.epoch, 1, 'signed by the staged tree');
  assert.equal(size(conf.instruction), 954);
  const rev = wallet.revokeLeaves({ epoch: 0, leaf: 8, leaves: [9, 10] });
  assert.equal(size(rev.instruction), 896);
  assert.throws(() => wallet.revokeLeaves({ epoch: 0, leaf: 8, leaves: [63] }), /cannot revoke leaf 63/);
  const esc = wallet.guardianEscape({ epoch: 0, leaf: 9, expirySlot: 1_000n, currentGuardian: payer.publicKey });
  assert.equal(size(esc.instruction), 921, 'protocol v4: + the escape-policy account');
  assert.ok(esc.instruction.keys[1]!.pubkey.equals(wallet.escape));
  // Protocol v4 opt-in: guardian = fee payer co-signs; matches docs/benchmarks.json with a separate guardian.
  const opt = wallet.setEscapeDelay({ epoch: 0, leaf: 12, expirySlot: 1_000n, guardian: payer.publicKey, delaySecs: 86_400n });
  assert.equal(opt.instructionDataBytes, AUTH_HEADER_BYTES + 8);
  assert.equal(size(opt.instruction), 996, "1,092 B with a separate guardian (benchmarks)");
  assert.throws(() => wallet.setEscapeDelay({ epoch: 0, leaf: 12, expirySlot: 1_000n, delaySecs: 86_400n }), /needs the current guardian/);
  assert.throws(
    () => wallet.setEscapeDelay({ epoch: 0, leaf: 12, expirySlot: 1_000n, guardian: payer.publicKey, delaySecs: 3_600n }),
    /escape delay must be/,
  );
  // SR-10: actions refuse expiry 0 before signing; since v4 so does a spare-leaf stage.
  assert.throws(() => wallet.transferSol({ epoch: 0, leaf: 11, destination: dest, lamports: 1n }), /expirySlot is required/);
  assert.throws(() => wallet.rotateRoot({ epoch: 0, leaf: 62 }), /expirySlot is required/);
  assert.equal(wallet.rotateRoot({ epoch: 0, leaf: 62, expirySlot: 1_000n }).expirySlot, 1_000n);

  // Hybrid mode: guardian = fee payer costs one account-index byte...
  const hyb = wallet.transferSol({ epoch: 0, expirySlot: 1_000n, leaf: 4, destination: dest, lamports: 1n, guardian: payer.publicKey });
  assert.equal(size(hyb.instruction), 996);
  assert.ok(hyb.instruction.keys.at(-1)!.isSigner);
  // ...a separate guardian costs one key and one signature.
  const guardian = Keypair.generate();
  const hyb2 = wallet.transferSol({ epoch: 0, expirySlot: 1_000n, leaf: 5, destination: dest, lamports: 1n, guardian: guardian.publicKey });
  const tx2 = new Transaction({ feePayer: payer.publicKey, blockhash, lastValidBlockHeight: 1 }).add(hyb2.instruction);
  tx2.sign(payer, guardian);
  assert.equal(tx2.serialize().length, 1092);

  const sg = wallet.setGuardian({ epoch: 0, expirySlot: 1_000n, leaf: 6, newGuardian: payer.publicKey });
  assert.equal(sg.instructionDataBytes, AUTH_HEADER_BYTES + 32);
  assert.equal(size(sg.instruction), 921, "guardian = fee payer");
  assert.throws(() => wallet.setGuardian({ epoch: 0, expirySlot: 1_000n, leaf: 7, newGuardian: wallet.address }));

  // Unsigned (relay) transactions are sized with empty signature slots.
  const unsigned = new Transaction({ feePayer: payer.publicKey, blockhash, lastValidBlockHeight: 1 }).add(sol.instruction);
  assert.equal(wireSize(unsigned), 995);

  for (const s of [995, 1062, 1005, 1019, 954, 896, 921, 996, 1092]) assert.ok(s < TX_PACKET_LIMIT);
  assert.throws(() => wallet.execute({ epoch: 0, expirySlot: 1_000n, leaf: 3, instruction: new TransactionInstruction({ programId: wallet.programId, keys: [], data: Buffer.alloc(0) }) }));
});

test('signatures produced by PqWallet verify against the on-chain root', () => {
  const wallet = PqWallet.fromMasterSeed(new Uint8Array(32).fill(2));
  const dest = Keypair.generate().publicKey;
  const a = wallet.transferSol({ epoch: 0, expirySlot: 1_000n, leaf: 5, destination: dest, lamports: 42n });
  const kp = wallet.keys(0);
  assert.ok(verify(kp.root, kp.ctx, 5, a.digest, a.signature, a.authPath));
  // The digest commits to the wallet PDA.
  assert.equal(
    toHex(a.digest),
    toHex(messageDigest(a.randomizer, wallet.programId, wallet.state, wallet.address, 0, 5, 1_000n, 1, concatBody(dest, 42n))),
  );
  // The wallet address is derived from epoch-0 keys and never changes.
  const again = PqWallet.fromMasterSeed(new Uint8Array(32).fill(2));
  assert.ok(again.address.equals(wallet.address));
  assert.notEqual(toHex(wallet.keys(1).root), toHex(kp.root));
});

test('state decoding, bitmask helpers and leaf selection', () => {
  const data = new Uint8Array(128);
  data[0] = 0x50;
  data[1] = 2;
  const v = new DataView(data.buffer);
  v.setUint32(4, 2, true);
  v.setBigUint64(8, 0b1011n, true);
  v.setBigUint64(16, 7n, true);
  const st = decodeState(data);
  assert.equal(st.epoch, 2);
  assert.equal(st.spent, 0b1011n);
  assert.equal(st.actions, 7n);
  assert.equal(bitmaskString(st.spent).slice(0, 5), '11010');
  assert.equal(remainingLeaves(st.spent), 60);
  assert.equal(pickNextLeaf(st.spent, []), 2);
  assert.equal(pickNextLeaf(st.spent, [2, 4]), 5);
  assert.equal(pickNextLeaf((1n << 63n) - 1n, []), null, 'leaf 63 is never picked for regular actions');
  assert.equal(st.guardian, null);
  const g = Keypair.generate().publicKey;
  data.set(g.toBytes(), 88);
  assert.ok(decodeState(data).guardian?.equals(g));
  data[1] = 1;
  assert.throws(() => decodeState(data), /version/);
  assert.throws(() => decodeState(new Uint8Array(88)));
});

test('program errors are decoded from RPC messages', () => {
  assert.equal(decodeProgramError('Program failed: custom program error: 0x2')?.name, 'LeafAlreadySpent');
  assert.equal(decodeProgramError('{"InstructionError":[0,{"Custom":3}]}')?.name, 'InvalidSignature');
  assert.equal(decodeProgramError('nothing'), null);
  assert.equal(decodeProgramError('custom program error: 0xe')?.name, 'GuardianSignatureMissing');
  assert.equal(decodeProgramError('custom program error: 0xf')?.name, 'InvalidGuardian');
});

test('base58 codec matches web3.js', () => {
  for (let i = 0; i < 20; i++) {
    const pk = Keypair.generate().publicKey;
    assert.equal(bs58.encode(pk.toBytes()), pk.toBase58());
    assert.deepEqual(bs58.decode(pk.toBase58()), pk.toBytes());
  }
  assert.equal(bs58.encode(new Uint8Array([0, 0, 1])), '112');
});

test('governance: loader-v3 instruction layouts and account decoding', async () => {
  const g = await import('../src/governance.js');
  const program = Keypair.generate().publicKey;
  const wallet = PqWallet.fromMasterSeed(new Uint8Array(32).fill(3));
  const pd = g.programDataAddress(program);
  const up = g.upgradeIx(program, Keypair.generate().publicKey, Keypair.generate().publicKey, wallet.address);
  assert.deepEqual([...up.data], [3, 0, 0, 0]);
  assert.ok(up.keys[0]!.pubkey.equals(pd));
  assert.ok(up.keys[6]!.isSigner && up.keys[6]!.pubkey.equals(wallet.address));
  const set = g.setAuthorityIx(pd, wallet.address, null);
  assert.deepEqual([...set.data], [4, 0, 0, 0]);
  assert.equal(set.keys.length, 2, 'None = immutable');

  // PQ-wrapped upgrade fits in one packet with a local fee payer.
  const payer = Keypair.generate();
  const exe = wallet.execute({ epoch: 0, expirySlot: 1_000n, leaf: 0, instruction: up });
  const tx = new Transaction({ feePayer: payer.publicKey, blockhash: bs58.encode(new Uint8Array(32).fill(7)), lastValidBlockHeight: 1 }).add(exe.instruction);
  tx.sign(payer);
  assert.ok(tx.serialize().length <= TX_PACKET_LIMIT, `${tx.serialize().length} bytes`);

  const pdData = new Uint8Array(45 + 10);
  new DataView(pdData.buffer).setUint32(0, 3, true);
  new DataView(pdData.buffer).setBigUint64(4, 77n, true);
  pdData[12] = 1;
  pdData.set(wallet.address.toBytes(), 13);
  const d = g.decodeUpgradeableAccount(pdData);
  assert.equal(d.kind, 'programdata');
  if (d.kind === 'programdata') {
    assert.ok(d.authority?.equals(wallet.address));
    assert.equal(d.slot, 77n);
    assert.equal(d.elfBytes, 10);
  }
});

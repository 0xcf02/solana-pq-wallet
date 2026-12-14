import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { Keypair, PublicKey, SystemProgram, Transaction, TransactionInstruction } from '@solana/web3.js';
import { getAssociatedTokenAddressSync, TOKEN_PROGRAM_ID } from '@solana/spl-token';
import {
  AUTH_HEADER_BYTES,
  baseWWithChecksum,
  bitmaskString,
  bs58,
  decodeProgramError,
  decodeState,
  fromHex,
  messageDigest,
  pickNextLeaf,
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
  pubSeed: string;
  root: string;
  leafNode: string;
  digest: string;
  digits: number[];
  signature: string;
  authPath: string;
}

const vectors = JSON.parse(readFileSync(new URL('./vectors.json', import.meta.url), 'utf8')) as {
  masterSeed: string;
  programId: string;
  state: string;
  cases: Vector[];
};

test('TypeScript matches the Rust reference implementation bit for bit', () => {
  const master = fromHex(vectors.masterSeed);
  const programId = new PublicKey(fromHex(vectors.programId));
  const state = new PublicKey(fromHex(vectors.state));
  for (const c of vectors.cases) {
    const kp = XmssKeypair.fromMasterSeed(master, c.epoch);
    assert.equal(toHex(kp.pubSeed), c.pubSeed, 'pub seed');
    assert.equal(toHex(kp.root), c.root, 'root');
    assert.equal(toHex(kp.leaf(c.leaf)), c.leafNode, 'leaf');
    const digest = messageDigest(programId, state, c.epoch, c.leaf, BigInt(c.expirySlot), c.tag as Tag, fromHex(c.bodyHex));
    assert.equal(toHex(digest), c.digest, 'digest');
    assert.deepEqual(baseWWithChecksum(digest), c.digits, 'digits');
    assert.equal(toHex(kp.sign(c.leaf, digest)), c.signature, 'signature');
    assert.equal(toHex(kp.authPath(c.leaf)), c.authPath, 'auth path');
    assert.ok(verify(kp.root, kp.pubSeed, c.leaf, digest, fromHex(c.signature), fromHex(c.authPath)));
  }
});

test('sign / verify round trip and rejection', () => {
  const kp = XmssKeypair.fromMasterSeed(new Uint8Array(32).fill(9));
  const digest = new Uint8Array(16).fill(0x3c);
  const sig = kp.sign(11, digest);
  const path = kp.authPath(11);
  assert.equal(sig.length, SIG_BYTES);
  assert.equal(path.length, AUTH_PATH_BYTES);
  assert.ok(verify(kp.root, kp.pubSeed, 11, digest, sig, path));
  const bad = digest.slice();
  bad[15] ^= 1;
  assert.ok(!verify(kp.root, kp.pubSeed, 11, bad, sig, path));
  assert.ok(!verify(kp.root, kp.pubSeed, 12, digest, sig, path));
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

  const sol = wallet.transferSol({ epoch: 0, leaf: 0, expirySlot: 123n, destination: dest, lamports: 1n });
  assert.equal(sol.instructionDataBytes, AUTH_HEADER_BYTES + 8);
  assert.equal(size(sol.instruction), 979);

  const destAta = getAssociatedTokenAddressSync(mint, dest, true);
  const tok = wallet.transferToken({ epoch: 0, leaf: 1, mint, destination: destAta, amount: 5n, decimals: 6 });
  assert.equal(tok.instructionDataBytes, AUTH_HEADER_BYTES + 9);
  assert.equal(size(tok.instruction), 1046);
  assert.ok(tok.instruction.keys[2]!.pubkey.equals(getAssociatedTokenAddressSync(mint, wallet.address, true, TOKEN_PROGRAM_ID)));

  const inner = SystemProgram.transfer({ fromPubkey: wallet.address, toPubkey: dest, lamports: 1 });
  const exe = wallet.execute({ epoch: 0, leaf: 2, instruction: inner });
  assert.equal(size(exe.instruction), 989);
  assert.equal(exe.instruction.keys.filter((k) => k.isSigner).length, 0, 'wallet PDA never signs outside');

  const rot = wallet.rotateRoot({ epoch: 0 });
  assert.equal(rot.leaf, ROTATION_LEAF);
  assert.equal(rot.nextEpoch, 1);
  assert.equal(size(rot.instruction), 904);

  for (const s of [979, 1046, 989, 904]) assert.ok(s < TX_PACKET_LIMIT);
  assert.throws(() => wallet.execute({ epoch: 0, leaf: 3, instruction: new TransactionInstruction({ programId: wallet.programId, keys: [], data: Buffer.alloc(0) }) }));
});

test('signatures produced by PqWallet verify against the on-chain root', () => {
  const wallet = PqWallet.fromMasterSeed(new Uint8Array(32).fill(2));
  const dest = Keypair.generate().publicKey;
  const a = wallet.transferSol({ epoch: 0, leaf: 5, destination: dest, lamports: 42n });
  const kp = wallet.keys(0);
  assert.ok(verify(kp.root, kp.pubSeed, 5, a.digest, a.signature, a.authPath));
  // The wallet address is derived from epoch-0 keys and never changes.
  const again = PqWallet.fromMasterSeed(new Uint8Array(32).fill(2));
  assert.ok(again.address.equals(wallet.address));
  assert.notEqual(toHex(wallet.keys(1).root), toHex(kp.root));
});

test('state decoding, bitmask helpers and leaf selection', () => {
  const data = new Uint8Array(88);
  data[0] = 0x50;
  data[1] = 1;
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
});

test('program errors are decoded from RPC messages', () => {
  assert.equal(decodeProgramError('Program failed: custom program error: 0x2')?.name, 'LeafAlreadySpent');
  assert.equal(decodeProgramError('{"InstructionError":[0,{"Custom":3}]}')?.name, 'InvalidSignature');
  assert.equal(decodeProgramError('nothing'), null);
});

test('base58 codec matches web3.js', () => {
  for (let i = 0; i < 20; i++) {
    const pk = Keypair.generate().publicKey;
    assert.equal(bs58.encode(pk.toBytes()), pk.toBase58());
    assert.deepEqual(bs58.decode(pk.toBase58()), pk.toBytes());
  }
  assert.equal(bs58.encode(new Uint8Array([0, 0, 1])), '112');
});

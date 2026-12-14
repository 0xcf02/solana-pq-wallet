/**
 * Signed message layout (mirror of `pq_xmss::message_digest` and of each
 * instruction handler's signed body).
 *
 *   digest = Trunc16(SHA-256("SOLANA-PQ-WALLET-v1" || program_id || state_pda
 *                            || epoch_le32 || leaf_le32 || expiry_slot_le64
 *                            || tag || body))
 */
import type { PublicKey, TransactionInstruction } from '@solana/web3.js';
import { MAX_EXEC_ACCOUNTS, MESSAGE_DOMAIN, N, Tag } from './constants.js';
import { concat, sha256v, u16le, u32le, u64le } from './bytes.js';

export function messageDigest(
  programId: PublicKey,
  state: PublicKey,
  epoch: number,
  leaf: number,
  expirySlot: bigint,
  tag: Tag,
  body: Uint8Array,
): Uint8Array {
  return sha256v(
    MESSAGE_DOMAIN,
    programId.toBytes(),
    state.toBytes(),
    u32le(epoch),
    u32le(leaf),
    u64le(expirySlot),
    Uint8Array.of(tag),
    body,
  ).slice(0, N);
}

/** `destination || lamports_le64` */
export function transferSolBody(destination: PublicKey, lamports: bigint): Uint8Array {
  return concat(destination.toBytes(), u64le(lamports));
}

/** `token_program || source || mint || destination || amount_le64 || decimals` */
export function transferTokenBody(
  tokenProgram: PublicKey,
  source: PublicKey,
  mint: PublicKey,
  destination: PublicKey,
  amount: bigint,
  decimals: number,
): Uint8Array {
  return concat(
    tokenProgram.toBytes(),
    source.toBytes(),
    mint.toBytes(),
    destination.toBytes(),
    u64le(amount),
    Uint8Array.of(decimals),
  );
}

/** Account flags byte used by Execute: bit 0 writable, bit 1 signer. */
export function accountFlags(isWritable: boolean, isSigner: boolean): number {
  return (isWritable ? 1 : 0) | (isSigner ? 2 : 0);
}

/** Execute arguments (`n || flags || data_len || data`) and signed body. */
export function executeArgsAndBody(inner: TransactionInstruction): { args: Uint8Array; body: Uint8Array } {
  const n = inner.keys.length;
  if (n > MAX_EXEC_ACCOUNTS) throw new Error(`Execute supports at most ${MAX_EXEC_ACCOUNTS} inner accounts`);
  if (inner.data.length > 0xffff) throw new Error('inner instruction data too long');
  const flags = Uint8Array.from(inner.keys.map((k) => accountFlags(k.isWritable, k.isSigner)));
  const data = Uint8Array.from(inner.data);
  const len = u16le(data.length);
  const args = concat(Uint8Array.of(n), flags, len, data);
  const metas: Uint8Array[] = [];
  inner.keys.forEach((k, i) => metas.push(k.pubkey.toBytes(), Uint8Array.of(flags[i]!)));
  const body = concat(inner.programId.toBytes(), Uint8Array.of(n), ...metas, len, data);
  return { args, body };
}

/** `new_root || new_pub_seed` */
export function rotateRootBody(newRoot: Uint8Array, newPubSeed: Uint8Array): Uint8Array {
  return concat(newRoot, newPubSeed);
}

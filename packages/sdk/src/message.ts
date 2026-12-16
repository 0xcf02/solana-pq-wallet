/**
 * Signed message layout (mirror of `pq_xmss::message_digest` and of each
 * instruction handler's signed body).
 *
 *   digest = Trunc16(SHA-256("SOLANA-PQ-WALLET-v2" || R || program_id || state_pda
 *                            || wallet_pda || epoch_le32 || leaf_le32
 *                            || expiry_slot_le64 || tag || body))
 *
 * R is the 16-byte per-signature randomizer sent with the signature: it
 * turns an offline 2^64 digest-collision search by whoever composes the
 * action into a 2^128 second-preimage problem (see pq_xmss::message_digest).
 *
 * The Solana blockhash is not part of the digest: an intent can be signed on
 * an air-gapped machine and submitted later by any relayer, bounded by its
 * expiry slot and made single-use by its leaf.
 */
import type { PublicKey, TransactionInstruction } from '@solana/web3.js';
import { MAX_EXEC_ACCOUNTS, MAX_HOOK_ACCOUNTS, MESSAGE_DOMAIN, N, Tag } from './constants.js';
import { concat, sha256v, u16le, u32le, u64le } from './bytes.js';

export function messageDigest(
  randomizer: Uint8Array,
  programId: PublicKey,
  state: PublicKey,
  wallet: PublicKey,
  epoch: number,
  leaf: number,
  expirySlot: bigint,
  tag: Tag,
  body: Uint8Array,
): Uint8Array {
  if (randomizer.length !== N) throw new Error('randomizer must be 16 bytes');
  return sha256v(
    MESSAGE_DOMAIN,
    randomizer,
    programId.toBytes(),
    state.toBytes(),
    wallet.toBytes(),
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

/**
 * `TransferToken` arguments and signed body with Token-2022 transfer-hook
 * accounts: `args = amount || decimals [|| n || flags]`, body =
 * `token_program || source || mint || destination || args || hook keys`.
 * Without hooks it is byte-identical to `transferTokenBody` (protocol v2).
 */
export function transferTokenArgsAndBody(
  tokenProgram: PublicKey,
  source: PublicKey,
  mint: PublicKey,
  destination: PublicKey,
  amount: bigint,
  decimals: number,
  hooks: { pubkey: PublicKey; isWritable: boolean }[] = [],
): { args: Uint8Array; body: Uint8Array } {
  if (hooks.length > MAX_HOOK_ACCOUNTS) throw new Error(`at most ${MAX_HOOK_ACCOUNTS} transfer-hook accounts`);
  const base = concat(u64le(amount), Uint8Array.of(decimals));
  const args = hooks.length
    ? concat(base, Uint8Array.of(hooks.length), Uint8Array.from(hooks.map((h) => (h.isWritable ? 1 : 0))))
    : base;
  const body = concat(tokenProgram.toBytes(), source.toBytes(), mint.toBytes(), destination.toBytes(), args, ...hooks.map((h) => h.pubkey.toBytes()));
  return { args, body };
}

/** `mask_le64` (RevokeLeaves). */
export function revokeLeavesBody(mask: bigint): Uint8Array {
  return u64le(mask);
}

/** `current_root || current_pub_seed` (ConfirmRotation, signed by the staged tree). */
export function confirmRotationBody(currentRoot: Uint8Array, currentPubSeed: Uint8Array): Uint8Array {
  return concat(currentRoot, currentPubSeed);
}

/** `current_guardian` (GuardianEscape). */
export function guardianEscapeBody(guardian: PublicKey): Uint8Array {
  return guardian.toBytes();
}

/** `new_guardian` (32 zero bytes disables hybrid mode). */
export function setGuardianBody(newGuardian: PublicKey | null): Uint8Array {
  return newGuardian ? newGuardian.toBytes() : new Uint8Array(32);
}

/** `SetEscapeDelay` body and arguments: `delay_secs (u64 le)` (protocol v4). */
export function setEscapeDelayBody(delaySecs: bigint): Uint8Array {
  return u64le(delaySecs);
}

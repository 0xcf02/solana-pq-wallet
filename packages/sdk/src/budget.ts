/**
 * Packet-size budget of a PQ `Execute` transaction, computed before any key
 * is touched.
 *
 * `Execute` wraps exactly one inner instruction (one CPI) behind a 685-byte
 * Merkle-Winternitz authorization header, and the whole transaction must fit
 * the 1,232-byte legacy packet. Wallet screens and quote helpers use this to
 * tell, ahead of signing, whether an instruction (a DEX swap, a governance
 * call) fits at all, without spending a one-time key on a transaction that
 * would be refused for its size.
 */
import { Keypair, PublicKey, Transaction, TransactionInstruction } from '@solana/web3.js';
import { Buffer } from 'buffer';
import { AUTH_HEADER_BYTES, MAX_EXEC_ACCOUNTS, PROGRAM_ID, TX_PACKET_LIMIT } from './constants.js';
import { executeArgsAndBody } from './message.js';

export interface ExecuteBudgetInput {
  /** The instruction the wallet PDA would sign through `Execute`. */
  instruction: TransactionInstruction;
  /** Wallet PDA (any distinct key gives the same size). */
  wallet?: PublicKey;
  /** State PDA (any distinct key gives the same size). */
  state?: PublicKey;
  /** Fee payer (any distinct key gives the same size). */
  feePayer?: PublicKey;
  /** Instructions sent before the `Execute` in the same transaction. */
  pre?: TransactionInstruction[];
  /** Ed25519 co-signers besides the fee payer (hybrid guardian, new accounts). */
  extraSigners?: PublicKey[];
  programId?: PublicKey;
}

export interface ExecuteBudget {
  /** Serialized transaction size, signatures included. */
  txBytes: number;
  limit: number;
  /** `limit - txBytes` (negative when the transaction does not fit). */
  headroom: number;
  innerAccounts: number;
  maxInnerAccounts: number;
  /** Size of the `Execute` instruction data (authorization header plus wrapped instruction). */
  executeDataBytes: number;
  fits: boolean;
  /** Human-readable reasons when `fits` is false. */
  reasons: string[];
}

const placeholder = () => Keypair.generate().publicKey;

/**
 * Exact wire size of the transaction that would carry `Execute(instruction)`.
 * Signatures and the authorization header are zero-filled placeholders of
 * their real length, so the size matches the signed transaction byte for byte.
 */
export function estimateExecuteTransactionBytes(p: ExecuteBudgetInput): ExecuteBudget {
  const inner = p.instruction;
  const reasons: string[] = [];
  const wallet = p.wallet ?? placeholder();
  const state = p.state ?? placeholder();
  const feePayer = p.feePayer ?? placeholder();
  const programId = p.programId ?? PROGRAM_ID;

  // Size the wrapped instruction even when it has too many accounts, so the
  // caller sees how far over the limit it is.
  const clipped =
    inner.keys.length > MAX_EXEC_ACCOUNTS
      ? new TransactionInstruction({ programId: inner.programId, keys: inner.keys.slice(0, MAX_EXEC_ACCOUNTS), data: Buffer.from(inner.data) })
      : inner;
  const { args } = executeArgsAndBody(clipped);
  const extraFlags = inner.keys.length - clipped.keys.length;
  const executeDataBytes = AUTH_HEADER_BYTES + args.length + extraFlags;
  if (inner.keys.length > MAX_EXEC_ACCOUNTS) {
    reasons.push(`the instruction uses ${inner.keys.length} accounts; Execute wraps at most ${MAX_EXEC_ACCOUNTS}`);
  }

  const execute = new TransactionInstruction({
    programId,
    keys: [
      { pubkey: state, isSigner: false, isWritable: true },
      { pubkey: wallet, isSigner: false, isWritable: inner.keys.some((k) => k.pubkey.equals(wallet) && k.isWritable) },
      { pubkey: inner.programId, isSigner: false, isWritable: false },
      ...inner.keys.map((k) => ({ pubkey: k.pubkey, isSigner: k.isSigner && !k.pubkey.equals(wallet), isWritable: k.isWritable })),
    ],
    data: Buffer.alloc(executeDataBytes),
  });
  const tx = new Transaction({ feePayer, blockhash: PublicKey.default.toBase58(), lastValidBlockHeight: 0 });
  tx.add(...(p.pre ?? []), execute);
  for (const s of p.extraSigners ?? []) {
    if (!tx.signatures.some((x) => x.publicKey.equals(s))) tx.signatures.push({ publicKey: s, signature: null });
  }
  // Legacy wire format, counted rather than serialized (web3.js refuses to
  // serialize past 1,232 bytes, and the point is to say by how much).
  const message = tx.compileMessage();
  const sigCount = message.header.numRequiredSignatures;
  const keys = message.accountKeys.length;
  let messageBytes = 3 + shortVecLength(keys) + 32 * keys + 32 + shortVecLength(tx.instructions.length);
  for (const ix of tx.instructions) {
    messageBytes += 1 + shortVecLength(ix.keys.length) + ix.keys.length + shortVecLength(ix.data.length) + ix.data.length;
  }
  const txBytes = shortVecLength(sigCount) + 64 * sigCount + messageBytes;

  if (txBytes > TX_PACKET_LIMIT) reasons.push(`the transaction is ${txBytes} bytes, above the ${TX_PACKET_LIMIT}-byte packet limit`);
  return {
    txBytes,
    limit: TX_PACKET_LIMIT,
    headroom: TX_PACKET_LIMIT - txBytes,
    innerAccounts: inner.keys.length,
    maxInnerAccounts: MAX_EXEC_ACCOUNTS,
    executeDataBytes,
    fits: reasons.length === 0,
    reasons,
  };
}

function shortVecLength(n: number): number {
  return n < 0x80 ? 1 : n < 0x4000 ? 2 : 3;
}

/**
 * Pure (network-free) wallet model: derives keys and PDAs from a master
 * seed and builds PQ-signed instructions.
 */
import {
  PublicKey,
  SystemProgram,
  TransactionInstruction,
  type AccountMeta,
} from '@solana/web3.js';
import { getAssociatedTokenAddressSync, TOKEN_PROGRAM_ID } from '@solana/spl-token';
import { Buffer } from 'buffer';
import {
  PROGRAM_ID,
  ROTATION_LEAF,
  STATE_SEED,
  Tag,
  WALLET_SEED,
} from './constants.js';
import { concat, u32le, u64le } from './bytes.js';
import {
  executeArgsAndBody,
  messageDigest,
  rotateRootBody,
  transferSolBody,
  transferTokenBody,
} from './message.js';
import { vaultId as computeVaultId, XmssKeypair } from './xmss.js';

export interface SignedAction {
  instruction: TransactionInstruction;
  tag: Tag;
  epoch: number;
  leaf: number;
  expirySlot: bigint;
  digest: Uint8Array;
  signature: Uint8Array;
  authPath: Uint8Array;
  /** Bytes of instruction data (auth header + action arguments). */
  instructionDataBytes: number;
}

export interface AuthParams {
  /** Tree generation currently stored on chain. */
  epoch: number;
  /** One-time key to burn. */
  leaf: number;
  /** Last slot at which the intent is valid; 0n = never expires. */
  expirySlot?: bigint;
}

export function findStatePda(vaultId: Uint8Array, programId: PublicKey = PROGRAM_ID): [PublicKey, number] {
  return PublicKey.findProgramAddressSync([STATE_SEED, vaultId], programId);
}

export function findWalletPda(vaultId: Uint8Array, programId: PublicKey = PROGRAM_ID): [PublicKey, number] {
  return PublicKey.findProgramAddressSync([WALLET_SEED, vaultId], programId);
}

export class PqWallet {
  readonly programId: PublicKey;
  readonly vaultId: Uint8Array;
  /** Program-owned state PDA (root, bitmask, epoch). */
  readonly state: PublicKey;
  /** Persistent, system-owned wallet PDA: the user's address. */
  readonly address: PublicKey;
  private readonly masterSeed: Uint8Array;
  private readonly cache = new Map<number, XmssKeypair>();

  private constructor(masterSeed: Uint8Array, programId: PublicKey) {
    this.masterSeed = masterSeed;
    this.programId = programId;
    const first = this.keys(0);
    this.vaultId = computeVaultId(first.root, first.pubSeed);
    this.state = findStatePda(this.vaultId, programId)[0];
    this.address = findWalletPda(this.vaultId, programId)[0];
  }

  static fromMasterSeed(masterSeed: Uint8Array, programId: PublicKey = PROGRAM_ID): PqWallet {
    if (masterSeed.length !== 32) throw new Error('master seed must be 32 bytes');
    return new PqWallet(Uint8Array.from(masterSeed), programId);
  }

  /** Key pair of tree generation `epoch` (derived once, then cached). */
  keys(epoch: number): XmssKeypair {
    let kp = this.cache.get(epoch);
    if (!kp) {
      kp = XmssKeypair.fromMasterSeed(this.masterSeed, epoch);
      this.cache.set(epoch, kp);
    }
    return kp;
  }

  /** Associated token account owned by the wallet PDA. */
  tokenAccount(mint: PublicKey, tokenProgram: PublicKey = TOKEN_PROGRAM_ID): PublicKey {
    return getAssociatedTokenAddressSync(mint, this.address, true, tokenProgram);
  }

  initializeInstruction(payer: PublicKey): TransactionInstruction {
    const first = this.keys(0);
    return new TransactionInstruction({
      programId: this.programId,
      keys: [
        { pubkey: payer, isSigner: true, isWritable: true },
        { pubkey: this.state, isSigner: false, isWritable: true },
        { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
      ],
      data: Buffer.from(concat(Uint8Array.of(Tag.Initialize), first.root, first.pubSeed)),
    });
  }

  private authorized(
    tag: Tag,
    p: AuthParams,
    body: Uint8Array,
    args: Uint8Array,
    keys: AccountMeta[],
  ): SignedAction {
    const expirySlot = p.expirySlot ?? 0n;
    const kp = this.keys(p.epoch);
    const digest = messageDigest(this.programId, this.state, p.epoch, p.leaf, expirySlot, tag, body);
    const signature = kp.sign(p.leaf, digest);
    const authPath = kp.authPath(p.leaf);
    const data = concat(Uint8Array.of(tag), u32le(p.leaf), u64le(expirySlot), signature, authPath, args);
    return {
      instruction: new TransactionInstruction({ programId: this.programId, keys, data: Buffer.from(data) }),
      tag,
      epoch: p.epoch,
      leaf: p.leaf,
      expirySlot,
      digest,
      signature,
      authPath,
      instructionDataBytes: data.length,
    };
  }

  transferSol(p: AuthParams & { destination: PublicKey; lamports: bigint }): SignedAction {
    return this.authorized(Tag.TransferSol, p, transferSolBody(p.destination, p.lamports), u64le(p.lamports), [
      { pubkey: this.state, isSigner: false, isWritable: true },
      { pubkey: this.address, isSigner: false, isWritable: true },
      { pubkey: p.destination, isSigner: false, isWritable: true },
      { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
    ]);
  }

  /**
   * `destination` is a token account. Use `tokenAccount()` or
   * `getAssociatedTokenAddressSync` to derive it for a wallet owner.
   */
  transferToken(
    p: AuthParams & {
      mint: PublicKey;
      destination: PublicKey;
      amount: bigint;
      decimals: number;
      source?: PublicKey;
      tokenProgram?: PublicKey;
    },
  ): SignedAction {
    const tokenProgram = p.tokenProgram ?? TOKEN_PROGRAM_ID;
    const source = p.source ?? this.tokenAccount(p.mint, tokenProgram);
    const body = transferTokenBody(tokenProgram, source, p.mint, p.destination, p.amount, p.decimals);
    const args = concat(u64le(p.amount), Uint8Array.of(p.decimals));
    return this.authorized(Tag.TransferToken, p, body, args, [
      { pubkey: this.state, isSigner: false, isWritable: true },
      { pubkey: this.address, isSigner: false, isWritable: false },
      { pubkey: source, isSigner: false, isWritable: true },
      { pubkey: p.mint, isSigner: false, isWritable: false },
      { pubkey: p.destination, isSigner: false, isWritable: true },
      { pubkey: tokenProgram, isSigner: false, isWritable: false },
    ]);
  }

  /**
   * Execute any instruction with the wallet PDA as signer (DeFi, governance,
   * program upgrade authority, mint authority, ...). Every inner account,
   * privilege flag and data byte is covered by the PQ signature.
   */
  execute(p: AuthParams & { instruction: TransactionInstruction }): SignedAction {
    const inner = p.instruction;
    if (inner.programId.equals(this.programId)) throw new Error('Execute cannot call the wallet program');
    const { args, body } = executeArgsAndBody(inner);
    const walletWritable = inner.keys.some((k) => k.pubkey.equals(this.address) && k.isWritable);
    const keys: AccountMeta[] = [
      { pubkey: this.state, isSigner: false, isWritable: true },
      { pubkey: this.address, isSigner: false, isWritable: walletWritable },
      { pubkey: inner.programId, isSigner: false, isWritable: false },
      ...inner.keys.map((k) => ({
        pubkey: k.pubkey,
        // The wallet PDA signs via invoke_signed, never in the outer transaction.
        isSigner: k.isSigner && !k.pubkey.equals(this.address),
        isWritable: k.isWritable,
      })),
    ];
    return this.authorized(Tag.Execute, p, body, args, keys);
  }

  /**
   * Replace the Merkle root with the next tree generation (`epoch + 1`).
   * Uses the reserved rotation leaf by default; the wallet address is unchanged.
   */
  rotateRoot(p: Omit<AuthParams, 'leaf'> & { leaf?: number }): SignedAction & { nextEpoch: number } {
    const nextEpoch = p.epoch + 1;
    const next = this.keys(nextEpoch);
    const body = rotateRootBody(next.root, next.pubSeed);
    const action = this.authorized(
      Tag.RotateRoot,
      { ...p, leaf: p.leaf ?? ROTATION_LEAF },
      body,
      body,
      [{ pubkey: this.state, isSigner: false, isWritable: true }],
    );
    return { ...action, nextEpoch };
  }
}

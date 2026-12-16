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
  allowsNoExpiry,
  CONFIRM_LEAF,
  ESCAPE_SEED,
  MAX_ESCAPE_DELAY_SECS,
  MAX_EXPIRY_HORIZON_SLOTS,
  MIN_ESCAPE_DELAY_SECS,
  PENDING_SEED,
  PROGRAM_ID,
  ROTATION_LEAF,
  STATE_SEED,
  Tag,
  WALLET_SEED,
} from './constants.js';
import { concat, u32le, u64le } from './bytes.js';
import {
  confirmRotationBody,
  executeArgsAndBody,
  guardianEscapeBody,
  messageDigest,
  revokeLeavesBody,
  rotateRootBody,
  setEscapeDelayBody,
  setGuardianBody,
  transferSolBody,
  transferTokenArgsAndBody,
} from './message.js';
import { vaultId as computeVaultId, XmssKeypair } from './xmss.js';

export interface SignedAction {
  instruction: TransactionInstruction;
  tag: Tag;
  epoch: number;
  leaf: number;
  expirySlot: bigint;
  digest: Uint8Array;
  /** Per-signature message randomizer R (16 bytes, sent in the instruction). */
  randomizer: Uint8Array;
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
  /**
   * Last slot at which the intent is valid. Protocol v4 requires a nonzero
   * expiry at most 1,512,000 slots ahead for every action except
   * `ConfirmRotation`, `RevokeLeaves` and a `RotateRoot` signed by leaf 63
   * (SR-10); a missing or zero expiry on any other action throws before
   * anything is signed.
   */
  expirySlot?: bigint;
  /**
   * Hybrid mode: the Ed25519 guardian stored on chain. It is appended as a
   * read-only signer account (no instruction data); the transaction must
   * carry its signature. If it is the fee payer this costs one byte.
   */
  guardian?: PublicKey | null;
}

export function findStatePda(vaultId: Uint8Array, programId: PublicKey = PROGRAM_ID): [PublicKey, number] {
  return PublicKey.findProgramAddressSync([STATE_SEED, vaultId], programId);
}

export function findWalletPda(vaultId: Uint8Array, programId: PublicKey = PROGRAM_ID): [PublicKey, number] {
  return PublicKey.findProgramAddressSync([WALLET_SEED, vaultId], programId);
}

/** Pending-rotation PDA (exists between `RotateRoot` and `ConfirmRotation`). */
export function findPendingPda(vaultId: Uint8Array, programId: PublicKey = PROGRAM_ID): [PublicKey, number] {
  return PublicKey.findProgramAddressSync([PENDING_SEED, vaultId], programId);
}

/** Escape-policy PDA (protocol v4; exists while owner and guardian have opted into the escape). */
export function findEscapePda(vaultId: Uint8Array, programId: PublicKey = PROGRAM_ID): [PublicKey, number] {
  return PublicKey.findProgramAddressSync([ESCAPE_SEED, vaultId], programId);
}

/** Program-side expiry rule (mirror of `policy::check_expiry`), checked before signing. */
export function checkExpiryPolicy(tag: Tag, expirySlot: bigint, leaf = 0): void {
  if (expirySlot === 0n) {
    if (!allowsNoExpiry(tag, leaf)) {
      throw new Error(
        'expirySlot is required: protocol v4 rejects expiry 0 except for ConfirmRotation, RevokeLeaves and a leaf-63 RotateRoot (SR-10)',
      );
    }
    return;
  }
  if (expirySlot < 0n || expirySlot > 0xffffffffffffffffn) throw new Error('expirySlot out of range');
}

/** Expiry slot `slots` ahead of `currentSlot`, capped at the program's horizon. */
export function expiryFrom(currentSlot: number | bigint, slots: number): bigint {
  const ahead = Math.min(Math.max(1, slots), MAX_EXPIRY_HORIZON_SLOTS);
  return BigInt(currentSlot) + BigInt(ahead);
}

export class PqWallet {
  readonly programId: PublicKey;
  readonly vaultId: Uint8Array;
  /** Program-owned state PDA (root, bitmask, epoch). */
  readonly state: PublicKey;
  /** Persistent, system-owned wallet PDA: the user's address. */
  readonly address: PublicKey;
  /** Pending-rotation PDA (protocol v3 two-phase rotation). */
  readonly pending: PublicKey;
  /** Escape-policy PDA (protocol v4 guardian-escape opt-in). */
  readonly escape: PublicKey;
  private readonly masterSeed: Uint8Array;
  private readonly cache = new Map<number, XmssKeypair>();

  private constructor(masterSeed: Uint8Array, programId: PublicKey) {
    this.masterSeed = masterSeed;
    this.programId = programId;
    const first = this.keys(0);
    this.vaultId = computeVaultId(first.root, first.pubSeed);
    this.state = findStatePda(this.vaultId, programId)[0];
    this.address = findWalletPda(this.vaultId, programId)[0];
    this.pending = findPendingPda(this.vaultId, programId)[0];
    this.escape = findEscapePda(this.vaultId, programId)[0];
  }

  static fromMasterSeed(masterSeed: Uint8Array, programId: PublicKey = PROGRAM_ID): PqWallet {
    if (masterSeed.length !== 32) throw new Error('master seed must be 32 bytes');
    return new PqWallet(Uint8Array.from(masterSeed), programId);
  }

  /** Key pair of tree generation `epoch` (derived once, then cached). */
  keys(epoch: number): XmssKeypair {
    let kp = this.cache.get(epoch);
    if (!kp) {
      kp = XmssKeypair.fromMasterSeed(this.masterSeed, epoch, this.programId.toBytes());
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
    checkExpiryPolicy(tag, expirySlot, p.leaf);
    const kp = this.keys(p.epoch);
    const randomizer = kp.randomizer(
      p.leaf,
      this.programId.toBytes(),
      this.state.toBytes(),
      this.address.toBytes(),
      u64le(expirySlot),
      Uint8Array.of(tag),
      body,
    );
    const digest = messageDigest(randomizer, this.programId, this.state, this.address, p.epoch, p.leaf, expirySlot, tag, body);
    const signature = kp.sign(p.leaf, digest);
    const authPath = kp.authPath(p.leaf);
    const data = concat(Uint8Array.of(tag), u32le(p.leaf), u64le(expirySlot), randomizer, signature, authPath, args);
    if (p.guardian) keys = [...keys, { pubkey: p.guardian, isSigner: true, isWritable: false }];
    return {
      instruction: new TransactionInstruction({ programId: this.programId, keys, data: Buffer.from(data) }),
      tag,
      epoch: p.epoch,
      leaf: p.leaf,
      expirySlot,
      digest,
      randomizer,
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
      /**
       * Token-2022 transfer-hook accounts in the order `TransferChecked`
       * expects them (the extra accounts the hook's validation account
       * lists, the hook program, the validation account). Each account and
       * its writability is signed.
       */
      hookAccounts?: { pubkey: PublicKey; isWritable: boolean }[];
    },
  ): SignedAction {
    const tokenProgram = p.tokenProgram ?? TOKEN_PROGRAM_ID;
    const source = p.source ?? this.tokenAccount(p.mint, tokenProgram);
    const hooks = p.hookAccounts ?? [];
    const { args, body } = transferTokenArgsAndBody(tokenProgram, source, p.mint, p.destination, p.amount, p.decimals, hooks);
    return this.authorized(Tag.TransferToken, p, body, args, [
      { pubkey: this.state, isSigner: false, isWritable: true },
      { pubkey: this.address, isSigner: false, isWritable: false },
      { pubkey: source, isSigner: false, isWritable: true },
      { pubkey: p.mint, isSigner: false, isWritable: false },
      { pubkey: p.destination, isSigner: false, isWritable: true },
      { pubkey: tokenProgram, isSigner: false, isWritable: false },
      ...hooks.map((h) => ({ pubkey: h.pubkey, isSigner: false, isWritable: h.isWritable })),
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
   * Stage the next tree generation (`epoch + 1`): step 1 of the protocol v3
   * rotation. The pending account's rent (about 0.0012 SOL) comes from the
   * wallet PDA and returns to it on confirmation. Uses the reserved rotation
   * leaf by default; the wallet address is unchanged.
   */
  rotateRoot(p: Omit<AuthParams, 'leaf'> & { leaf?: number }): SignedAction & { nextEpoch: number } {
    const nextEpoch = p.epoch + 1;
    const next = this.keys(nextEpoch);
    const body = rotateRootBody(next.root, next.pubSeed);
    const action = this.authorized(Tag.RotateRoot, { ...p, leaf: p.leaf ?? ROTATION_LEAF }, body, body, [
      { pubkey: this.state, isSigner: false, isWritable: true },
      { pubkey: this.pending, isSigner: false, isWritable: true },
      { pubkey: this.address, isSigner: false, isWritable: true },
      { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
    ]);
    return { ...action, nextEpoch };
  }

  /**
   * Install the staged tree: step 2 of the rotation (SR-11). Signed by
   * `leaf` (default 0) of tree `epoch + 1` over the current tree's
   * `root || pub_seed`, so it proves the owner can sign under the new tree.
   * `epoch` is the tree installed now. Expiry 0 keeps retries byte-identical.
   */
  confirmRotation(p: Omit<AuthParams, 'leaf'> & { leaf?: number }): SignedAction & { nextEpoch: number } {
    const current = this.keys(p.epoch);
    const nextEpoch = p.epoch + 1;
    const body = confirmRotationBody(current.root, current.pubSeed);
    const action = this.authorized(Tag.ConfirmRotation, { ...p, epoch: nextEpoch, leaf: p.leaf ?? CONFIRM_LEAF }, body, new Uint8Array(0), [
      { pubkey: this.state, isSigner: false, isWritable: true },
      { pubkey: this.pending, isSigner: false, isWritable: true },
      { pubkey: this.address, isSigner: false, isWritable: true },
    ]);
    return { ...action, nextEpoch };
  }

  /**
   * Burn the leaves in `leaves` (gap 9): signatures that became public
   * without landing can then never land, on any device. Leaf 63 cannot be
   * revoked. The signing leaf is burned too.
   */
  revokeLeaves(p: AuthParams & { leaves: number[] }): SignedAction {
    let mask = 0n;
    for (const l of p.leaves) {
      if (!Number.isInteger(l) || l < 0 || l >= ROTATION_LEAF) throw new Error(`cannot revoke leaf ${l}`);
      mask |= 1n << BigInt(l);
    }
    if (mask === 0n) throw new Error('nothing to revoke');
    const body = revokeLeavesBody(mask);
    return this.authorized(Tag.RevokeLeaves, p, body, body, [{ pubkey: this.state, isSigner: false, isWritable: true }]);
  }

  /**
   * Guardian escape (gap 10): PQ-only, and only on a wallet whose owner and
   * current guardian opted in with `setEscapeDelay` (protocol v4). The first
   * call starts a timer of the opted-in delay in cluster seconds, a second
   * call (another leaf) after it removes the guardian. Any action the
   * guardian co-signs in between cancels it. `currentGuardian` is the
   * guardian on chain; the guardian does not sign.
   */
  guardianEscape(p: Omit<AuthParams, 'guardian'> & { currentGuardian: PublicKey }): SignedAction {
    const body = guardianEscapeBody(p.currentGuardian);
    return this.authorized(Tag.GuardianEscape, { ...p, guardian: null }, body, new Uint8Array(0), [
      { pubkey: this.state, isSigner: false, isWritable: true },
      { pubkey: this.escape, isSigner: false, isWritable: false },
    ]);
  }

  /**
   * Opt into the guardian escape with `delaySecs` (1 to 365 days), change
   * the delay, or turn the escape off with 0 (protocol v4). Needs the PQ
   * signature and the current guardian's co-signature (`guardian`); the
   * wallet pays the policy account's rent and gets it back when the escape
   * is turned off. With the escape on, the PQ seed alone can remove the
   * guardian after `delaySecs` without a guardian co-signed action: run a
   * watcher (`watchWalletEvents`, `scripts/escape-watch.ts`) that alerts the
   * guardian when an escape starts.
   */
  setEscapeDelay(p: AuthParams & { delaySecs: bigint }): SignedAction {
    if (!p.guardian) throw new Error('setEscapeDelay needs the current guardian: a wallet without a guardian has nothing to escape from');
    const d = p.delaySecs;
    if (d !== 0n && (d < BigInt(MIN_ESCAPE_DELAY_SECS) || d > BigInt(MAX_ESCAPE_DELAY_SECS))) {
      throw new Error(`escape delay must be 0 or between ${MIN_ESCAPE_DELAY_SECS} and ${MAX_ESCAPE_DELAY_SECS} seconds`);
    }
    const body = setEscapeDelayBody(d);
    return this.authorized(Tag.SetEscapeDelay, p, body, body, [
      { pubkey: this.state, isSigner: false, isWritable: true },
      { pubkey: this.escape, isSigner: false, isWritable: true },
      { pubkey: this.address, isSigner: false, isWritable: true },
      { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
    ]);
  }

  /**
   * Enable, change or disable (`newGuardian = null`) hybrid mode. The new
   * guardian must co-sign (proof of possession); the current guardian, if
   * any, is passed as `guardian` and must co-sign too.
   */
  setGuardian(p: AuthParams & { newGuardian: PublicKey | null }): SignedAction {
    if (p.newGuardian && (p.newGuardian.equals(this.address) || p.newGuardian.equals(this.state))) {
      throw new Error('the guardian cannot be the wallet or state PDA');
    }
    const body = setGuardianBody(p.newGuardian);
    const keys: AccountMeta[] = [{ pubkey: this.state, isSigner: false, isWritable: true }];
    if (p.newGuardian && !p.guardian?.equals(p.newGuardian)) {
      keys.push({ pubkey: p.newGuardian, isSigner: true, isWritable: false });
    }
    return this.authorized(Tag.SetGuardian, p, body, body, keys);
  }
}

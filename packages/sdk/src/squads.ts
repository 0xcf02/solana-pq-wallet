// SPDX-License-Identifier: Apache-2.0
/**
 * Squads v4 composition (gaps 2, 4 and 10): instruction builders for a
 * Squads multisig whose members are PQ wallet PDAs (each Squads call wrapped
 * in a PQ-signed `Execute`), and for a Squads vault acting as a PQ wallet's
 * hybrid guardian.
 *
 * Built from the Squads v4 IDL and sources (program
 * SQDS4ep65T869zMMBKyuUq6aD6EgTu8psMjkvj52pCf, immutable on mainnet). The
 * bytes match the Rust builders that `tests/integration/tests/squads.rs`
 * executes against the real program (`test/squads-vectors.json`).
 *
 * Squads accepts any signer as a member: `proposal_approve` takes the member
 * as a writable `Signer`, `vault_transaction_execute` as a `Signer`. A PQ
 * wallet PDA signs them only through `Execute`, so every approval is a PQ
 * signature.
 */
import { PublicKey, SystemProgram, TransactionInstruction, type AccountMeta } from '@solana/web3.js';
import { Buffer } from 'buffer';
import { concat, sha256v, u16le, u32le, u64le } from './bytes.js';
import { compileKeys } from './tx-format.js';
import { MAX_EXPIRY_HORIZON_SLOTS } from './constants.js';

export const SQUADS_V4_PROGRAM_ID = new PublicKey('SQDS4ep65T869zMMBKyuUq6aD6EgTu8psMjkvj52pCf');
/** Permission bits: Initiate | Vote | Execute. */
export const SQUADS_PERMISSIONS_ALL = 0b111;

const enc = new TextEncoder();
const seed = (s: string) => enc.encode(s);

/** Anchor instruction discriminator: `sha256("global:" + name)[..8]`. */
export function squadsDiscriminator(name: string): Uint8Array {
  return sha256v(seed(`global:${name}`)).slice(0, 8);
}

export function squadsProgramConfigPda(programId = SQUADS_V4_PROGRAM_ID): PublicKey {
  return PublicKey.findProgramAddressSync([seed('multisig'), seed('program_config')], programId)[0];
}
export function squadsMultisigPda(createKey: PublicKey, programId = SQUADS_V4_PROGRAM_ID): PublicKey {
  return PublicKey.findProgramAddressSync([seed('multisig'), seed('multisig'), createKey.toBytes()], programId)[0];
}
export function squadsVaultPda(multisig: PublicKey, index = 0, programId = SQUADS_V4_PROGRAM_ID): PublicKey {
  return PublicKey.findProgramAddressSync([seed('multisig'), multisig.toBytes(), seed('vault'), Uint8Array.of(index)], programId)[0];
}
export function squadsTransactionPda(multisig: PublicKey, index: bigint, programId = SQUADS_V4_PROGRAM_ID): PublicKey {
  return PublicKey.findProgramAddressSync([seed('multisig'), multisig.toBytes(), seed('transaction'), u64le(index)], programId)[0];
}
export function squadsProposalPda(multisig: PublicKey, index: bigint, programId = SQUADS_V4_PROGRAM_ID): PublicKey {
  return PublicKey.findProgramAddressSync(
    [seed('multisig'), multisig.toBytes(), seed('transaction'), u64le(index), seed('proposal')],
    programId,
  )[0];
}

/** Treasury recorded in the ProgramConfig account (offset 48). */
export function squadsTreasuryFromConfig(data: Uint8Array): PublicKey {
  return new PublicKey(data.slice(48, 80));
}

/** `multisig_create_v2`: an autonomous multisig (no config authority). */
export function squadsMultisigCreateIx(p: {
  treasury: PublicKey;
  createKey: PublicKey;
  creator: PublicKey;
  members: PublicKey[];
  threshold: number;
  timeLockSeconds: number;
  programId?: PublicKey;
}): TransactionInstruction {
  const programId = p.programId ?? SQUADS_V4_PROGRAM_ID;
  const data = concat(
    squadsDiscriminator('multisig_create_v2'),
    Uint8Array.of(0),
    u16le(p.threshold),
    u32le(p.members.length),
    ...p.members.map((m) => concat(m.toBytes(), Uint8Array.of(SQUADS_PERMISSIONS_ALL))),
    u32le(p.timeLockSeconds),
    Uint8Array.of(0, 0),
  );
  return new TransactionInstruction({
    programId,
    keys: [
      { pubkey: squadsProgramConfigPda(programId), isSigner: false, isWritable: false },
      { pubkey: p.treasury, isSigner: false, isWritable: true },
      { pubkey: squadsMultisigPda(p.createKey, programId), isSigner: false, isWritable: true },
      { pubkey: p.createKey, isSigner: true, isWritable: false },
      { pubkey: p.creator, isSigner: true, isWritable: true },
      { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
    ],
    data: Buffer.from(data),
  });
}

/**
 * Compile `instructions`, with the vault as their only signer, into a Squads
 * `TransactionMessage` (account ordering of Rust `solana-message`), plus the
 * remaining accounts `vault_transaction_execute` expects.
 */
export function squadsVaultMessage(vault: PublicKey, instructions: TransactionInstruction[]): { message: Uint8Array; remaining: AccountMeta[] } {
  const c = compileKeys(vault, instructions);
  const [signers, roSigned, roUnsigned] = c.header;
  const n = c.keys.length;
  const message = concat(
    Uint8Array.of(signers, signers - roSigned, n - signers - roUnsigned, n),
    ...c.keys.map((k) => k.toBytes()),
    Uint8Array.of(c.instructions.length),
    ...c.instructions.map((ix) => concat(Uint8Array.of(ix.programIndex, ix.accounts.length), Uint8Array.from(ix.accounts), u16le(ix.data.length), ix.data)),
    Uint8Array.of(0),
  );
  const writable = (i: number) => (i < signers ? i < signers - roSigned : i < n - roUnsigned);
  const remaining = c.keys.map((k, i) => ({ pubkey: k, isSigner: false, isWritable: writable(i) }));
  return { message, remaining };
}

export function squadsVaultTransactionCreateIx(p: {
  multisig: PublicKey;
  index: bigint;
  creator: PublicKey;
  rentPayer: PublicKey;
  message: Uint8Array;
  vaultIndex?: number;
  programId?: PublicKey;
}): TransactionInstruction {
  const programId = p.programId ?? SQUADS_V4_PROGRAM_ID;
  const data = concat(
    squadsDiscriminator('vault_transaction_create'),
    Uint8Array.of(p.vaultIndex ?? 0, 0),
    u32le(p.message.length),
    p.message,
    Uint8Array.of(0),
  );
  return new TransactionInstruction({
    programId,
    keys: [
      { pubkey: p.multisig, isSigner: false, isWritable: true },
      { pubkey: squadsTransactionPda(p.multisig, p.index, programId), isSigner: false, isWritable: true },
      { pubkey: p.creator, isSigner: true, isWritable: false },
      { pubkey: p.rentPayer, isSigner: true, isWritable: true },
      { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
    ],
    data: Buffer.from(data),
  });
}

export function squadsProposalCreateIx(p: { multisig: PublicKey; index: bigint; creator: PublicKey; rentPayer: PublicKey; programId?: PublicKey }): TransactionInstruction {
  const programId = p.programId ?? SQUADS_V4_PROGRAM_ID;
  return new TransactionInstruction({
    programId,
    keys: [
      { pubkey: p.multisig, isSigner: false, isWritable: false },
      { pubkey: squadsProposalPda(p.multisig, p.index, programId), isSigner: false, isWritable: true },
      { pubkey: p.creator, isSigner: true, isWritable: false },
      { pubkey: p.rentPayer, isSigner: true, isWritable: true },
      { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
    ],
    data: Buffer.from(concat(squadsDiscriminator('proposal_create'), u64le(p.index), Uint8Array.of(0))),
  });
}

export function squadsProposalApproveIx(p: { multisig: PublicKey; index: bigint; member: PublicKey; programId?: PublicKey }): TransactionInstruction {
  const programId = p.programId ?? SQUADS_V4_PROGRAM_ID;
  return new TransactionInstruction({
    programId,
    keys: [
      { pubkey: p.multisig, isSigner: false, isWritable: false },
      { pubkey: p.member, isSigner: true, isWritable: true },
      { pubkey: squadsProposalPda(p.multisig, p.index, programId), isSigner: false, isWritable: true },
    ],
    data: Buffer.from(concat(squadsDiscriminator('proposal_approve'), Uint8Array.of(0))),
  });
}

export function squadsVaultTransactionExecuteIx(p: {
  multisig: PublicKey;
  index: bigint;
  member: PublicKey;
  remaining: AccountMeta[];
  programId?: PublicKey;
}): TransactionInstruction {
  const programId = p.programId ?? SQUADS_V4_PROGRAM_ID;
  return new TransactionInstruction({
    programId,
    keys: [
      { pubkey: p.multisig, isSigner: false, isWritable: false },
      { pubkey: squadsProposalPda(p.multisig, p.index, programId), isSigner: false, isWritable: true },
      { pubkey: squadsTransactionPda(p.multisig, p.index, programId), isSigner: false, isWritable: false },
      { pubkey: p.member, isSigner: true, isWritable: false },
      ...p.remaining,
    ],
    data: Buffer.from(squadsDiscriminator('vault_transaction_execute')),
  });
}

/** Squads `Multisig` account: the next transaction index (offset 8+32+32+2+4 = 78). */
export function squadsTransactionIndex(multisigData: Uint8Array): bigint {
  return new DataView(multisigData.buffer, multisigData.byteOffset, multisigData.byteLength).getBigUint64(78, true);
}

/**
 * Slot duration assumed when a Squads time lock (seconds) is converted into a
 * PQ expiry (slots): below the 400 ms target on purpose, because faster slots
 * would make the expiry arrive before the time lock ends.
 */
export const SQUADS_GUARDIAN_SLOT_MS = 350;

/**
 * Expiry for a PQ action that a Squads vault co-signs as guardian (second
 * review, item 10). The PQ-signed instruction is stored in the Squads
 * transaction account when it is proposed, so its signature is public from
 * then on; it must execute after approvals and the time lock but before its
 * expiry, or it fails with `SignatureExpired` and its leaf must be revoked
 * (another Squads proposal). The expiry covers `timeLockSeconds` plus
 * `votingWindowSeconds` at `SQUADS_GUARDIAN_SLOT_MS` per slot, and must fit
 * the program's 1,512,000-slot horizon: about 6.1 days of time lock plus
 * voting in total. Throws if it does not.
 */
export function squadsGuardianExpiry(p: { currentSlot: number | bigint; timeLockSeconds: number; votingWindowSeconds: number }): bigint {
  const secs = p.timeLockSeconds + p.votingWindowSeconds;
  if (!Number.isFinite(secs) || secs < 0) throw new Error('time lock and voting window must be non-negative seconds');
  const slots = Math.ceil((secs * 1000) / SQUADS_GUARDIAN_SLOT_MS);
  if (slots > MAX_EXPIRY_HORIZON_SLOTS) {
    throw new Error(
      `time lock + voting window (${secs} s, ${slots} slots at ${SQUADS_GUARDIAN_SLOT_MS} ms) exceed the ${MAX_EXPIRY_HORIZON_SLOTS}-slot expiry horizon: ` +
        'a PQ action co-signed by this Squads vault would always expire before it could execute',
    );
  }
  return BigInt(p.currentSlot) + BigInt(Math.max(1, slots));
}

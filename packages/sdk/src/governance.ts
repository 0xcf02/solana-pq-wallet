// SPDX-License-Identifier: BUSL-1.1
// Copyright (c) 2026 0xcf02. Licensed under the Business Source License 1.1
// (see LICENSE-BSL at the repository root). Change Date: 2030-12-16.
// Change License: Apache-2.0.
/**
 * Post-quantum program governance: a Solana PQ Wallet PDA as the
 * `BPFLoaderUpgradeable` (loader-v3) upgrade authority of a program.
 *
 * Once the authority is the wallet PDA, the program can only be upgraded,
 * frozen or handed over by a Merkle-Winternitz signature verified on chain
 * (plus the guardian's Ed25519 signature in hybrid mode). The Ed25519 key
 * that deployed it no longer has any power over it.
 *
 *   import { PqUpgradeAuthority } from '@0xcf02/solana-pq/governance';
 */
import {
  PublicKey,
  SystemProgram,
  SYSVAR_CLOCK_PUBKEY,
  SYSVAR_RENT_PUBKEY,
  TransactionInstruction,
  type Connection,
} from '@solana/web3.js';
import { Buffer } from 'buffer';
import type { PqWalletClient, SendResult } from './client.js';

export const LOADER_V3_ID = new PublicKey('BPFLoaderUpgradeab1e11111111111111111111111');
/** Buffer account header: tag (u32) + Option<authority>. */
export const BUFFER_METADATA_BYTES = 37;
/** Program account size. */
export const PROGRAM_ACCOUNT_BYTES = 36;
/** ProgramData header: tag (u32) + slot (u64) + Option<authority>. */
export const PROGRAMDATA_METADATA_BYTES = 45;
/** Bytes of ELF that fit in one `Write` transaction. */
export const WRITE_CHUNK_BYTES = 950;

const u32 = (n: number) => {
  const b = Buffer.alloc(4);
  b.writeUInt32LE(n);
  return b;
};
const u64 = (n: number | bigint) => {
  const b = Buffer.alloc(8);
  b.writeBigUInt64LE(BigInt(n));
  return b;
};

export function programDataAddress(program: PublicKey): PublicKey {
  return PublicKey.findProgramAddressSync([program.toBytes()], LOADER_V3_ID)[0];
}

/** `InitializeBuffer`: the authority does not sign, so it can be a PDA. */
export function initializeBufferIx(buffer: PublicKey, authority: PublicKey): TransactionInstruction {
  return new TransactionInstruction({
    programId: LOADER_V3_ID,
    keys: [
      { pubkey: buffer, isSigner: false, isWritable: true },
      { pubkey: authority, isSigner: false, isWritable: false },
    ],
    data: u32(0),
  });
}

/** System `CreateAccount` for a loader-v3 buffer holding `elfBytes`. */
export function createBufferAccountIx(payer: PublicKey, buffer: PublicKey, elfBytes: number, lamports: number): TransactionInstruction {
  return SystemProgram.createAccount({
    fromPubkey: payer,
    newAccountPubkey: buffer,
    lamports,
    space: BUFFER_METADATA_BYTES + elfBytes,
    programId: LOADER_V3_ID,
  });
}

export function writeBufferIx(buffer: PublicKey, authority: PublicKey, offset: number, bytes: Uint8Array): TransactionInstruction {
  return new TransactionInstruction({
    programId: LOADER_V3_ID,
    keys: [
      { pubkey: buffer, isSigner: false, isWritable: true },
      { pubkey: authority, isSigner: true, isWritable: false },
    ],
    data: Buffer.concat([u32(1), u32(offset), u64(bytes.length), Buffer.from(bytes)]),
  });
}

export function deployWithMaxDataLenIx(p: {
  payer: PublicKey;
  program: PublicKey;
  buffer: PublicKey;
  authority: PublicKey;
  maxDataLen: number;
}): TransactionInstruction {
  return new TransactionInstruction({
    programId: LOADER_V3_ID,
    keys: [
      { pubkey: p.payer, isSigner: true, isWritable: true },
      { pubkey: programDataAddress(p.program), isSigner: false, isWritable: true },
      { pubkey: p.program, isSigner: false, isWritable: true },
      { pubkey: p.buffer, isSigner: false, isWritable: true },
      { pubkey: SYSVAR_RENT_PUBKEY, isSigner: false, isWritable: false },
      { pubkey: SYSVAR_CLOCK_PUBKEY, isSigner: false, isWritable: false },
      { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
      { pubkey: p.authority, isSigner: true, isWritable: false },
    ],
    data: Buffer.concat([u32(2), u64(p.maxDataLen)]),
  });
}

/** `Upgrade` `program` from `buffer`; the rent of the buffer goes to `spill`. */
export function upgradeIx(program: PublicKey, buffer: PublicKey, spill: PublicKey, authority: PublicKey): TransactionInstruction {
  return new TransactionInstruction({
    programId: LOADER_V3_ID,
    keys: [
      { pubkey: programDataAddress(program), isSigner: false, isWritable: true },
      { pubkey: program, isSigner: false, isWritable: true },
      { pubkey: buffer, isSigner: false, isWritable: true },
      { pubkey: spill, isSigner: false, isWritable: true },
      { pubkey: SYSVAR_RENT_PUBKEY, isSigner: false, isWritable: false },
      { pubkey: SYSVAR_CLOCK_PUBKEY, isSigner: false, isWritable: false },
      { pubkey: authority, isSigner: true, isWritable: false },
    ],
    data: u32(3),
  });
}

/**
 * `SetAuthority` on a ProgramData or buffer account. `newAuthority = null`
 * makes a program immutable (not allowed for buffers).
 */
export function setAuthorityIx(account: PublicKey, current: PublicKey, newAuthority: PublicKey | null): TransactionInstruction {
  const keys = [
    { pubkey: account, isSigner: false, isWritable: true },
    { pubkey: current, isSigner: true, isWritable: false },
  ];
  if (newAuthority) keys.push({ pubkey: newAuthority, isSigner: false, isWritable: false });
  return new TransactionInstruction({ programId: LOADER_V3_ID, keys, data: u32(4) });
}

/** `Close` a buffer (or a program, with `program`) and send its lamports to `recipient`. */
export function closeIx(account: PublicKey, recipient: PublicKey, authority: PublicKey, program?: PublicKey): TransactionInstruction {
  const keys = [
    { pubkey: account, isSigner: false, isWritable: true },
    { pubkey: recipient, isSigner: false, isWritable: true },
    { pubkey: authority, isSigner: true, isWritable: false },
  ];
  if (program) keys.push({ pubkey: program, isSigner: false, isWritable: true });
  return new TransactionInstruction({ programId: LOADER_V3_ID, keys, data: u32(5) });
}

export type UpgradeableAccount =
  | { kind: 'uninitialized' }
  | { kind: 'buffer'; authority: PublicKey | null }
  | { kind: 'program'; programData: PublicKey }
  | { kind: 'programdata'; slot: bigint; authority: PublicKey | null; elfBytes: number };

export function decodeUpgradeableAccount(data: Uint8Array): UpgradeableAccount {
  const v = new DataView(data.buffer, data.byteOffset, data.byteLength);
  const tag = v.getUint32(0, true);
  const opt = (at: number) => (data[at] === 1 ? new PublicKey(data.slice(at + 1, at + 33)) : null);
  switch (tag) {
    case 0:
      return { kind: 'uninitialized' };
    case 1:
      return { kind: 'buffer', authority: opt(4) };
    case 2:
      return { kind: 'program', programData: new PublicKey(data.slice(4, 36)) };
    case 3:
      return {
        kind: 'programdata',
        slot: v.getBigUint64(4, true),
        authority: opt(12),
        elfBytes: data.length - PROGRAMDATA_METADATA_BYTES,
      };
    default:
      throw new Error(`unknown loader-v3 account tag ${tag}`);
  }
}

export interface ProgramGovernance {
  program: PublicKey;
  programData: PublicKey;
  /** Current upgrade authority, or null if the program is immutable. */
  authority: PublicKey | null;
  /** Slot of the last deployment or upgrade. */
  lastDeploySlot: bigint;
  elfBytes: number;
}

export async function fetchProgramGovernance(connection: Connection, program: PublicKey): Promise<ProgramGovernance> {
  const programData = programDataAddress(program);
  const acc = await connection.getAccountInfo(programData);
  if (!acc || !acc.owner.equals(LOADER_V3_ID)) throw new Error(`${program.toBase58()} is not a loader-v3 program`);
  const d = decodeUpgradeableAccount(acc.data);
  if (d.kind !== 'programdata') throw new Error('unexpected ProgramData layout');
  return { program, programData, authority: d.authority, lastDeploySlot: d.slot, elfBytes: d.elfBytes };
}

/**
 * Upgrade-authority operations of a program governed by a PQ wallet. Every
 * call spends one one-time key and is wrapped by the wallet's `Execute`, so
 * the PQ signature covers the loader instruction byte for byte (program,
 * buffer, spill account, new authority).
 */
export class PqUpgradeAuthority {
  constructor(readonly client: PqWalletClient) {}

  /** The wallet PDA that must hold the upgrade authority. */
  get authority(): PublicKey {
    return this.client.wallet.address;
  }

  async status(program: PublicKey): Promise<ProgramGovernance & { governedByThisWallet: boolean }> {
    const g = await fetchProgramGovernance(this.client.connection, program);
    return { ...g, governedByThisWallet: g.authority?.equals(this.authority) ?? false };
  }

  /** Upgrade `program` from a buffer whose authority is also this wallet. */
  upgrade(program: PublicKey, buffer: PublicKey, spill: PublicKey): Promise<SendResult> {
    return this.client.execute(upgradeIx(program, buffer, spill, this.authority));
  }

  /** Hand the upgrade authority to `next` (e.g. another PQ wallet), or `null` to freeze the program. */
  setAuthority(program: PublicKey, next: PublicKey | null): Promise<SendResult> {
    return this.client.execute(setAuthorityIx(programDataAddress(program), this.authority, next));
  }

  /** Move the authority of a buffer this wallet controls. */
  setBufferAuthority(buffer: PublicKey, next: PublicKey): Promise<SendResult> {
    return this.client.execute(setAuthorityIx(buffer, this.authority, next));
  }

  /** Close a buffer this wallet controls and reclaim its rent. */
  closeBuffer(buffer: PublicKey, recipient: PublicKey): Promise<SendResult> {
    return this.client.execute(closeIx(buffer, recipient, this.authority));
  }
}

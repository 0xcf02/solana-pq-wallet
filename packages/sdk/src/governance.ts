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
import type { PublicKey } from '@solana/web3.js';
import type { PqWalletClient, SendResult } from './client.js';
import {
  closeIx,
  fetchProgramGovernance,
  programDataAddress,
  setAuthorityIx,
  upgradeIx,
  verifyUpgradeBuffer,
  type BufferInspection,
  type ProgramGovernance,
} from './loader-v3.js';

// The loader-v3 builders and every pre-signing check live in the Apache-2.0
// core (`loader-v3.ts`); they are re-exported here for compatibility.
export * from './loader-v3.js';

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

  /**
   * Check a buffer before an upgrade from it is signed (security review
   * SR-05). Its authority must already be this wallet PDA, so no Ed25519
   * key can rewrite it any more, and its SHA-256 must equal
   * `expectedSha256` when given. Returns what the buffer holds, so an
   * operator can compare the hash with the audited ELF before signing.
   */
  async verifyBuffer(buffer: PublicKey, expectedSha256?: string): Promise<BufferInspection> {
    return verifyUpgradeBuffer(this.client.connection, buffer, this.authority, expectedSha256, this.client.commitment);
  }

  /**
   * Upgrade `program` from a buffer whose authority is also this wallet.
   *
   * The PQ signature covers the buffer's address, so the buffer is checked
   * first (`verifyBuffer`): its authority must be this wallet, which freezes
   * its contents, and its SHA-256 must match `expectedSha256` when given.
   * Nothing is reserved or signed if a check fails. The result carries the
   * hash of what was deployed.
   */
  async upgrade(
    program: PublicKey,
    buffer: PublicKey,
    spill: PublicKey,
    opts: { expectedSha256?: string } = {},
  ): Promise<SendResult & { bufferSha256: string; bufferElfBytes: number }> {
    const b = await this.verifyBuffer(buffer, opts.expectedSha256);
    const res = await this.client.execute(upgradeIx(program, buffer, spill, this.authority));
    return { ...res, bufferSha256: b.sha256, bufferElfBytes: b.elfBytes };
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

/**
 * Network client: builds, sizes, sends and measures PQ wallet transactions.
 *
 * The outer Ed25519 signature is only a fee payer: a local "gas burner" key
 * or a remote relayer / paymaster (see `RelayFeePayer`). It has no authority
 * over the wallet. All funds move exclusively through Merkle-Winternitz
 * signatures verified on chain, plus, in hybrid mode, the co-signature of
 * the wallet's Ed25519 guardian.
 */
import {
  Connection,
  PublicKey,
  Transaction,
  TransactionInstruction,
  type AddressLookupTableAccount,
  type Commitment,
  type Signer,
} from '@solana/web3.js';
import {
  createAssociatedTokenAccountIdempotentInstruction,
  getAssociatedTokenAddressSync,
  getMint,
  TOKEN_PROGRAM_ID,
} from '@solana/spl-token';
import {
  CONFIRM_LEAF,
  DEFAULT_EXPIRY_SLOTS,
  PENDING_LEN,
  PROGRAM_ERRORS,
  ROTATION_FALLBACK_LEAVES,
  ROTATION_LEAF,
  Tag,
  TX_PACKET_LIMIT,
} from './constants.js';
import { Buffer } from 'buffer';
import { bytesEqual, fromHex, toHex } from './bytes.js';
import {
  LeafStateError,
  MemoryLeafTracker,
  pickNextLeaf,
  reserveLeaf,
  withLeafLock,
  type LeafTracker,
  type PendingIntent,
} from './leaf-tracker.js';
import { scanLeafExposures, type HistoryScanResult } from './history.js';
import {
  decodeEscapePolicy,
  decodePending,
  decodeState,
  isLeafSpent,
  type EscapePolicy,
  type PendingRotation,
  type WalletState,
} from './state.js';
import { expiryFrom, type PqWallet, type SignedAction } from './wallet.js';
import type { TransactionSubmitter } from './relay.js';
import {
  buildTransaction,
  serializeTransaction,
  signTransaction,
  transactionId,
  TX_LIMITS,
  type TxFormat,
  type V1Config,
} from './tx-format.js';

const SYSVAR_CLOCK = new PublicKey('SysvarC1ock11111111111111111111111111111111');

/** A local Ed25519 fee payer, or a remote submitter that adds the fee-payer signature. */
export type FeePayer = Signer | TransactionSubmitter;

function isLocalSigner(p: FeePayer): p is Signer {
  return 'secretKey' in p;
}

export type Cluster = 'devnet' | 'testnet' | 'mainnet-beta' | 'localnet';

export interface ClientOptions {
  tracker?: LeafTracker;
  commitment?: Commitment;
  cluster?: Cluster;
  /** Signed intents expire this many slots after signing (default 300, about 2 minutes). */
  expirySlots?: number;
  /**
   * Hybrid mode: the Ed25519 guardian key that co-signs every PQ action.
   * Required once the on-chain state has a guardian (unless the guardian is
   * the local fee payer itself).
   */
  guardian?: Signer;
  /**
   * Rebuild the leaf record from the chain before the first signature in
   * each tree (default true; see `scanLeafExposures`). Turn it off only
   * where the leaf tracker is known to be complete, such as a test
   * validator without transaction history.
   */
  historyScan?: boolean;
  /** Delay between confirmation polls, in milliseconds (default 1,500). */
  pollIntervalMs?: number;
  /**
   * Transaction format (gap 6): `legacy` (default, 1,232 B), `v0` with
   * `lookupTables` (1,232 B, lookup tables shrink account lists), or `v1`
   * (SIMD-0385, 4,096 B, no lookup tables; needed for n = 24 and large
   * `Execute` calls). With `v1`, a rotation is staged and confirmed in one
   * atomic transaction.
   */
  txFormat?: TxFormat;
  /** Address lookup tables for `v0`. */
  lookupTables?: AddressLookupTableAccount[];
  /** v1 configuration (compute-unit and loaded-data limits default to 400,000 and 256 KiB). */
  v1Config?: V1Config;
}

export interface SendResult {
  signature: string;
  /** Serialized transaction size in bytes (limit: 1,232 legacy / v0, 4,096 v1). */
  txBytes: number;
  /** Transaction format that was sent. */
  format?: TxFormat;
  /** Compute units consumed by the whole transaction, as reported by the RPC. */
  computeUnits: number | null;
  slot: number | null;
  explorerUrl: string;
  action?: SignedAction;
}

export interface DecodedProgramError {
  code: number;
  name: string;
  message: string;
}

export class PqWalletError extends Error {
  constructor(
    message: string,
    readonly programError: DecodedProgramError | null,
    readonly logs: string[] = [],
  ) {
    super(message);
    this.name = 'PqWalletError';
  }
}

/** Extract a PQ wallet custom error from an RPC error message or logs. */
export function decodeProgramError(text: string): DecodedProgramError | null {
  const m = /custom program error: 0x([0-9a-fA-F]+)/.exec(text) ?? /"Custom":\s*(\d+)/.exec(text);
  if (!m) return null;
  const code = m[0].startsWith('custom') ? parseInt(m[1]!, 16) : parseInt(m[1]!, 10);
  const e = PROGRAM_ERRORS[code];
  return e ? { code, ...e } : { code, name: 'Unknown', message: `custom error ${code}` };
}

export function explorerTxUrl(signature: string, cluster: Cluster = 'devnet'): string {
  if (cluster === 'localnet') return `https://explorer.solana.com/tx/${signature}?cluster=custom`;
  return cluster === 'mainnet-beta'
    ? `https://explorer.solana.com/tx/${signature}`
    : `https://explorer.solana.com/tx/${signature}?cluster=${cluster}`;
}

export function explorerAddressUrl(address: string, cluster: Cluster = 'devnet'): string {
  return cluster === 'mainnet-beta'
    ? `https://explorer.solana.com/address/${address}`
    : `https://explorer.solana.com/address/${address}?cluster=${cluster}`;
}

export class PqWalletClient {
  readonly tracker: LeafTracker;
  readonly commitment: Commitment;
  readonly cluster: Cluster;
  readonly expirySlots: number;
  readonly historyScan: boolean;
  readonly pollIntervalMs: number;
  readonly txFormat: TxFormat;
  readonly lookupTables: AddressLookupTableAccount[];
  readonly v1Config: V1Config | undefined;
  guardian: Signer | undefined;
  /** Trees already scanned by this instance (for trackers without `historySynced`). */
  private readonly scannedEpochs = new Set<number>();
  private readonly scansInFlight = new Map<number, Promise<HistoryScanResult | null>>();

  constructor(
    readonly connection: Connection,
    readonly wallet: PqWallet,
    readonly feePayer: FeePayer,
    opts: ClientOptions = {},
  ) {
    this.tracker = opts.tracker ?? new MemoryLeafTracker();
    this.commitment = opts.commitment ?? 'confirmed';
    this.cluster = opts.cluster ?? 'devnet';
    this.expirySlots = opts.expirySlots ?? DEFAULT_EXPIRY_SLOTS;
    this.historyScan = opts.historyScan ?? true;
    this.pollIntervalMs = opts.pollIntervalMs ?? 1500;
    this.txFormat = opts.txFormat ?? 'legacy';
    this.lookupTables = opts.lookupTables ?? [];
    this.v1Config = opts.v1Config;
    this.guardian = opts.guardian;
  }

  /** Signers needed for hybrid mode, given the on-chain guardian. */
  private guardianSigners(guardian: PublicKey | null): Signer[] {
    if (!guardian) return [];
    if (isLocalSigner(this.feePayer) && this.feePayer.publicKey.equals(guardian)) return [];
    if (!this.guardian || !this.guardian.publicKey.equals(guardian)) {
      throw new PqWalletError(
        `hybrid mode: guardian ${guardian.toBase58()} must co-sign, but its key is not configured`,
        null,
      );
    }
    return [this.guardian];
  }

  async fetchState(): Promise<WalletState | null> {
    const acc = await this.connection.getAccountInfo(this.wallet.state, this.commitment);
    if (!acc || !acc.owner.equals(this.wallet.programId)) return null;
    return decodeState(acc.data);
  }

  async requireState(): Promise<WalletState> {
    const st = await this.fetchState();
    if (!st) throw new PqWalletError('wallet is not initialized on chain', null);
    return st;
  }

  /** The staged rotation, if `RotateRoot` landed and `ConfirmRotation` has not. */
  async fetchPending(): Promise<PendingRotation | null> {
    const acc = await this.connection.getAccountInfo(this.wallet.pending, this.commitment);
    if (!acc || !acc.owner.equals(this.wallet.programId) || acc.lamports === 0) return null;
    try {
      return decodePending(acc.data);
    } catch {
      return null;
    }
  }

  /** The escape opt-in (protocol v4), if owner and guardian made one. */
  async fetchEscapePolicy(): Promise<EscapePolicy | null> {
    const acc = await this.connection.getAccountInfo(this.wallet.escape, this.commitment);
    if (!acc || !acc.owner.equals(this.wallet.programId) || acc.lamports === 0) return null;
    try {
      return decodeEscapePolicy(acc.data);
    } catch {
      return null;
    }
  }

  /** The cluster clock's unix timestamp (Clock sysvar), which the escape timer uses. */
  async clusterUnixTime(): Promise<bigint> {
    const acc = await this.connection.getAccountInfo(SYSVAR_CLOCK, this.commitment);
    if (!acc || acc.data.length < 40) throw new PqWalletError('cannot read the Clock sysvar', null);
    return Buffer.from(acc.data).readBigInt64LE(32);
  }

  async getBalance(): Promise<number> {
    return this.connection.getBalance(this.wallet.address, this.commitment);
  }

  /** Create the state account (only the fee payer signs; no PQ signature needed). */
  async initialize(): Promise<SendResult> {
    return this.send([this.wallet.initializeInstruction(this.feePayer.publicKey)]);
  }

  /**
   * Chain state + a *reserved* leaf + an expiry slot for the next intent.
   *
   * The leaf is chosen and recorded as attempted in one locked step before
   * this returns, so concurrent callers always get distinct leaves, and a
   * storage failure throws (`LeafStateError`) before anything is signed.
   * A reserved leaf is never handed out again, even if it is not used.
   *
   * Regular actions leave the top `ROTATION_FALLBACK_LEAVES` regular leaves
   * free for rotation retries. A rotation uses leaf 63 first, then those.
   */
  async nextAuth(
    opts: { rotation?: boolean; replacePending?: boolean } = {},
  ): Promise<{ state: WalletState; leaf: number; expirySlot: bigint }> {
    const state = await this.requireState();
    await this.syncLeafHistory(state);
    return { state, ...(await this.reserveAuth(state, opts)) };
  }

  /**
   * Make sure the local leaf record of the current tree includes every leaf
   * whose signature is public on chain (security review SR-01), before
   * anything is signed in that tree. Runs once per tree: the result is
   * recorded in the tracker (`markHistorySynced`), so a new install, a
   * restored seed, cleared storage or a fresh in-memory tracker scans again.
   *
   * Exposed leaves are marked as attempted, and a published `RotateRoot`
   * that has not landed is kept as the pending rotation so `rotateRoot`
   * resends it byte for byte. Throws `HistoryScanError` (nothing signed) if
   * the history cannot be read completely, or `LeafStateError` if the
   * record cannot be stored.
   */
  async syncLeafHistory(state?: WalletState): Promise<HistoryScanResult | null> {
    if (!this.historyScan) return null;
    const st = state ?? (await this.requireState());
    const stateKey = this.wallet.state.toBase58();
    if (this.scannedEpochs.has(st.epoch)) return null;
    if (await this.tracker.historySynced?.(stateKey, st.epoch)) return null;
    let inFlight = this.scansInFlight.get(st.epoch);
    if (!inFlight) {
      inFlight = this.runHistoryScan(stateKey, st.epoch).finally(() => this.scansInFlight.delete(st.epoch));
      this.scansInFlight.set(st.epoch, inFlight);
    }
    return inFlight;
  }

  private async runHistoryScan(stateKey: string, epoch: number): Promise<HistoryScanResult> {
    const res = await scanLeafExposures(this.connection, this.wallet, epoch, { commitment: this.commitment });
    try {
      for (const e of res.exposures) await this.tracker.markAttempted(stateKey, epoch, e.leaf);
      // A published rotation that did not land: keep it, so the retry resends it.
      // Prefer one that never expires, then the latest expiry.
      const rank = (e: (typeof res.exposures)[number]) => (e.expirySlot === 0n ? Number.MAX_SAFE_INTEGER : Number(e.expirySlot));
      const rotations = res.exposures.filter((e) => e.intent).sort((a, b) => rank(b) - rank(a));
      if (rotations[0]?.intent && this.tracker.savePendingRotation && !(await this.tracker.loadPendingRotation?.(stateKey))) {
        await this.tracker.savePendingRotation(stateKey, rotations[0].intent);
      }
      await this.tracker.markHistorySynced?.(stateKey, epoch);
    } catch (e) {
      if (e instanceof LeafStateError) throw e;
      throw new LeafStateError(`leaf state could not be persisted, nothing was signed: ${e instanceof Error ? e.message : String(e)}`);
    }
    this.scannedEpochs.add(epoch);
    return res;
  }

  private async reserveAuth(
    state: WalletState,
    opts: { rotation?: boolean; replacePending?: boolean },
  ): Promise<{ leaf: number; expirySlot: bigint }> {
    const slot = await this.connection.getSlot(this.commitment);
    const leaf = await reserveLeaf(this.tracker, this.wallet.state.toBase58(), state.epoch, (attempted) => {
      if (!opts.rotation) return pickNextLeaf(state.spent, attempted, ROTATION_FALLBACK_LEAVES);
      const leaf63Free = !isLeafSpent(state.spent, ROTATION_LEAF) && !attempted.includes(ROTATION_LEAF);
      // Protocol v4 (I7): a leaf-63 stage cannot replace a pending rotation
      // unless 63 is the last leaf, so replacing one uses a spare leaf first.
      if (opts.replacePending) return pickNextLeaf(state.spent, attempted) ?? (leaf63Free ? ROTATION_LEAF : null);
      return leaf63Free ? ROTATION_LEAF : pickNextLeaf(state.spent, attempted);
    });
    if (leaf === null) {
      throw new PqWalletError(
        opts.rotation
          ? 'no unused one-time key can sign a rotation in this tree'
          : `no unused one-time keys left: rotate the root (${ROTATION_FALLBACK_LEAVES} leaves are kept for rotation retries)`,
        null,
      );
    }
    // A leaf-63 rotation stage is signed with expiry 0: its digest then
    // depends only on the seed, the tree and the leaf, so a retry on any
    // device, with or without the local record, re-signs byte-identical
    // bytes instead of a second message on the same one-time key (SR-01).
    // Landing it late can only stage the owner's own next tree, and never
    // replace a pending rotation (protocol v4, I7). Every other leaf, a spare
    // rotation leaf included, signs with an expiry (required since v4).
    const noExpiry = opts.rotation && leaf === ROTATION_LEAF;
    return { leaf, expirySlot: noExpiry ? 0n : expiryFrom(slot, this.expirySlots) };
  }

  async transferSol(destination: PublicKey, lamports: bigint): Promise<SendResult> {
    const { state, leaf, expirySlot } = await this.nextAuth();
    const action = this.wallet.transferSol({ epoch: state.epoch, leaf, expirySlot, guardian: state.guardian, destination, lamports });
    return this.sendAction(action, [], this.guardianSigners(state.guardian));
  }

  /**
   * Send SPL tokens to `recipient` (a wallet address). The recipient's
   * associated token account is created idempotently by the fee payer.
   */
  async transferToken(p: {
    mint: PublicKey;
    recipient: PublicKey;
    amount: bigint;
    decimals?: number;
    tokenProgram?: PublicKey;
    /** Token-2022 transfer-hook accounts (see `PqWallet.transferToken`). */
    hookAccounts?: { pubkey: PublicKey; isWritable: boolean }[];
  }): Promise<SendResult> {
    const tokenProgram = p.tokenProgram ?? TOKEN_PROGRAM_ID;
    const decimals = p.decimals ?? (await getMint(this.connection, p.mint, this.commitment, tokenProgram)).decimals;
    const destination = getAssociatedTokenAddressSync(p.mint, p.recipient, true, tokenProgram);
    const createAta = createAssociatedTokenAccountIdempotentInstruction(
      this.feePayer.publicKey,
      destination,
      p.recipient,
      p.mint,
      tokenProgram,
    );
    const { state, leaf, expirySlot } = await this.nextAuth();
    const action = this.wallet.transferToken({
      epoch: state.epoch,
      leaf,
      expirySlot,
      guardian: state.guardian,
      mint: p.mint,
      destination,
      amount: p.amount,
      decimals,
      tokenProgram,
      hookAccounts: p.hookAccounts,
    });
    const signers = this.guardianSigners(state.guardian);
    // Bundle the ATA creation when it fits in one packet, otherwise send it first.
    if ((await this.sizeOf([createAta, action.instruction], signers)) <= TX_LIMITS[this.txFormat]) {
      return this.sendAction(action, [createAta], signers);
    }
    await this.send([createAta]);
    return this.sendAction(action, [], signers);
  }

  /** Wrap any instruction so it runs with the wallet PDA as signer. */
  async execute(instruction: TransactionInstruction): Promise<SendResult> {
    const { state, leaf, expirySlot } = await this.nextAuth();
    return this.sendAction(
      this.wallet.execute({ epoch: state.epoch, leaf, expirySlot, guardian: state.guardian, instruction }),
      [],
      this.guardianSigners(state.guardian),
    );
  }

  /**
   * Replenish keys: move to the next 64-leaf tree, same wallet address
   * (protocol v3, two phases).
   *
   * 1. `RotateRoot` stages the next tree, signed with expiry 0 on leaf 63
   *    (falling back to 62 and 61, with an expiry, if 63 already carries
   *    another signature or a foreign tree is staged, which a leaf-63 stage
   *    cannot replace in protocol v4), so its bytes are the same on every
   *    attempt and device. The intent is
   *    persisted before broadcast and resent byte for byte on retry, with the
   *    current guardian (not part of the digest). A rotation intent stored by
   *    v0.3.x (same digest, v2 account list) is resent with the v3 accounts.
   * 2. `ConfirmRotation`, signed by leaf 0 of the new tree, installs it: the
   *    program checks this proof of possession (SR-11). If a staged tree is
   *    not ours (for example a client bug), it is restaged from a spare leaf.
   *
   * With `txFormat: 'v1'` both steps go in one atomic transaction. The whole
   * flow holds a lock and needs a tracker that stores the pending intent
   * (SR-14). The pending intent is cleared only when an independent read of
   * the state shows the epoch has advanced (SR-02).
   */
  async rotateRoot(): Promise<SendResult & { nextEpoch: number; resumed: boolean; staged: SendResult | null }> {
    if (!this.tracker.savePendingRotation || !this.tracker.loadPendingRotation) {
      throw new PqWalletError('rotateRoot needs a leaf tracker that stores the pending rotation intent (SR-14)', null);
    }
    const stateKey = this.wallet.state.toBase58();
    return withLeafLock(`pqw-rotate:${stateKey}`, async () => {
      const state = await this.requireState();
      await this.syncLeafHistory(state);
      const signers = this.guardianSigners(state.guardian);
      const nextEpoch = state.epoch + 1;
      const expected = this.wallet.keys(nextEpoch);
      const onChain = await this.fetchPending();
      const ours =
        !!onChain &&
        onChain.nextEpoch === nextEpoch &&
        bytesEqual(onChain.root, expected.root) &&
        bytesEqual(onChain.pubSeed, expected.pubSeed);
      const confirm = this.wallet.confirmRotation({ epoch: state.epoch, guardian: state.guardian, expirySlot: 0n });

      let staged: SendResult | null = null;
      let resumed = false;
      if (!ours) {
        const stored = await this.tracker.loadPendingRotation!(stateKey);
        let stage: TransactionInstruction;
        // Protocol v4 (I7): a stored leaf-63 stage cannot replace the foreign tree
        // staged now, so it is never resent; its leaf stays burned and a spare
        // leaf, with an expiry, restages.
        const blocked = !!onChain && stored?.leaf === ROTATION_LEAF;
        if (stored && !blocked && (await this.pendingStillValid(stored, state))) {
          stage = this.pendingInstruction(stored, state.guardian);
          resumed = true;
        } else {
          if (stored) await this.clearPendingRotation(stateKey);
          if (!onChain) await this.requirePendingRent();
          const { leaf, expirySlot } = await this.reserveAuth(state, { rotation: true, replacePending: !!onChain });
          const action = this.wallet.rotateRoot({ epoch: state.epoch, leaf, expirySlot, guardian: state.guardian });
          // Persist before the signature leaves this process; a failed write aborts.
          await this.tracker.savePendingRotation!(stateKey, actionToPending(action));
          await this.tracker.markAttempted(stateKey, action.epoch, action.leaf);
          stage = action.instruction;
        }
        if (this.txFormat === 'v1') {
          await this.tracker.markAttempted(stateKey, nextEpoch, CONFIRM_LEAF);
          const res = await this.send([stage, confirm.instruction], signers);
          await this.confirmRotation(stateKey, state.epoch);
          return { ...res, action: confirm, nextEpoch, resumed, staged: null };
        }
        staged = await this.send([stage], signers);
        await this.waitForStaged(nextEpoch, expected.root);
      }
      await this.tracker.markAttempted(stateKey, nextEpoch, CONFIRM_LEAF);
      const res = await this.send([confirm.instruction], signers);
      await this.confirmRotation(stateKey, state.epoch);
      return { ...res, action: confirm, nextEpoch, resumed, staged };
    });
  }

  /** The wallet pays the pending account's rent; check before signing anything. */
  private async requirePendingRent(): Promise<void> {
    const [rent, balance] = await Promise.all([
      this.connection.getMinimumBalanceForRentExemption(PENDING_LEN, this.commitment),
      this.connection.getBalance(this.wallet.address, this.commitment),
    ]);
    if (balance < rent) {
      throw new PqWalletError(
        `rotation needs ${rent} lamports in the wallet for the pending account (refunded on confirmation); it holds ${balance}`,
        null,
      );
    }
  }

  /** Independent read: the staged tree on chain is ours. */
  private async waitForStaged(nextEpoch: number, root: Uint8Array): Promise<void> {
    for (let i = 0; i < 5; i++) {
      const p = await this.fetchPending();
      if (p && p.nextEpoch === nextEpoch && bytesEqual(p.root, root)) return;
      if (i < 4) await new Promise((r) => setTimeout(r, this.pollIntervalMs));
    }
    throw new PqWalletError('rotation stage reported as confirmed, but the staged tree is not on chain: the next rotateRoot() resends it', null);
  }

  /**
   * Revoke leaves of the current tree whose signatures may be public but did
   * not land (gap 9): the program burns them, so those signatures can never
   * land later and the leaves are never signed again on any device. Signed
   * by a fresh leaf with expiry 0.
   */
  async revokeLeaves(leaves: number[]): Promise<SendResult> {
    const { state, leaf } = await this.nextAuth();
    const action = this.wallet.revokeLeaves({ epoch: state.epoch, leaf, expirySlot: 0n, guardian: state.guardian, leaves });
    return this.sendAction(action, [], this.guardianSigners(state.guardian));
  }

  /**
   * Leaves this client attempted in the current tree that are not spent on
   * chain (excluding the rotation reserve 61-63): candidates for
   * `revokeLeaves`. Every one of them may have a public signature.
   */
  async exposedLeaves(): Promise<number[]> {
    const state = await this.requireState();
    const attempted = await this.tracker.attempted(this.wallet.state.toBase58(), state.epoch);
    return attempted.filter((l) => l < ROTATION_LEAF - ROTATION_FALLBACK_LEAVES && !isLeafSpent(state.spent, l));
  }

  /**
   * Guardian escape (gap 10), PQ-only, on a wallet whose owner and current
   * guardian opted in (`setEscapeDelay`, protocol v4): the first call starts
   * the timer, a call after `state.escapeAfter` (unix seconds of the cluster
   * clock) removes the guardian. Throws before signing if there is no valid
   * opt-in or the delay has not passed.
   */
  async guardianEscape(): Promise<SendResult & { completed: boolean }> {
    const state = await this.requireState();
    if (!state.guardian) throw new PqWalletError('the wallet has no guardian', null);
    const policy = await this.fetchEscapePolicy();
    if (!policy || !policy.guardian.equals(state.guardian)) {
      throw new PqWalletError('guardian escape is off: owner and the current guardian never opted in (setEscapeDelay)', null);
    }
    if (state.escapeAfter !== 0n) {
      const now = await this.clusterUnixTime();
      if (now < state.escapeAfter) {
        throw new PqWalletError(`guardian escape completes at unix time ${state.escapeAfter} (cluster clock now ${now})`, null);
      }
    }
    const { leaf, expirySlot } = await this.nextAuth();
    const action = this.wallet.guardianEscape({ epoch: state.epoch, leaf, expirySlot, currentGuardian: state.guardian });
    const res = await this.sendAction(action);
    return { ...res, completed: state.escapeAfter !== 0n };
  }

  /**
   * Opt into the guardian escape with `delaySecs` (1 to 365 days), change the
   * delay, or turn it off with 0n (protocol v4). The current guardian must
   * co-sign. Turning it on means the PQ seed alone can remove the guardian
   * after `delaySecs` unless the guardian co-signs any action first: run
   * `scripts/escape-watch.ts` so the guardian learns when an escape starts.
   */
  async setEscapeDelay(delaySecs: bigint): Promise<SendResult> {
    const { state, leaf, expirySlot } = await this.nextAuth();
    if (!state.guardian) throw new PqWalletError('the wallet has no guardian', null);
    const action = this.wallet.setEscapeDelay({ epoch: state.epoch, leaf, expirySlot, guardian: state.guardian, delaySecs });
    return this.sendAction(action, [], this.guardianSigners(state.guardian));
  }

  /** Rebuild a stored stage intent with the current guardian and the v3 accounts. */
  private pendingInstruction(p: PendingIntent, guardian: PublicKey | null): TransactionInstruction {
    const ix = pendingToInstruction(p, guardian);
    if (p.tag !== Tag.RotateRoot) return ix;
    // v0.3.x stored RotateRoot with only the state account: same signed bytes,
    // v3 account list.
    const keys = [
      { pubkey: this.wallet.state, isSigner: false, isWritable: true },
      { pubkey: this.wallet.pending, isSigner: false, isWritable: true },
      { pubkey: this.wallet.address, isSigner: false, isWritable: true },
      { pubkey: new PublicKey('11111111111111111111111111111111'), isSigner: false, isWritable: false },
      ...(guardian ? [{ pubkey: guardian, isSigner: true, isWritable: false }] : []),
    ];
    return new TransactionInstruction({ programId: ix.programId, keys, data: ix.data });
  }

  /**
   * Clear the pending rotation only when the state account, read from this
   * client's own RPC connection, shows the tree has moved past `epoch`.
   * Otherwise keep the intent and throw, so the next call resends it.
   */
  private async confirmRotation(stateKey: string, epoch: number): Promise<void> {
    let seen: number | undefined;
    for (let i = 0; i < 5; i++) {
      const st = await this.fetchState();
      seen = st?.epoch;
      if (st && st.epoch > epoch) {
        await this.clearPendingRotation(stateKey);
        return;
      }
      if (i < 4) await new Promise((r) => setTimeout(r, this.pollIntervalMs));
    }
    throw new PqWalletError(
      `rotation reported as confirmed, but the on-chain epoch is still ${seen ?? 'unknown'}: ` +
        'the signed intent is kept and the next rotateRoot() resends it byte for byte',
      null,
    );
  }

  /** A stored stage intent can be resent if its program, tree, leaf and expiry still match the chain. */
  private async pendingStillValid(p: PendingIntent, state: WalletState): Promise<boolean> {
    if (p.tag !== Tag.RotateRoot || p.epoch !== state.epoch || isLeafSpent(state.spent, p.leaf)) return false;
    if (p.programId !== this.wallet.programId.toBase58()) return false;
    if (p.keys[0]?.pubkey !== this.wallet.state.toBase58()) return false;
    const expiry = BigInt(p.expirySlot);
    if (expiry === 0n) return true;
    return expiry >= BigInt(await this.connection.getSlot(this.commitment));
  }

  private async clearPendingRotation(stateKey: string): Promise<void> {
    await this.tracker.savePendingRotation?.(stateKey, null).catch(() => undefined);
  }

  /**
   * Enable hybrid mode with `newGuardian` (which must sign), change it, or
   * disable it with `null`. The current guardian, if any, co-signs as well.
   */
  async setGuardian(newGuardian: Signer | null): Promise<SendResult> {
    const { state, leaf, expirySlot } = await this.nextAuth();
    const action = this.wallet.setGuardian({
      epoch: state.epoch,
      leaf,
      expirySlot,
      guardian: state.guardian,
      newGuardian: newGuardian?.publicKey ?? null,
    });
    const signers = this.guardianSigners(state.guardian);
    if (newGuardian && !signers.some((s) => s.publicKey.equals(newGuardian.publicKey))) {
      const isFeePayer = isLocalSigner(this.feePayer) && this.feePayer.publicKey.equals(newGuardian.publicKey);
      if (!isFeePayer) signers.push(newGuardian);
    }
    const res = await this.sendAction(action, [], signers);
    if (newGuardian) this.guardian = newGuardian;
    return res;
  }

  /**
   * Burn the leaf locally *before* broadcasting, then send. Leaves from
   * `nextAuth` are already recorded; this second, idempotent record covers
   * actions built by hand. A storage failure aborts before broadcast.
   */
  async sendAction(action: SignedAction, pre: TransactionInstruction[] = [], signers: Signer[] = []): Promise<SendResult> {
    await this.tracker.markAttempted(this.wallet.state.toBase58(), action.epoch, action.leaf);
    const res = await this.send([...pre, action.instruction], signers);
    return { ...res, action };
  }

  /**
   * Build a transaction with the fee payer and sign it with every local key
   * (the local fee payer, if any, and `extraSigners`). A remote fee payer
   * adds its signature in `submit`.
   */
  async buildTx(ixs: TransactionInstruction[], extraSigners: Signer[] = []): Promise<Transaction> {
    const { blockhash, lastValidBlockHeight } = await this.connection.getLatestBlockhash(this.commitment);
    const tx = new Transaction({ feePayer: this.feePayer.publicKey, blockhash, lastValidBlockHeight });
    tx.add(...ixs);
    const seen = new Set<string>();
    const signers = [...(isLocalSigner(this.feePayer) ? [this.feePayer] : []), ...extraSigners].filter((s) => {
      const k = s.publicKey.toBase58();
      if (seen.has(k)) return false;
      seen.add(k);
      return true;
    });
    if (isLocalSigner(this.feePayer)) tx.sign(...signers);
    else if (signers.length > 0) tx.partialSign(...signers);
    return tx;
  }

  /** Serialized size `ixs` would have in this client's transaction format. */
  async sizeOf(ixs: TransactionInstruction[], extraSigners: Signer[] = []): Promise<number> {
    if (this.txFormat === 'legacy') return wireSize(await this.buildTx(ixs, extraSigners));
    const { blockhash } = await this.connection.getLatestBlockhash(this.commitment);
    return serializeTransaction(this.compile(ixs, blockhash)).length;
  }

  private compile(ixs: TransactionInstruction[], blockhash: string) {
    return buildTransaction(ixs, {
      format: this.txFormat,
      feePayer: this.feePayer.publicKey,
      recentBlockhash: blockhash,
      lookupTables: this.lookupTables,
      v1: this.v1Config,
    });
  }

  /** Sign (fee payer plus optional extra Ed25519 signers: new accounts, guardian), send and confirm. */
  async send(ixs: TransactionInstruction[], extraSigners: Signer[] = []): Promise<SendResult> {
    if (this.txFormat !== 'legacy') return this.sendVersioned(ixs, extraSigners);
    const tx = await this.buildTx(ixs, extraSigners);
    const size = wireSize(tx);
    if (size > TX_PACKET_LIMIT) {
      throw new PqWalletError(`transaction is ${size} bytes, above the ${TX_PACKET_LIMIT}-byte limit`, null);
    }
    let signature: string;
    let raw: Uint8Array;
    try {
      if (isLocalSigner(this.feePayer)) {
        raw = tx.serialize();
        signature = await this.connection.sendRawTransaction(raw, { preflightCommitment: this.commitment });
      } else {
        ({ signature, raw } = await this.feePayer.submit(tx));
      }
    } catch (e) {
      throw this.wrapSendError(e);
    }
    await this.confirmWithRebroadcast(signature, raw, tx.lastValidBlockHeight!);
    const { computeUnits, slot } = await this.measure(signature);
    return { signature, txBytes: raw.length, format: 'legacy', computeUnits, slot, explorerUrl: explorerTxUrl(signature, this.cluster) };
  }

  /** v0 / v1 path: compile with tx-format.ts, sign locally, submit raw bytes. */
  private async sendVersioned(ixs: TransactionInstruction[], extraSigners: Signer[]): Promise<SendResult> {
    const { blockhash, lastValidBlockHeight } = await this.connection.getLatestBlockhash(this.commitment);
    const local = [...(isLocalSigner(this.feePayer) ? [this.feePayer] : []), ...extraSigners];
    const built = signTransaction(this.compile(ixs, blockhash), local);
    const size = serializeTransaction(built).length;
    const limit = TX_LIMITS[this.txFormat];
    if (size > limit) throw new PqWalletError(`${this.txFormat} transaction is ${size} bytes, above the ${limit}-byte limit`, null);
    let signature: string;
    let raw: Uint8Array;
    try {
      if (isLocalSigner(this.feePayer)) {
        raw = serializeTransaction(built);
        signature = await this.connection.sendRawTransaction(raw, { preflightCommitment: this.commitment });
        if (signature !== transactionId(built)) throw new PqWalletError('RPC returned a different signature', null);
      } else if (this.feePayer.submitBuilt) {
        ({ signature, raw } = await this.feePayer.submitBuilt(built));
      } else {
        throw new PqWalletError(`the remote fee payer does not accept ${this.txFormat} transactions`, null);
      }
    } catch (e) {
      throw this.wrapSendError(e);
    }
    await this.confirmWithRebroadcast(signature, raw, lastValidBlockHeight);
    const { computeUnits, slot } = await this.measure(signature);
    return { signature, txBytes: raw.length, format: this.txFormat, computeUnits, slot, explorerUrl: explorerTxUrl(signature, this.cluster) };
  }

  private wrapSendError(e: unknown): PqWalletError {
    if (e instanceof PqWalletError) return e;
    const err = e as { message?: string; logs?: string[] };
    const logs = err.logs ?? [];
    const text = `${err.message ?? String(e)}\n${logs.join('\n')}`;
    const decoded = decodeProgramError(text);
    return new PqWalletError(decoded ? `${decoded.name}: ${decoded.message}` : (err.message ?? String(e)), decoded, logs);
  }

  /**
   * Poll the signature status over HTTP (no WebSocket dependency) and
   * re-broadcast the identical signed bytes until the transaction confirms
   * or its blockhash expires. Re-broadcasting cannot double-execute: the
   * runtime deduplicates by signature, and the PQ leaf is single-use anyway.
   */
  async confirmWithRebroadcast(signature: string, raw: Uint8Array, lastValidBlockHeight: number): Promise<void> {
    for (let i = 0; ; i++) {
      const { value } = await this.connection.getSignatureStatuses([signature]);
      const st = value[0];
      if (st?.err) {
        const text = JSON.stringify(st.err);
        throw new PqWalletError(`transaction failed: ${text}`, decodeProgramError(text));
      }
      if (st?.confirmationStatus === 'confirmed' || st?.confirmationStatus === 'finalized') return;
      if (i % 3 === 2) {
        if ((await this.connection.getBlockHeight('confirmed')) > lastValidBlockHeight) {
          throw new PqWalletError(`transaction ${signature} expired before confirmation`, null);
        }
        await this.connection.sendRawTransaction(raw, { skipPreflight: true, maxRetries: 0 }).catch(() => undefined);
      }
      await new Promise((r) => setTimeout(r, this.pollIntervalMs));
    }
  }

  /** Simulate instructions (e.g. a replay attempt) without sending them. */
  async simulate(ixs: TransactionInstruction[]): Promise<{
    ok: boolean;
    error: DecodedProgramError | null;
    logs: string[];
    computeUnits: number | null;
    txBytes: number;
  }> {
    const tx = await this.buildTx(ixs);
    const txBytes = wireSize(tx);
    const sim = await this.connection.simulateTransaction(tx);
    const logs = sim.value.logs ?? [];
    const text = `${JSON.stringify(sim.value.err)}\n${logs.join('\n')}`;
    return {
      ok: sim.value.err === null,
      error: sim.value.err ? decodeProgramError(text) : null,
      logs,
      computeUnits: sim.value.unitsConsumed ?? null,
      txBytes,
    };
  }

  private async measure(signature: string): Promise<{ computeUnits: number | null; slot: number | null }> {
    for (let i = 0; i < 10; i++) {
      const tx = await this.connection
        .getTransaction(signature, {
          commitment: 'confirmed',
          // v1 transactions are reported as version 1 (SR-45).
          maxSupportedTransactionVersion: (this.txFormat === 'v1' ? 1 : 0) as 0,
        })
        .catch(() => null);
      if (tx?.meta) return { computeUnits: tx.meta.computeUnitsConsumed ?? null, slot: tx.slot };
      await new Promise((r) => setTimeout(r, 800));
    }
    return { computeUnits: null, slot: null };
  }
}

/** Serializable form of a PQ-signed action, stored so a retry resends identical bytes. */
export function actionToPending(action: SignedAction): PendingIntent {
  const ix = action.instruction;
  return {
    tag: action.tag,
    epoch: action.epoch,
    leaf: action.leaf,
    expirySlot: action.expirySlot.toString(),
    programId: ix.programId.toBase58(),
    keys: ix.keys.map((k) => ({ pubkey: k.pubkey.toBase58(), isSigner: k.isSigner, isWritable: k.isWritable })),
    dataHex: toHex(ix.data),
  };
}

/**
 * Rebuild the exact PQ-signed instruction stored by `actionToPending`.
 *
 * With `guardian` (a `RotateRoot` only), the accounts are rebuilt as the
 * state PDA plus the current guardian, if any: the guardian is not part of
 * the signed digest, so the PQ-signed data stays byte-identical.
 */
export function pendingToInstruction(p: PendingIntent, guardian?: PublicKey | null): TransactionInstruction {
  // v3 RotateRoot: state, pending, wallet, system (+ guardian); v0.3.x: state.
  const fixed = p.keys.filter((k) => !k.isSigner).length >= 4 ? 4 : 1;
  const keys =
    guardian !== undefined && p.tag === Tag.RotateRoot && p.keys[0]
      ? [
          ...p.keys.slice(0, fixed).map((k) => ({ pubkey: new PublicKey(k.pubkey), isSigner: false, isWritable: k.isWritable })),
          ...(guardian ? [{ pubkey: guardian, isSigner: true, isWritable: false }] : []),
        ]
      : p.keys.map((k) => ({ pubkey: new PublicKey(k.pubkey), isSigner: k.isSigner, isWritable: k.isWritable }));
  return new TransactionInstruction({
    programId: new PublicKey(p.programId),
    keys,
    data: Buffer.from(fromHex(p.dataHex)),
  });
}

/** Serialized size on the wire, whether or not every signature is present yet. */
export function wireSize(tx: Transaction): number {
  return tx.serialize({ requireAllSignatures: false, verifySignatures: false }).length;
}

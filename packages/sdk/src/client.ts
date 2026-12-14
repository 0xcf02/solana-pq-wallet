/**
 * Network client: builds, sizes, sends and measures PQ wallet transactions.
 *
 * The outer Ed25519 signature is only a fee payer ("gas burner"): it has no
 * authority over the wallet. All funds move exclusively through
 * Merkle-Winternitz signatures verified on chain.
 */
import {
  Connection,
  PublicKey,
  Transaction,
  TransactionInstruction,
  type Commitment,
  type Signer,
} from '@solana/web3.js';
import {
  createAssociatedTokenAccountIdempotentInstruction,
  getAssociatedTokenAddressSync,
  getMint,
  TOKEN_PROGRAM_ID,
} from '@solana/spl-token';
import { PROGRAM_ERRORS, ROTATION_LEAF, TX_PACKET_LIMIT } from './constants.js';
import { MemoryLeafTracker, pickNextLeaf, type LeafTracker } from './leaf-tracker.js';
import { decodeState, isLeafSpent, type WalletState } from './state.js';
import type { PqWallet, SignedAction } from './wallet.js';

export type Cluster = 'devnet' | 'testnet' | 'mainnet-beta' | 'localnet';

export interface ClientOptions {
  tracker?: LeafTracker;
  commitment?: Commitment;
  cluster?: Cluster;
  /** Signed intents expire this many slots after signing (default 300, about 2 minutes). */
  expirySlots?: number;
}

export interface SendResult {
  signature: string;
  /** Serialized transaction size in bytes (limit: 1,232). */
  txBytes: number;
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

  constructor(
    readonly connection: Connection,
    readonly wallet: PqWallet,
    readonly feePayer: Signer,
    opts: ClientOptions = {},
  ) {
    this.tracker = opts.tracker ?? new MemoryLeafTracker();
    this.commitment = opts.commitment ?? 'confirmed';
    this.cluster = opts.cluster ?? 'devnet';
    this.expirySlots = opts.expirySlots ?? 300;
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

  async getBalance(): Promise<number> {
    return this.connection.getBalance(this.wallet.address, this.commitment);
  }

  /** Create the state account (only the fee payer signs; no PQ signature needed). */
  async initialize(): Promise<SendResult> {
    return this.send([this.wallet.initializeInstruction(this.feePayer.publicKey)]);
  }

  /** Chain state + a fresh leaf + an expiry slot for the next intent. */
  async nextAuth(opts: { rotation?: boolean } = {}): Promise<{ state: WalletState; leaf: number; expirySlot: bigint }> {
    const state = await this.requireState();
    const attempted = await this.tracker.attempted(this.wallet.state.toBase58(), state.epoch);
    let leaf: number | null;
    if (opts.rotation) {
      leaf =
        !isLeafSpent(state.spent, ROTATION_LEAF) && !attempted.includes(ROTATION_LEAF)
          ? ROTATION_LEAF
          : pickNextLeaf(state.spent, attempted);
    } else {
      leaf = pickNextLeaf(state.spent, attempted);
    }
    if (leaf === null) throw new PqWalletError('no unused one-time keys left: rotate the root', null);
    const slot = await this.connection.getSlot(this.commitment);
    return { state, leaf, expirySlot: BigInt(slot + this.expirySlots) };
  }

  async transferSol(destination: PublicKey, lamports: bigint): Promise<SendResult> {
    const { state, leaf, expirySlot } = await this.nextAuth();
    const action = this.wallet.transferSol({ epoch: state.epoch, leaf, expirySlot, destination, lamports });
    return this.sendAction(action);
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
      mint: p.mint,
      destination,
      amount: p.amount,
      decimals,
      tokenProgram,
    });
    // Bundle the ATA creation when it fits in one packet, otherwise send it first.
    const bundled = await this.buildTx([createAta, action.instruction]);
    if (bundled.serialize().length <= TX_PACKET_LIMIT) return this.sendAction(action, [createAta]);
    await this.send([createAta]);
    return this.sendAction(action);
  }

  /** Wrap any instruction so it runs with the wallet PDA as signer. */
  async execute(instruction: TransactionInstruction): Promise<SendResult> {
    const { state, leaf, expirySlot } = await this.nextAuth();
    return this.sendAction(this.wallet.execute({ epoch: state.epoch, leaf, expirySlot, instruction }));
  }

  /** Replenish keys: move to the next 64-leaf tree, same wallet address. */
  async rotateRoot(): Promise<SendResult & { nextEpoch: number }> {
    const { state, leaf, expirySlot } = await this.nextAuth({ rotation: true });
    const action = this.wallet.rotateRoot({ epoch: state.epoch, leaf, expirySlot });
    const res = await this.sendAction(action);
    return { ...res, nextEpoch: action.nextEpoch };
  }

  /** Burn the leaf locally *before* broadcasting, then send. */
  async sendAction(action: SignedAction, pre: TransactionInstruction[] = []): Promise<SendResult> {
    await this.tracker.markAttempted(this.wallet.state.toBase58(), action.epoch, action.leaf);
    const res = await this.send([...pre, action.instruction]);
    return { ...res, action };
  }

  async buildTx(ixs: TransactionInstruction[], extraSigners: Signer[] = []): Promise<Transaction> {
    const { blockhash, lastValidBlockHeight } = await this.connection.getLatestBlockhash(this.commitment);
    const tx = new Transaction({ feePayer: this.feePayer.publicKey, blockhash, lastValidBlockHeight });
    tx.add(...ixs);
    tx.sign(this.feePayer, ...extraSigners);
    return tx;
  }

  /** Sign with the fee payer (plus optional extra Ed25519 signers, e.g. new accounts), send and confirm. */
  async send(ixs: TransactionInstruction[], extraSigners: Signer[] = []): Promise<SendResult> {
    const tx = await this.buildTx(ixs, extraSigners);
    const raw = tx.serialize();
    if (raw.length > TX_PACKET_LIMIT) {
      throw new PqWalletError(`transaction is ${raw.length} bytes, above the ${TX_PACKET_LIMIT}-byte limit`, null);
    }
    let signature: string;
    try {
      signature = await this.connection.sendRawTransaction(raw, { preflightCommitment: this.commitment });
    } catch (e) {
      const err = e as { message?: string; logs?: string[]; getLogs?: () => Promise<string[]> };
      const logs = err.logs ?? [];
      const text = `${err.message ?? String(e)}\n${logs.join('\n')}`;
      const decoded = decodeProgramError(text);
      throw new PqWalletError(decoded ? `${decoded.name}: ${decoded.message}` : (err.message ?? String(e)), decoded, logs);
    }
    await this.confirmWithRebroadcast(signature, raw, tx.lastValidBlockHeight!);
    const { computeUnits, slot } = await this.measure(signature);
    return { signature, txBytes: raw.length, computeUnits, slot, explorerUrl: explorerTxUrl(signature, this.cluster) };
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
      await new Promise((r) => setTimeout(r, 1500));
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
    const txBytes = tx.serialize().length;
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
      const tx = await this.connection.getTransaction(signature, {
        commitment: 'confirmed',
        maxSupportedTransactionVersion: 0,
      });
      if (tx?.meta) return { computeUnits: tx.meta.computeUnitsConsumed ?? null, slot: tx.slot };
      await new Promise((r) => setTimeout(r, 800));
    }
    return { computeUnits: null, slot: null };
  }
}

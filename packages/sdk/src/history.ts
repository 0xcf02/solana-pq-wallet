/**
 * On-chain leaf-exposure scan (security review SR-01).
 *
 * The program sets a leaf's spent bit only when its transaction succeeds. A
 * PQ transaction that lands but fails leaves its full WOTS+ signature public
 * while the leaf still looks unused, and the only record of that leaf is the
 * device's local leaf tracker. After a seed restore, cleared storage or a
 * process restart with an in-memory tracker, that record is gone, and
 * signing the leaf again would reveal a second signature on one one-time
 * key, enough to forge a third.
 *
 * `scanLeafExposures` rebuilds that record from the chain: it walks the
 * state PDA's transaction history for the current tree (failed
 * transactions included) back to the rotation that installed it (the
 * successful `ConfirmRotation` of protocol v3 and later, or a protocol v2
 * `RotateRoot`), and reports every leaf of the current tree that carries a
 * signature made by this wallet's key, whatever the instruction (every
 * PQ-authorized tag, including `RevokeLeaves`, `GuardianEscape` and
 * `SetEscapeDelay`).
 *
 * Before v0.5.0 the scan ignored tags above `SetGuardian` (a leaf exposed by
 * a failed `RevokeLeaves` or `GuardianEscape` stayed invisible to a fresh
 * install) and stopped at the newest successful `RotateRoot`, which since
 * protocol v3 only *stages* a tree: with a rotation pending, exposures of the
 * current tree older than the stage were missed. A look-alike instruction from anyone else is ignored,
 * because only the secret seed can produce values on the leaf's WOTS+
 * chains (`XmssKeypair.revealedDigits`). Any RPC failure aborts the scan,
 * so the client refuses to sign rather than trust a partial history.
 */
import { PublicKey, type Commitment, type Connection, type Finality, type VersionedTransactionResponse } from '@solana/web3.js';
import { MAX_SUPPORTED_TX_VERSION } from './tx-format.js';
import { AUTH_HEADER_BYTES, LEAVES, RANDOMIZER_BYTES, SIG_BYTES, Tag } from './constants.js';
import { toHex } from './bytes.js';
import type { PendingIntent } from './leaf-tracker.js';
import type { PqWallet } from './wallet.js';

/** One signature of this wallet's current tree that is public on chain. */
export interface LeafExposure {
  leaf: number;
  tag: number;
  /** Transaction that carried it. */
  signature: string;
  slot: number;
  /** True when that transaction failed on chain (the leaf's bit stayed 0). */
  failed: boolean;
  /** Signed expiry slot (0 = never expires). */
  expirySlot: bigint;
  /** For a `RotateRoot`: the exact instruction, so it can be resent byte for byte. */
  intent: PendingIntent | null;
}

export interface HistoryScanResult {
  epoch: number;
  exposures: LeafExposure[];
  /** Transactions fetched and examined. */
  scannedTransactions: number;
}

/** The history could not be read completely: nothing may be signed. */
export class HistoryScanError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'HistoryScanError';
  }
}

export interface HistoryScanOptions {
  commitment?: Commitment;
  /** Signatures per `getSignaturesForAddress` page (default 1,000). */
  pageSize?: number;
  /** Concurrent `getTransaction` calls (default 4). */
  concurrency?: number;
}

const SIG_OFFSET = 1 + 4 + 8 + RANDOMIZER_BYTES;

/** Every instruction tag that carries a PQ authorization header. */
const PQ_TAGS: ReadonlySet<number> = new Set(Object.values(Tag).filter((t) => t !== Tag.Initialize));

/**
 * Leaves of `wallet`'s tree `epoch` whose signatures are public on chain,
 * from the state PDA's history (newest first, back to the `RotateRoot` that
 * installed `epoch`, or the start of the history for epoch 0).
 */
export async function scanLeafExposures(
  connection: Connection,
  wallet: PqWallet,
  epoch: number,
  opts: HistoryScanOptions = {},
): Promise<HistoryScanResult> {
  // History is only served at confirmed or finalized commitment.
  const commitment: Finality = opts.commitment === 'finalized' ? 'finalized' : 'confirmed';
  const pageSize = opts.pageSize ?? 1000;
  const concurrency = Math.max(1, opts.concurrency ?? 4);
  const keys = wallet.keys(epoch);
  const exposures: LeafExposure[] = [];
  let scanned = 0;
  let before: string | undefined;
  /** Slot of the newest rotation that installed a tree: older transactions belong to an earlier tree. */
  let boundarySlot: number | null = null;

  for (;;) {
    let page: { signature: string; slot: number; err: unknown }[];
    try {
      page = await connection.getSignaturesForAddress(wallet.state, { before, limit: pageSize }, commitment);
    } catch (e) {
      throw new HistoryScanError(`leaf history scan failed, nothing was signed: ${e instanceof Error ? e.message : String(e)}`);
    }
    // Transactions in the boundary slot are kept (their order inside the
    // slot is not guaranteed); examining a few extra is harmless.
    for (let i = 0; i < page.length; i += concurrency) {
      const batch = page.slice(i, i + concurrency).filter((s) => boundarySlot === null || s.slot >= boundarySlot);
      const txs = await Promise.all(
        batch.map((s) =>
          connection.getTransaction(s.signature, { commitment, maxSupportedTransactionVersion: MAX_SUPPORTED_TX_VERSION }).catch((e: unknown) => {
            throw new HistoryScanError(`leaf history scan failed at ${s.signature}: ${e instanceof Error ? e.message : String(e)}`);
          }),
        ),
      );
      for (const [j, tx] of txs.entries()) {
        const info = batch[j]!;
        if (!tx?.meta) throw new HistoryScanError(`leaf history scan: transaction ${info.signature} is not available from the RPC node`);
        scanned++;
        const found = examine(tx, info.signature, wallet, keys);
        if (found.installedTree && (boundarySlot === null || info.slot > boundarySlot)) boundarySlot = info.slot;
        exposures.push(...found.exposures);
      }
    }
    const last = page.at(-1);
    if (page.length < pageSize || !last || (boundarySlot !== null && last.slot < boundarySlot)) break;
    before = last.signature;
  }
  return { epoch, exposures, scannedTransactions: scanned };
}

function examine(
  tx: VersionedTransactionResponse,
  signature: string,
  wallet: PqWallet,
  keys: ReturnType<PqWallet['keys']>,
): { exposures: LeafExposure[]; installedTree: boolean } {
  const out: LeafExposure[] = [];
  let installedTree = false;
  const msg = tx.transaction.message;
  const accountKeys = msg.getAccountKeys({ accountKeysFromLookups: tx.meta?.loadedAddresses ?? undefined });
  const failed = tx.meta?.err !== null;
  for (const ci of msg.compiledInstructions) {
    const programId = accountKeys.get(ci.programIdIndex);
    if (!programId?.equals(wallet.programId)) continue;
    const data = Uint8Array.from(ci.data);
    const tag = data[0];
    if (tag === undefined || !PQ_TAGS.has(tag)) continue;
    const accounts = ci.accountKeyIndexes.map((i) => accountKeys.get(i));
    if (!accounts[0]?.equals(wallet.state) || data.length < AUTH_HEADER_BYTES) continue;
    // Only a valid signature succeeds, so a successful ConfirmRotation (v3+)
    // or a v2 RotateRoot (state account only: it installed the tree directly)
    // started a tree later than everything before it. A v3+ RotateRoot only
    // stages: the tree it was signed under stays current.
    const v2Rotation = tag === Tag.RotateRoot && accounts.length === 1;
    if (!failed && (tag === Tag.ConfirmRotation || v2Rotation)) installedTree = true;
    if (!failed && v2Rotation) continue;
    const view = new DataView(data.buffer, data.byteOffset, data.byteLength);
    const leaf = view.getUint32(1, true);
    if (leaf >= LEAVES) continue;
    const sig = data.subarray(SIG_OFFSET, SIG_OFFSET + SIG_BYTES);
    if (!keys.revealedDigits(leaf, sig)) continue; // not this wallet's key: a look-alike, ignore
    const expirySlot = view.getBigUint64(5, true);
    out.push({
      leaf,
      tag,
      signature,
      slot: tx.slot,
      failed,
      expirySlot,
      // A stage that landed needs no resend: only a failed one is kept.
      intent:
        tag === Tag.RotateRoot && failed
          ? {
              tag,
              epoch: keys.epoch,
              leaf,
              expirySlot: expirySlot.toString(),
              programId: programId.toBase58(),
              keys: ci.accountKeyIndexes.map((i) => ({
                pubkey: (accountKeys.get(i) as PublicKey).toBase58(),
                isSigner: msg.isAccountSigner(i),
                isWritable: msg.isAccountWritable(i),
              })),
              dataHex: toHex(data),
            }
          : null,
    });
  }
  return { exposures: out, installedTree };
}

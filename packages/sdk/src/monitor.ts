/**
 * Wallet monitoring (protocol v4, second review item 7).
 *
 * With the guardian escape turned on (`setEscapeDelay`), whoever holds the
 * PQ seed alone can remove the guardian after the opted-in delay, unless the
 * guardian co-signs any action first. That protection is only as good as the
 * guardian's chance of noticing, so every key-management transition is
 * emitted by the program with `sol_log_data` and decoded here:
 *
 * | Event                         | Fields after the name                 | Severity |
 * |-------------------------------|---------------------------------------|----------|
 * | `pq:guardian-escape-started`  | ready_at (u64, unix s), guardian (32) | critical |
 * | `pq:guardian-escaped`         | guardian (32)                         | critical |
 * | `pq:escape-delay-set`         | delay (u64, s; 0 = off), guardian     | warn     |
 * | `pq:guardian-set`             | new guardian (32; zero = none)        | warn     |
 * | `pq:rotation-staged`          | next epoch (u32), root                | info     |
 * | `pq:rotation-confirmed`       | new epoch (u32), root                 | info     |
 * | `pq:leaves-revoked`           | mask (u64)                            | info     |
 *
 * `checkWalletAlerts` also reads the state account, so a watcher started
 * after an escape began still reports it. `scripts/escape-watch.ts` runs
 * both in a loop and posts alerts to a webhook.
 */
import { PublicKey, type Commitment, type Connection, type Finality } from '@solana/web3.js';
import { Buffer } from 'buffer';
import { decodeState } from './state.js';
import { MAX_SUPPORTED_TX_VERSION } from './tx-format.js';

export type EventSeverity = 'critical' | 'warn' | 'info';

export interface WalletEvent {
  name: string;
  severity: EventSeverity;
  /** Raw fields after the name. */
  fields: Uint8Array[];
  /** Decoded fields, where the event has them. */
  readyAt?: bigint;
  delaySecs?: bigint;
  guardian?: PublicKey | null;
  epoch?: number;
  mask?: bigint;
}

const SEVERITY: Record<string, EventSeverity> = {
  'pq:guardian-escape-started': 'critical',
  'pq:guardian-escaped': 'critical',
  'pq:escape-delay-set': 'warn',
  'pq:guardian-set': 'warn',
  'pq:rotation-staged': 'info',
  'pq:rotation-confirmed': 'info',
  'pq:leaves-revoked': 'info',
};

const key = (b: Uint8Array | undefined): PublicKey | null =>
  b && b.length === 32 && b.some((x) => x !== 0) ? new PublicKey(b) : null;
const u64 = (b: Uint8Array | undefined): bigint | undefined =>
  b && b.length === 8 ? Buffer.from(b).readBigUInt64LE(0) : undefined;

/** Decode one `sol_log_data` record (base64 fields) if it is a wallet event. */
export function decodeWalletEvent(fields: Uint8Array[]): WalletEvent | null {
  const name = fields[0] ? Buffer.from(fields[0]).toString('utf8') : '';
  const severity = SEVERITY[name];
  if (!severity) return null;
  const rest = fields.slice(1);
  const ev: WalletEvent = { name, severity, fields: rest };
  switch (name) {
    case 'pq:guardian-escape-started':
      ev.readyAt = u64(rest[0]);
      ev.guardian = key(rest[1]);
      break;
    case 'pq:guardian-escaped':
    case 'pq:guardian-set':
      ev.guardian = key(rest[0]);
      break;
    case 'pq:escape-delay-set':
      ev.delaySecs = u64(rest[0]);
      ev.guardian = key(rest[1]);
      break;
    case 'pq:rotation-staged':
    case 'pq:rotation-confirmed':
      ev.epoch = rest[0]?.length === 4 ? Buffer.from(rest[0]).readUInt32LE(0) : undefined;
      break;
    case 'pq:leaves-revoked':
      ev.mask = u64(rest[0]);
      break;
  }
  return ev;
}

/**
 * Wallet events in a transaction's log messages. Only `Program data:` lines
 * written while `programId` is the innermost running program count, so a
 * program called through `Execute` cannot forge a wallet event.
 */
export function parseWalletEvents(logs: readonly string[], programId: PublicKey): WalletEvent[] {
  const id = programId.toBase58();
  const stack: string[] = [];
  const out: WalletEvent[] = [];
  for (const line of logs) {
    const invoke = /^Program (\w+) invoke \[\d+\]$/.exec(line);
    if (invoke) {
      stack.push(invoke[1]!);
      continue;
    }
    if (/^Program \w+ (success|failed)/.test(line)) {
      stack.pop();
      continue;
    }
    if (line.startsWith('Program data: ') && stack.at(-1) === id) {
      const fields = line
        .slice('Program data: '.length)
        .split(' ')
        .filter(Boolean)
        .map((f) => Uint8Array.from(Buffer.from(f, 'base64')));
      const ev = decodeWalletEvent(fields);
      if (ev) out.push(ev);
    }
  }
  return out;
}

export interface WalletAlert {
  severity: EventSeverity;
  message: string;
  /** Transaction that emitted the event, or null for a state-account finding. */
  signature: string | null;
  event: WalletEvent | null;
}

/** Alert text for an event (only critical and warn events produce one). */
export function alertFor(ev: WalletEvent, wallet: PublicKey, signature: string | null): WalletAlert | null {
  const w = wallet.toBase58();
  switch (ev.name) {
    case 'pq:guardian-escape-started':
      return {
        severity: 'critical',
        message:
          `Guardian escape STARTED on ${w}: the PQ key alone will remove guardian ${ev.guardian?.toBase58() ?? '?'} ` +
          `at unix time ${ev.readyAt ?? '?'}. If this was not the owner, co-sign any action with the guardian now to cancel it.`,
        signature,
        event: ev,
      };
    case 'pq:guardian-escaped':
      return { severity: 'critical', message: `Guardian ${ev.guardian?.toBase58() ?? '?'} was REMOVED from ${w} by an escape.`, signature, event: ev };
    case 'pq:escape-delay-set':
      return {
        severity: 'warn',
        message: ev.delaySecs === 0n ? `Guardian escape turned off on ${w}.` : `Guardian escape enabled on ${w} with a ${ev.delaySecs}-second delay.`,
        signature,
        event: ev,
      };
    case 'pq:guardian-set':
      return { severity: 'warn', message: `Guardian of ${w} set to ${ev.guardian?.toBase58() ?? 'none'}.`, signature, event: ev };
    default:
      return null;
  }
}

/**
 * Alerts for one wallet: a running escape timer in the state account (found
 * whatever the history), plus every critical or warn event in its
 * transactions newer than `until` (a signature), newest first.
 */
export async function checkWalletAlerts(
  connection: Connection,
  p: {
    programId: PublicKey;
    state: PublicKey;
    wallet: PublicKey;
    until?: string;
    limit?: number;
    commitment?: Commitment;
    /** Pause between transaction reads, for RPC endpoints with a per-method rate limit. */
    paceMs?: number;
  },
): Promise<{ alerts: WalletAlert[]; newest: string | undefined }> {
  const commitment: Finality = p.commitment === 'finalized' ? 'finalized' : 'confirmed';
  const alerts: WalletAlert[] = [];
  const acc = await connection.getAccountInfo(p.state, commitment);
  if (acc && acc.owner.equals(p.programId)) {
    const st = decodeState(acc.data);
    if (st.escapeAfter !== 0n && st.guardian) {
      alerts.push({
        severity: 'critical',
        message:
          `Guardian escape IN PROGRESS on ${p.wallet.toBase58()}: guardian ${st.guardian.toBase58()} is removed at unix time ` +
          `${st.escapeAfter} unless it co-signs an action before then.`,
        signature: null,
        event: null,
      });
    }
  }
  const sigs = await connection.getSignaturesForAddress(p.state, { until: p.until, limit: p.limit ?? 100 }, commitment);
  for (const s of sigs) {
    if (s.err) continue;
    if (p.paceMs) await new Promise((r) => setTimeout(r, p.paceMs));
    const tx = await connection.getTransaction(s.signature, { commitment, maxSupportedTransactionVersion: MAX_SUPPORTED_TX_VERSION });
    for (const ev of parseWalletEvents(tx?.meta?.logMessages ?? [], p.programId)) {
      const a = alertFor(ev, p.wallet, s.signature);
      if (a) alerts.push(a);
    }
  }
  return { alerts, newest: sigs[0]?.signature ?? p.until };
}

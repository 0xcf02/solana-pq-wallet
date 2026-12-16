/**
 * Guardian-escape watcher (protocol v4, second review item 7).
 *
 * A wallet that opted into the guardian escape (`SetEscapeDelay`) can lose its
 * guardian to whoever holds the PQ seed alone, once the opted-in delay has
 * passed without a guardian co-signed action. This watcher is the guardian's
 * early warning: it reads each wallet's state account (a running escape timer
 * is reported even if the watcher started late) and the program's events in
 * the wallet's transactions, and prints and optionally POSTs an alert for:
 *
 *   critical  pq:guardian-escape-started, pq:guardian-escaped, a running timer
 *   warn      pq:escape-delay-set, pq:guardian-set
 *
 * Usage (read-only; it never signs or sends a transaction):
 *
 *   WALLETS=<wallet address>[,<wallet address>...] \
 *   RPC_URL=https://api.devnet.solana.com \
 *   WEBHOOK_URL=https://hooks.example/alert   # optional: JSON POST {severity, message, signature}
 *   INTERVAL_SECS=60                          # poll interval
 *   ONCE=1                                    # one pass; exit code 2 if a critical alert was found, 1 if the RPC failed
 *   RPC_PACE_MS=0                             # pause between transaction reads (public RPCs rate-limit getTransaction)
 *   npm run escape-watch -w packages/sdk
 *
 * `WALLETS` takes wallet (PDA) addresses or state addresses; the state account
 * is found from the wallet's on-chain state by trying both.
 */
import { Connection, PublicKey } from '@solana/web3.js';
import { checkWalletAlerts, decodeState, findStatePda, findWalletPda, MAX_SUPPORTED_TX_VERSION, PROGRAM_ID, type WalletAlert } from '../src/index.js';

const rpc = process.env.RPC_URL ?? 'https://api.devnet.solana.com';
const programId = new PublicKey(process.env.PROGRAM_ID ?? PROGRAM_ID.toBase58());
const webhook = process.env.WEBHOOK_URL;
const intervalMs = Number(process.env.INTERVAL_SECS ?? 60) * 1000;
const once = process.env.ONCE === '1';
const paceMs = Number(process.env.RPC_PACE_MS ?? 0);
const inputs = (process.env.WALLETS ?? '').split(',').map((s) => s.trim()).filter(Boolean);
if (inputs.length === 0) {
  console.error('WALLETS is required: a comma-separated list of PQ wallet (or state) addresses');
  process.exit(1);
}

const connection = new Connection(rpc, 'confirmed');

/** Resolve an address that is either a state PDA or a wallet PDA. */
async function resolve(addr: PublicKey): Promise<{ state: PublicKey; wallet: PublicKey }> {
  const acc = await connection.getAccountInfo(addr);
  if (acc && acc.owner.equals(programId)) {
    const st = decodeState(acc.data);
    return { state: addr, wallet: findWalletPda(st.vaultId, programId)[0] };
  }
  // A wallet PDA is system-owned: find its state through the transactions that touched it.
  const sigs = await connection.getSignaturesForAddress(addr, { limit: 25 });
  for (const s of sigs) {
    const tx = await connection.getTransaction(s.signature, { maxSupportedTransactionVersion: MAX_SUPPORTED_TX_VERSION });
    const keys = tx?.transaction.message.getAccountKeys({ accountKeysFromLookups: tx.meta?.loadedAddresses ?? undefined });
    for (let i = 0; keys && i < keys.length; i++) {
      const k = keys.get(i)!;
      const info = await connection.getAccountInfo(k);
      if (info?.owner.equals(programId) && info.data.length === 128) {
        const st = decodeState(info.data);
        if (findWalletPda(st.vaultId, programId)[0].equals(addr) && findStatePda(st.vaultId, programId)[0].equals(k)) {
          return { state: k, wallet: addr };
        }
      }
    }
  }
  throw new Error(`${addr.toBase58()} is neither a PQ wallet state account nor a wallet with a findable state`);
}

async function notify(a: WalletAlert): Promise<void> {
  const line = `[${new Date().toISOString()}] ${a.severity.toUpperCase()} ${a.message}${a.signature ? ` (tx ${a.signature})` : ''}`;
  (a.severity === 'critical' ? console.error : console.log)(line);
  if (!webhook) return;
  try {
    await fetch(webhook, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ severity: a.severity, message: a.message, signature: a.signature }),
    });
  } catch (e) {
    console.error(`webhook failed: ${e instanceof Error ? e.message : String(e)}`);
  }
}

async function main(): Promise<void> {
  const targets = await Promise.all(inputs.map((s) => resolve(new PublicKey(s))));
  const cursors = new Map<string, string | undefined>();
  const reportedTimers = new Set<string>();
  for (;;) {
    let critical = false;
    for (const t of targets) {
      const key = t.state.toBase58();
      // First pass looks at the last 100 transactions; later passes only at new ones.
      let result: Awaited<ReturnType<typeof checkWalletAlerts>>;
      try {
        result = await checkWalletAlerts(connection, { programId, ...t, until: cursors.get(key), paceMs });
      } catch (e) {
        // One pass failing (a rate limit, a node behind) must not stop the
        // watcher: the cursor stays where it was, so the next pass rereads.
        if (once) throw e;
        await notify({ severity: 'warn', message: `watcher could not read ${t.wallet.toBase58()} this pass, retrying: ${e instanceof Error ? e.message.split('\n')[0] : String(e)}`, signature: null, event: null });
        continue;
      }
      const { alerts, newest } = result;
      cursors.set(key, newest);
      for (const a of alerts) {
        if (a.signature === null) {
          // A running timer is re-reported once per watcher run, not every poll.
          if (reportedTimers.has(key)) continue;
          reportedTimers.add(key);
        }
        if (a.severity === 'critical') critical = true;
        await notify(a);
      }
      if (!alerts.some((a) => a.signature === null)) reportedTimers.delete(key);
    }
    if (once) process.exit(critical ? 2 : 0);
    await new Promise((r) => setTimeout(r, intervalMs));
  }
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});

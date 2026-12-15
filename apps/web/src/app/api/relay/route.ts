// SPDX-License-Identifier: BUSL-1.1
// Copyright (c) 2026 0xcf02. Licensed under the Business Source License 1.1
// (see LICENSE-BSL at the repository root). Change Date: 2030-12-16.
// Change License: Apache-2.0.
/**
 * Devnet gas relayer / paymaster for Solana PQ Wallet transactions.
 *
 * Solana still needs one Ed25519 fee-payer signature per transaction. This
 * endpoint plays that role, so a visitor can drive a post-quantum wallet
 * without holding any Ed25519 key. It is a stand-in for protocol-level fee
 * sponsorship: it can delay or refuse a transaction, but it cannot alter or
 * steal anything (every wallet action is covered by the Merkle-Winternitz
 * signature, see lib/relay-policy.ts for what the relayer key may do).
 *
 * Env:
 *   RELAYER_SECRET_KEY   Devnet keypair: JSON byte array or base58 (required)
 *   RELAY_RPC_URL        default https://api.devnet.solana.com
 *   RELAY_DRIP_LAMPORTS  SOL sent by `drip` to an initialized PQ wallet (default 0.02 SOL, 0 disables)
 *   RELAY_FLOOR_LAMPORTS drips stop below this relayer balance (default 0.5 SOL)
 */
import { Keypair, LAMPORTS_PER_SOL, PublicKey, SystemProgram, Transaction, VersionedTransaction } from '@solana/web3.js';
import { bs58, createConnection, decodeState, findWalletPda, PROGRAM_ID } from '@0xcf02/solana-pq';
import { Buffer } from 'buffer';
import { checkPolicy, isVersioned, PolicyError, POLICY_SUMMARY } from '@/lib/relay-policy';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

const RPC = process.env.RELAY_RPC_URL ?? 'https://api.devnet.solana.com';
const DRIP = Number(process.env.RELAY_DRIP_LAMPORTS ?? 0.02 * LAMPORTS_PER_SOL);
/** A drip only tops up wallets below this balance. */
const DRIP_CEILING = 0.05 * LAMPORTS_PER_SOL;
/** Refuse drips when the relayer itself runs low (fees keep priority). */
const RELAYER_FLOOR = Number(process.env.RELAY_FLOOR_LAMPORTS ?? 0.5 * LAMPORTS_PER_SOL);

const connection = createConnection(RPC);

function loadRelayer(): Keypair | null {
  const raw = process.env.RELAYER_SECRET_KEY?.trim();
  if (!raw) return null;
  try {
    return Keypair.fromSecretKey(raw.startsWith('[') ? Uint8Array.from(JSON.parse(raw) as number[]) : bs58.decode(raw));
  } catch {
    return null;
  }
}
const relayer = loadRelayer();

/** Best-effort per-IP rate limit (per server instance). */
const buckets = new Map<string, { n: number; reset: number }>();
function limited(key: string, max: number, windowMs: number): boolean {
  const now = Date.now();
  const b = buckets.get(key);
  if (!b || b.reset < now) {
    buckets.set(key, { n: 1, reset: now + windowMs });
    return false;
  }
  b.n += 1;
  return b.n > max;
}

const rentCache = new Map<number, number>();
async function rentFor(space: number): Promise<number> {
  let v = rentCache.get(space);
  if (v === undefined) {
    v = await connection.getMinimumBalanceForRentExemption(space);
    rentCache.set(space, v);
  }
  return v;
}

const json = (body: unknown, status = 200) =>
  Response.json(body, { status, headers: { 'cache-control': 'no-store' } });

function clientIp(req: Request): string {
  return req.headers.get('x-forwarded-for')?.split(',')[0]?.trim() || req.headers.get('x-real-ip') || 'local';
}

export async function GET() {
  if (!relayer) return json({ error: 'relayer is not configured (RELAYER_SECRET_KEY)' }, 503);
  return json({
    relayer: relayer.publicKey.toBase58(),
    cluster: 'devnet',
    programId: PROGRAM_ID.toBase58(),
    dripLamports: DRIP,
    policy: POLICY_SUMMARY,
  });
}

export async function POST(req: Request) {
  if (!relayer) return json({ error: 'relayer is not configured (RELAYER_SECRET_KEY)' }, 503);
  const ip = clientIp(req);
  let body: { transaction?: string; op?: string; wallet?: string; state?: string };
  try {
    body = (await req.json()) as typeof body;
  } catch {
    return json({ error: 'expected a JSON body' }, 400);
  }

  if (body.op === 'drip') return drip(ip, body.state, body.wallet);
  if (typeof body.transaction !== 'string' || body.transaction.length > 2_000) {
    return json({ error: 'expected { transaction: base64 }' }, 400);
  }
  if (limited(`tx:${ip}`, 40, 10 * 60_000)) return json({ error: 'rate limited: 40 transactions per 10 minutes' }, 429);

  const wire = Uint8Array.from(Buffer.from(body.transaction, 'base64'));
  if (wire.length === 0 || wire.length > 1232) return json({ error: 'transaction must be 1 to 1,232 bytes' }, 400);
  if (isVersioned(wire)) return json({ error: 'only legacy transactions are sponsored' }, 400);

  let tx: Transaction;
  try {
    tx = Transaction.from(wire);
  } catch {
    return json({ error: 'malformed transaction' }, 400);
  }

  try {
    const spaces = tx.instructions
      .filter((ix) => ix.programId.equals(SystemProgram.programId) && ix.data.length === 52)
      .map((ix) => Number(Buffer.from(ix.data).readBigUInt64LE(12)));
    const rents = new Map<number, number>();
    for (const s of spaces) rents.set(s, await rentFor(s));
    checkPolicy(tx, { relayer: relayer.publicKey, pqProgram: PROGRAM_ID, rentFor: (s) => rents.get(s) ?? 0 });
  } catch (e) {
    if (e instanceof PolicyError) return json({ error: `policy: ${e.message}` }, 403);
    throw e;
  }

  tx.partialSign(relayer);
  if (!tx.verifySignatures(true)) return json({ error: 'missing or invalid signatures' }, 400);
  const signed = tx.serialize();

  // Simulate the exact signed bytes, signatures verified, original blockhash.
  const sim = await connection
    .simulateTransaction(VersionedTransaction.deserialize(signed), { sigVerify: true, commitment: 'confirmed' })
    .catch((e: Error) => ({ value: { err: e.message as unknown, logs: [] as string[] | null } }));
  if (sim.value.err) {
    return json({ error: `simulation failed: ${JSON.stringify(sim.value.err)}`, logs: sim.value.logs ?? [] }, 422);
  }
  const signature = await connection.sendRawTransaction(signed, { skipPreflight: true, maxRetries: 5 });
  return json({ signature, transaction: Buffer.from(signed).toString('base64') });
}

async function drip(ip: string, state?: string, wallet?: string) {
  if (!relayer) return json({ error: 'relayer is not configured' }, 503);
  if (DRIP <= 0) return json({ error: 'drip is disabled' }, 403);
  let statePk: PublicKey;
  let walletPk: PublicKey;
  try {
    statePk = new PublicKey(state ?? '');
    walletPk = new PublicKey(wallet ?? '');
  } catch {
    return json({ error: 'expected { op: "drip", state, wallet }' }, 400);
  }
  if (limited(`drip:${ip}`, 3, 60 * 60_000)) return json({ error: 'rate limited: 3 drips per hour' }, 429);

  // Only initialized PQ wallets, verified on chain.
  const acc = await connection.getAccountInfo(statePk);
  if (!acc || !acc.owner.equals(PROGRAM_ID)) return json({ error: 'state account is not an initialized PQ wallet' }, 400);
  let expected: PublicKey;
  try {
    expected = findWalletPda(decodeState(acc.data).vaultId, PROGRAM_ID)[0];
  } catch {
    return json({ error: 'unsupported state account' }, 400);
  }
  if (!expected.equals(walletPk)) return json({ error: 'wallet does not match the state account' }, 400);

  const [balance, relayerBalance] = await Promise.all([connection.getBalance(walletPk), connection.getBalance(relayer.publicKey)]);
  if (balance >= DRIP_CEILING) return json({ error: 'wallet already holds enough Devnet SOL' }, 400);
  if (relayerBalance < RELAYER_FLOOR + DRIP) return json({ error: 'relayer is low on Devnet SOL, try the public faucet' }, 503);

  const { blockhash, lastValidBlockHeight } = await connection.getLatestBlockhash('confirmed');
  const tx = new Transaction({ feePayer: relayer.publicKey, blockhash, lastValidBlockHeight }).add(
    SystemProgram.transfer({ fromPubkey: relayer.publicKey, toPubkey: walletPk, lamports: DRIP }),
  );
  tx.sign(relayer);
  const signature = await connection.sendRawTransaction(tx.serialize(), { maxRetries: 5 });
  return json({ signature, lamports: DRIP });
}

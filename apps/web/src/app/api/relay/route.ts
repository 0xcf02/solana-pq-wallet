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
 *   PQ_*_API_KEYS        paymaster tiers, see lib/relay-metering.ts
 *
 * Paymaster tiers: `Authorization: Bearer <api key>` selects Pro, Business or
 * Enterprise; no header is the free public Devnet tier. A tier changes only
 * the off-chain metering record and its response headers (x-pq-*), never the
 * policy, the budgets or what the relayer signs. Devnet traffic is recorded
 * with `settlement: devnet-free` and never charged.
 */
import { Keypair, LAMPORTS_PER_SOL, PublicKey, SystemProgram, Transaction, VersionedTransaction } from '@solana/web3.js';
import { bs58, createConnection, decodeState, findWalletPda, PROGRAM_ID, STATE_LEN } from '@0xcf02/solana-pq';
import { effectiveTier } from '@0xcf02/solana-pq/paymaster';
import { Buffer } from 'buffer';
import { randomUUID } from 'node:crypto';
import {
  bufferAuthorityStates,
  CAPS,
  checkPolicy,
  checkRelayerOutflow,
  initializeCount,
  isVersioned,
  PolicyError,
  POLICY_SUMMARY,
  sponsoredRentLamports,
  walletStates,
} from '@/lib/relay-policy';
import {
  ApiKeyRegistry,
  enterpriseOverrides,
  meterSponsoredTransaction,
  relayNetworkLamports,
  settlementMode,
  TOKEN_ACCOUNT_BYTES,
} from '@/lib/relay-metering';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

const RPC = process.env.RELAY_RPC_URL ?? 'https://api.devnet.solana.com';
const DRIP = Number(process.env.RELAY_DRIP_LAMPORTS ?? 0.02 * LAMPORTS_PER_SOL);
/** A drip only tops up wallets below this balance. */
const DRIP_CEILING = 0.05 * LAMPORTS_PER_SOL;
/** Refuse drips when the relayer itself runs low (fees keep priority). */
const RELAYER_FLOOR = Number(process.env.RELAY_FLOOR_LAMPORTS ?? 0.5 * LAMPORTS_PER_SOL);

const connection = createConnection(RPC);
const CLUSTER = 'devnet';
const apiKeys = new ApiKeyRegistry(process.env);
const OVERRIDES = enterpriseOverrides(process.env);
const SETTLEMENT = settlementMode(process.env, CLUSTER);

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

/**
 * Best-effort fixed-window counters (per server instance, in memory). The
 * Vercel Firewall adds a platform-wide per-IP limit on top.
 */
const buckets = new Map<string, { n: number; reset: number }>();
type Cap = { max: number; windowMs: number };

function live(key: string, now: number) {
  const b = buckets.get(key);
  return b && b.reset >= now ? b : undefined;
}
/** True when `key` has already used its budget (does not count). */
function over(key: string, cap: Cap): boolean {
  return (live(key, Date.now())?.n ?? 0) >= cap.max;
}
/** True when `uses` more would exceed `key`'s budget (does not count). */
function wouldExceed(key: string, cap: Cap, uses: number): boolean {
  return (live(key, Date.now())?.n ?? 0) + uses > cap.max;
}
/** Count one use of `key`. */
function hit(key: string, cap: Cap, uses = 1): void {
  const now = Date.now();
  if (buckets.size > 50_000) for (const [k, b] of buckets) if (b.reset < now) buckets.delete(k);
  const b = live(key, now);
  if (b) b.n += uses;
  else buckets.set(key, { n: uses, reset: now + cap.windowMs });
}
/** Count one use and report whether the budget is now exceeded. */
function limited(key: string, max: number, windowMs: number): boolean {
  hit(key, { max, windowMs });
  return (live(key, Date.now())?.n ?? 0) > max;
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

const json = (body: unknown, status = 200, headers: Record<string, string> = {}) =>
  Response.json(body, { status, headers: { 'cache-control': 'no-store', ...headers } });

function clientIp(req: Request): string {
  return req.headers.get('x-forwarded-for')?.split(',')[0]?.trim() || req.headers.get('x-real-ip') || 'local';
}

export async function GET(req: Request) {
  if (!relayer) return json({ error: 'relayer is not configured (RELAYER_SECRET_KEY)' }, 503);
  const auth = apiKeys.resolve(req.headers.get('authorization'));
  if (!auth.ok) return json({ error: auth.error }, auth.status);
  const tier = effectiveTier(auth.tier, OVERRIDES);
  return json(
    {
      relayer: relayer.publicKey.toBase58(),
      cluster: CLUSTER,
      programId: PROGRAM_ID.toBase58(),
      dripLamports: DRIP,
      policy: POLICY_SUMMARY,
      tier: tier.id,
      metering: {
        actionFeeUsd: tier.actionFeeUsd,
        gasAdminBps: tier.gasAdminBps,
        freeActions: ['RotateRoot'],
        settlement: SETTLEMENT,
      },
    },
    200,
    { 'x-pq-tier': tier.id },
  );
}

export async function POST(req: Request) {
  if (!relayer) return json({ error: 'relayer is not configured (RELAYER_SECRET_KEY)' }, 503);
  const ip = clientIp(req);
  const auth = apiKeys.resolve(req.headers.get('authorization'));
  if (!auth.ok) {
    if (limited(`auth:${ip}`, 20, 10 * 60_000)) return json({ error: 'rate limited: too many invalid API keys' }, 429);
    return json({ error: auth.error }, auth.status);
  }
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
  if (limited(`tx:${ip}`, CAPS.txPerIp.max, CAPS.txPerIp.windowMs)) {
    return json({ error: 'rate limited: 40 transactions per 10 minutes' }, 429);
  }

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
    // A buffer authority must be a PQ wallet PDA: resolve the state accounts
    // named as proof, on chain (SR-03).
    const states = bufferAuthorityStates(tx).slice(0, 6);
    const stateAccounts = states.length ? await connection.getMultipleAccountsInfo(states, 'confirmed') : [];
    const walletByState = new Map<string, PublicKey>();
    stateAccounts.forEach((acc, i) => {
      if (!acc || !acc.owner.equals(PROGRAM_ID)) return;
      try {
        walletByState.set(states[i]!.toBase58(), findWalletPda(decodeState(acc.data).vaultId, PROGRAM_ID)[0]);
      } catch {
        // not a PQ wallet state account: no proof
      }
    });
    checkPolicy(tx, {
      relayer: relayer.publicKey,
      pqProgram: PROGRAM_ID,
      rentFor: (s) => rents.get(s) ?? 0,
      walletOfState: (s) => walletByState.get(s.toBase58()) ?? null,
    });
  } catch (e) {
    if (e instanceof PolicyError) return json({ error: `policy: ${e.message}` }, 403);
    throw e;
  }

  // Budgets are checked here but only charged once simulation passes, so
  // transactions with bogus signatures cannot exhaust another wallet's budget.
  const wallets = walletStates(tx, PROGRAM_ID);
  const inits = initializeCount(tx, PROGRAM_ID);
  if (wallets.some((w) => over(`wallet:${w}`, CAPS.txPerWallet))) {
    return json({ error: 'rate limited: 20 sponsored transactions per wallet per 10 minutes' }, 429);
  }
  if (inits > 0 && (over(`init:${ip}`, CAPS.initializePerIp) || over('init:global', CAPS.initializeGlobal))) {
    return json({ error: 'rate limited: sponsored wallet creation budget used, pay the rent with your own key or retry later' }, 429);
  }
  if (over('tx:global', CAPS.txGlobal)) return json({ error: 'relayer budget exhausted, retry later' }, 429);

  // Rent figures for the budgets and the metering record, fetched (and cached) before anything is signed.
  const [stateRent, tokenAccountRent] = await Promise.all([rentFor(STATE_LEN), rentFor(TOKEN_ACCOUNT_BYTES)]);
  const rent = sponsoredRentLamports(tx, { pqProgram: PROGRAM_ID, stateRent, tokenAccountRent });
  if (rent > 0 && (wouldExceed(`rent:${ip}`, CAPS.rentLamportsPerIp, rent) || wouldExceed('rent:global', CAPS.rentLamportsGlobal, rent))) {
    return json({ error: 'rate limited: sponsored rent budget used, pay the rent with your own key or retry later' }, 429);
  }
  const networkLamports = relayNetworkLamports(tx, { pqProgram: PROGRAM_ID, stateRent, tokenAccountRent });

  tx.partialSign(relayer);
  if (!tx.verifySignatures(true)) return json({ error: 'missing or invalid signatures' }, 400);
  const signed = tx.serialize();

  // Simulate the exact signed bytes, signatures verified, original blockhash,
  // and read the relayer's balance in the simulated post-state (SR-03).
  const preLamports = await connection.getBalance(relayer.publicKey, 'confirmed');
  const sim = await connection
    .simulateTransaction(VersionedTransaction.deserialize(signed), {
      sigVerify: true,
      commitment: 'confirmed',
      accounts: { encoding: 'base64', addresses: [relayer.publicKey.toBase58()] },
    })
    .catch((e: Error) => ({ value: { err: e.message as unknown, logs: [] as string[] | null, accounts: null } }));
  if (sim.value.err) {
    return json({ error: `simulation failed: ${JSON.stringify(sim.value.err)}`, logs: sim.value.logs ?? [] }, 422);
  }
  try {
    checkRelayerOutflow({ preLamports, postLamports: sim.value.accounts?.[0]?.lamports, allowedLamports: networkLamports });
  } catch (e) {
    if (e instanceof PolicyError) return json({ error: `policy: ${e.message}` }, 403);
    throw e;
  }
  for (const w of wallets) hit(`wallet:${w}`, CAPS.txPerWallet);
  if (inits > 0) {
    hit(`init:${ip}`, CAPS.initializePerIp, inits);
    hit('init:global', CAPS.initializeGlobal, inits);
  }
  if (rent > 0) {
    hit(`rent:${ip}`, CAPS.rentLamportsPerIp, rent);
    hit('rent:global', CAPS.rentLamportsGlobal, rent);
  }
  hit('tx:global', CAPS.txGlobal);
  const signature = await connection.sendRawTransaction(signed, { skipPreflight: true, maxRetries: 5 });

  // Off-chain metering: a record and headers, nothing on chain.
  const { headers, event, quote } = meterSponsoredTransaction({
    tx,
    tier: auth.tier,
    keyId: auth.keyId,
    signature,
    feePayer: relayer.publicKey,
    wallets,
    pqProgram: PROGRAM_ID,
    networkLamports,
    cluster: CLUSTER,
    settlement: SETTLEMENT,
    overrides: OVERRIDES,
    meteringId: randomUUID(),
  });
  console.log(JSON.stringify(event));
  return json(
    {
      signature,
      transaction: Buffer.from(signed).toString('base64'),
      metering: {
        tier: quote.tier,
        actions: quote.actions,
        billableActions: quote.billableActions,
        actionFeeUsd: quote.actionFeeUsd,
        gasAdminBps: quote.gasAdminBps,
        estimatedNetworkLamports: quote.networkLamports,
        settlement: SETTLEMENT,
        meteringId: event.meteringId,
      },
    },
    200,
    headers,
  );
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

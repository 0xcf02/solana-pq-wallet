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
import { Keypair, LAMPORTS_PER_SOL, PublicKey, SystemProgram, Transaction, type AddressLookupTableAccount } from '@solana/web3.js';
import {
  bs58,
  createConnection,
  decodeState,
  decodeTransaction,
  detectFormat,
  findWalletPda,
  PROGRAM_ID,
  serializeTransaction,
  signTransaction,
  STATE_LEN,
  TX_LIMITS,
  verifySignatures,
  type DecodedTransaction,
} from '@0xcf02/solana-pq';
import { effectiveTier } from '@0xcf02/solana-pq/paymaster';
import { Buffer } from 'buffer';
import { randomUUID } from 'node:crypto';
import {
  bufferAuthorityStates,
  CAPS,
  checkPolicy,
  checkRelayerOutflow,
  checkV1Config,
  initializeCount,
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
import { clientKey, createRateStore, reserveAll } from '@/lib/rate-store';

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
 * Rate budgets (SR-09): atomic reservations, shared across instances when a
 * Redis REST store is configured (see `rate-store.ts`). The Vercel Firewall
 * adds a platform-wide per-IP limit on top.
 */
const rates = createRateStore(process.env);
type Cap = { max: number; windowMs: number };
const reserveOne = (key: string, cap: Cap, uses = 1) => rates.reserve(key, cap.max, cap.windowMs, uses);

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

/** Per-IP budget key; IPv6 is grouped by /64 (SR-09). On Vercel the platform sets x-forwarded-for. */
function clientIp(req: Request): string {
  return clientKey(req.headers.get('x-forwarded-for') ?? req.headers.get('x-real-ip') ?? 'local');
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
      formats: ['legacy', 'v0', 'v1'],
      // false: budgets are counted per serverless instance (no Redis store configured).
      sharedRateLimits: rates.shared,
      tier: tier.id,
      metering: {
        actionFeeUsd: tier.actionFeeUsd,
        gasAdminBps: tier.gasAdminBps,
        freeActions: ['RotateRoot', 'ConfirmRotation'],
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
    if (!(await reserveOne(`auth:${ip}`, { max: 20, windowMs: 10 * 60_000 }))) return json({ error: 'rate limited: too many invalid API keys' }, 429);
    return json({ error: auth.error }, auth.status);
  }
  let body: { transaction?: string; op?: string; wallet?: string; state?: string };
  try {
    body = (await req.json()) as typeof body;
  } catch {
    return json({ error: 'expected a JSON body' }, 400);
  }

  if (body.op === 'drip') return drip(ip, body.state, body.wallet);
  if (typeof body.transaction !== 'string' || body.transaction.length > 5_600) {
    return json({ error: 'expected { transaction: base64 }' }, 400);
  }
  if (!(await reserveOne(`tx:${ip}`, CAPS.txPerIp))) {
    return json({ error: 'rate limited: 40 transactions per 10 minutes' }, 429);
  }

  const wire = Uint8Array.from(Buffer.from(body.transaction, 'base64'));
  // Legacy, v0 (lookup tables resolved on chain) or v1 (SIMD-0385, 4,096 B).
  let tx: DecodedTransaction;
  try {
    const format = detectFormat(wire);
    if (wire.length > TX_LIMITS[format]) return json({ error: `${format} transaction above ${TX_LIMITS[format]} bytes` }, 400);
    tx = decodeTransaction(wire);
    if (tx.lookupTableAddresses.length > 2) return json({ error: 'at most 2 address lookup tables' }, 400);
    if (tx.lookupTableAddresses.length) {
      const tables = await Promise.all(tx.lookupTableAddresses.map((a) => connection.getAddressLookupTable(a, { commitment: 'confirmed' })));
      if (tables.some((t) => !t.value)) return json({ error: 'unknown address lookup table' }, 400);
      tx = decodeTransaction(wire, tables.map((t) => t.value as AddressLookupTableAccount));
    }
    if (tx.format === 'v1') checkV1Config(tx.v1Config);
  } catch (e) {
    if (e instanceof PolicyError) return json({ error: `policy: ${e.message}` }, 403);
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
  // Every budget is reserved atomically before simulation and given back if
  // the transaction fails it (SR-09): concurrent requests cannot overshoot,
  // and transactions with bogus signatures cannot exhaust another wallet's budget.
  const releases: (() => Promise<void>)[] = [];
  const releaseAll = async () => {
    await Promise.all(releases.map((r) => r()));
  };
  const take = async (budgets: { key: string; max: number; windowMs: number; uses?: number }[]) => {
    const r = await reserveAll(rates, budgets);
    if (r) releases.push(r);
    return r !== null;
  };
  if (!(await take(wallets.map((w) => ({ key: `wallet:${w}`, ...CAPS.txPerWallet }))))) {
    return json({ error: 'rate limited: 20 sponsored transactions per wallet per 10 minutes' }, 429);
  }
  if (
    inits > 0 &&
    !(await take([
      { key: `init:${ip}`, ...CAPS.initializePerIp, uses: inits },
      { key: 'init:global', ...CAPS.initializeGlobal, uses: inits },
    ]))
  ) {
    await releaseAll();
    return json({ error: 'rate limited: sponsored wallet creation budget used, pay the rent with your own key or retry later' }, 429);
  }
  if (!(await take([{ key: 'tx:global', ...CAPS.txGlobal }]))) {
    await releaseAll();
    return json({ error: 'relayer budget exhausted, retry later' }, 429);
  }

  // Rent figures for the budgets and the metering record, fetched (and cached) before anything is signed.
  const [stateRent, tokenAccountRent] = await Promise.all([rentFor(STATE_LEN), rentFor(TOKEN_ACCOUNT_BYTES)]);
  const rent = sponsoredRentLamports(tx, { pqProgram: PROGRAM_ID, stateRent, tokenAccountRent });
  if (
    rent > 0 &&
    !(await take([
      { key: `rent:${ip}`, ...CAPS.rentLamportsPerIp, uses: rent },
      { key: 'rent:global', ...CAPS.rentLamportsGlobal, uses: rent },
    ]))
  ) {
    await releaseAll();
    return json({ error: 'rate limited: sponsored rent budget used, pay the rent with your own key or retry later' }, 429);
  }
  const networkLamports = relayNetworkLamports(tx, { pqProgram: PROGRAM_ID, stateRent, tokenAccountRent });

  const signedTx = signTransaction(tx, [relayer]);
  if (!verifySignatures(signedTx, true)) {
    await releaseAll();
    return json({ error: 'missing or invalid signatures' }, 400);
  }
  const signed = serializeTransaction(signedTx);

  // Simulate the exact signed bytes, signatures verified, original blockhash,
  // and read the relayer's balance in the simulated post-state (SR-03).
  const preLamports = await connection.getBalance(relayer.publicKey, 'confirmed');
  const sim = await simulateRaw(signed).catch((e: Error) => ({
    value: { err: e.message as unknown, logs: [] as string[] | null, accounts: null as { lamports: number }[] | null },
  }));
  if (sim.value.err) {
    await releaseAll();
    return json({ error: `simulation failed: ${JSON.stringify(sim.value.err)}`, logs: sim.value.logs ?? [] }, 422);
  }
  try {
    checkRelayerOutflow({ preLamports, postLamports: sim.value.accounts?.[0]?.lamports, allowedLamports: networkLamports });
  } catch (e) {
    await releaseAll();
    if (e instanceof PolicyError) return json({ error: `policy: ${e.message}` }, 403);
    throw e;
  }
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

/**
 * `simulateTransaction` on the raw signed bytes (any format: web3.js 1.x
 * cannot build a v1 transaction object), signatures verified.
 */
async function simulateRaw(signed: Uint8Array): Promise<{
  value: { err: unknown; logs: string[] | null; accounts: { lamports: number }[] | null };
}> {
  const res = await fetch(connection.rpcEndpoint, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      jsonrpc: '2.0',
      id: 1,
      method: 'simulateTransaction',
      params: [
        Buffer.from(signed).toString('base64'),
        {
          encoding: 'base64',
          sigVerify: true,
          commitment: 'confirmed',
          accounts: { encoding: 'base64', addresses: [relayer!.publicKey.toBase58()] },
        },
      ],
    }),
  });
  const body = (await res.json()) as { result?: { value: { err: unknown; logs: string[] | null; accounts: { lamports: number }[] | null } }; error?: { message: string } };
  if (!body.result) throw new Error(body.error?.message ?? `simulateTransaction HTTP ${res.status}`);
  return body.result;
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
  if (!(await reserveOne(`drip:${ip}`, { max: 3, windowMs: 60 * 60_000 }))) return json({ error: 'rate limited: 3 drips per hour' }, 429);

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

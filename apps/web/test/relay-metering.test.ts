// SPDX-License-Identifier: BUSL-1.1
// Copyright (c) 2026 0xcf02. Licensed under the Business Source License 1.1.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { ComputeBudgetProgram, Keypair, SystemProgram, Transaction, type TransactionInstruction } from '@solana/web3.js';
import { buildTransaction, decodeTransaction, PqWallet, PROGRAM_ID, serializeTransaction } from '@0xcf02/solana-pq';
import { checkPolicy } from '../src/lib/relay-policy';
import {
  ApiKeyRegistry,
  apiKeyId,
  enterpriseOverrides,
  meterSponsoredTransaction,
  pqTags,
  relayNetworkLamports,
  settlementMode,
} from '../src/lib/relay-metering';

const PRO = 'pro_live_0123456789abcdefghijkl';
const BIZ = 'biz_live_0123456789abcdefghijkl';
const ENT = 'ent_live_0123456789abcdefghijkl';
const env = { PQ_PRO_API_KEYS: `${PRO}, short`, PQ_BUSINESS_API_KEYS: BIZ, PQ_ENTERPRISE_API_KEYS: ENT, PQ_ENTERPRISE_GAS_ADMIN_BPS: '350' };

const relayer = Keypair.generate().publicKey;
const wallet = PqWallet.fromMasterSeed(new Uint8Array(32).fill(7));
const dest = Keypair.generate().publicKey;
const tx = (...ixs: TransactionInstruction[]) =>
  new Transaction({ feePayer: relayer, blockhash: '11111111111111111111111111111111', lastValidBlockHeight: 1 }).add(...ixs);
const rents = { pqProgram: PROGRAM_ID, stateRent: 1_781_760, tokenAccountRent: 2_039_280 };

test('no Authorization header is the free public Devnet tier', () => {
  const r = new ApiKeyRegistry(env).resolve(null);
  assert.deepEqual(r, { ok: true, tier: 'public-devnet', keyId: null });
});

test('Bearer keys map to Pro, Business and Enterprise; short keys are ignored', () => {
  const reg = new ApiKeyRegistry(env);
  assert.equal(reg.size, 3);
  for (const [key, tier] of [[PRO, 'pro'], [BIZ, 'business'], [ENT, 'enterprise']] as const) {
    const r = reg.resolve(`Bearer ${key}`);
    assert.ok(r.ok && r.tier === tier && r.keyId === apiKeyId(key));
  }
  assert.deepEqual(reg.resolve('Bearer short'), { ok: false, status: 401, error: 'invalid API key' });
});

test('unknown or malformed keys are refused, never downgraded', () => {
  const reg = new ApiKeyRegistry(env);
  assert.equal(reg.resolve('Bearer not-a-real-key-000000000000').ok, false);
  assert.equal(reg.resolve(`Basic ${PRO}`).ok, false);
  assert.equal(new ApiKeyRegistry({}).resolve(`Bearer ${PRO}`).ok, false);
});

test('the API key fingerprint never contains the key', () => {
  const id = apiKeyId(PRO);
  assert.match(id, /^k_[0-9a-f]{12}$/);
  assert.ok(!PRO.includes(id.slice(2)));
});

test('settlement: Devnet is recorded free unless the ledger is configured', () => {
  assert.equal(settlementMode({}, 'devnet'), 'devnet-free');
  assert.equal(settlementMode({ PQ_METERING_SETTLEMENT: 'ledger' }, 'devnet'), 'ledger');
  assert.equal(settlementMode({}, 'mainnet-beta'), 'ledger');
});

test('network cost counts signatures, priority fee and the rent the relayer funds', () => {
  const t = tx(
    ComputeBudgetProgram.setComputeUnitLimit({ units: 300_000 }),
    ComputeBudgetProgram.setComputeUnitPrice({ microLamports: 1_000 }),
    wallet.initializeInstruction(relayer),
  );
  assert.equal(relayNetworkLamports(t, rents), 5_000 + 300 + 1_781_760);
  const plain = tx(wallet.transferSol({ epoch: 0, expirySlot: 1_000n, leaf: 0, destination: dest, lamports: 1n }).instruction);
  assert.equal(relayNetworkLamports(plain, rents), 5_000);
});

test('metering: Pro bills a transfer, RotateRoot is $0, public Devnet is free, policy unchanged', () => {
  const transfer = tx(wallet.transferSol({ epoch: 0, expirySlot: 1_000n, leaf: 0, destination: dest, lamports: 1n }).instruction);
  const rotate = tx(wallet.rotateRoot({ epoch: 0 }).instruction);
  // Tiers never change what the policy accepts.
  const ctx = { relayer, pqProgram: PROGRAM_ID, rentFor: () => 0 };
  assert.doesNotThrow(() => checkPolicy(transfer, ctx));
  assert.doesNotThrow(() => checkPolicy(rotate, ctx));
  assert.deepEqual(pqTags(rotate, PROGRAM_ID), [4]);

  const base = { keyId: 'k_x', signature: 'sig', feePayer: relayer, wallets: [wallet.state.toBase58()], pqProgram: PROGRAM_ID, cluster: 'devnet', settlement: 'devnet-free' as const, meteringId: 'm' };
  const pro = meterSponsoredTransaction({ ...base, tx: transfer, tier: 'pro', networkLamports: 5_000 });
  assert.equal(pro.headers['x-pq-tier'], 'pro');
  assert.equal(pro.headers['x-pq-action-fee-usd'], '0.015000');
  assert.equal(pro.headers['x-pq-gas-admin-bps'], '1000');
  assert.equal(pro.headers['x-pq-estimated-network-lamports'], '5000');
  assert.equal(pro.headers['x-pq-billable-action'], 'true');
  assert.equal(pro.headers['x-pq-settlement'], 'devnet-free');
  assert.equal(pro.event.type, 'pq.paymaster.metering');
  assert.equal(pro.event.apiKeyId, 'k_x');
  assert.ok(!JSON.stringify(pro.event).includes(PRO));

  const rot = meterSponsoredTransaction({ ...base, tx: rotate, tier: 'business', networkLamports: 5_000 });
  assert.equal(rot.headers['x-pq-action-fee-usd'], '0.000000');
  assert.equal(rot.headers['x-pq-billable-action'], 'false');
  assert.equal(rot.headers['x-pq-metered-actions'], 'RotateRoot');

  const free = meterSponsoredTransaction({ ...base, keyId: null, tx: transfer, tier: 'public-devnet', networkLamports: 5_000 });
  assert.equal(free.headers['x-pq-action-fee-usd'], '0.000000');
  assert.equal(free.headers['x-pq-gas-admin-bps'], '0');
  assert.equal(free.headers['x-pq-billable-action'], 'false');

  const ent = meterSponsoredTransaction({ ...base, tx: transfer, tier: 'enterprise', networkLamports: 10_000, overrides: enterpriseOverrides(env) });
  assert.equal(ent.headers['x-pq-gas-admin-bps'], '350');
  assert.equal(ent.event.gasAdminLamports, 350);
});

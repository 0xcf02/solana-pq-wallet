// SPDX-License-Identifier: BUSL-1.1
// Copyright (c) 2026 0xcf02. Licensed under the Business Source License 1.1.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { Keypair, PublicKey } from '@solana/web3.js';
import { Buffer } from 'buffer';
import {
  effectiveTier,
  estimateMonthlyPaymasterCost,
  estimateNetworkLamports,
  meteringHeaders,
  meterActionTags,
  PAYMASTER_TIERS,
  quoteMetering,
  REGULAR_ACTIONS_PER_TREE,
} from '../src/paymaster.js';
import {
  buildJupiterSwapFeeQuote,
  checkJupiterBuild,
  estimateSwapFee,
  matchSwapFeeTiers,
  resolveSwapFeeBps,
  TREASURY_FEE_TIERS,
  treasuryFeeAccount,
  type JupiterBuildResponse,
} from '../src/swap-fee.js';
import { anchorDiscriminator, JUPITER_V6_PROGRAM } from '../src/jupiter.js';
import { parsePaymasterTelemetry } from '../src/relay.js';
import { Tag } from '../src/constants.js';

// ------------------------------------------------------------ paymaster

test('paymaster tiers carry the plan list prices', () => {
  assert.deepEqual(
    [PAYMASTER_TIERS.pro.monthlyPlatformFeeUsd, PAYMASTER_TIERS.pro.actionFeeUsd, PAYMASTER_TIERS.pro.gasAdminBps],
    [199, 0.015, 1_000],
  );
  assert.deepEqual(
    [PAYMASTER_TIERS.business.monthlyPlatformFeeUsd, PAYMASTER_TIERS.business.actionFeeUsd, PAYMASTER_TIERS.business.gasAdminBps],
    [999, 0.008, 800],
  );
  assert.deepEqual(PAYMASTER_TIERS.enterprise.gasAdminBpsRange, [300, 500]);
  assert.equal(PAYMASTER_TIERS['public-devnet'].actionFeeUsd, 0);
  assert.equal(PAYMASTER_TIERS['public-devnet'].gasAdminBps, 0);
});

test('enterprise overrides are clamped to the contract range; other tiers ignore them', () => {
  assert.equal(effectiveTier('enterprise', { gasAdminBps: 100 }).gasAdminBps, 300);
  assert.equal(effectiveTier('enterprise', { gasAdminBps: 420 }).gasAdminBps, 420);
  assert.equal(effectiveTier('enterprise', { actionFeeUsd: 0.5 }).actionFeeUsd, 0.005);
  assert.equal(effectiveTier('pro', { gasAdminBps: 0 }).gasAdminBps, 1_000);
});

test('RotateRoot is metered at a $0 action fee; Initialize is rent only', () => {
  const m = meterActionTags([Tag.Initialize, Tag.Execute, Tag.RotateRoot, 99]);
  assert.deepEqual(m.actions, ['Initialize', 'Execute', 'RotateRoot']);
  assert.equal(m.billableActions, 1);
  assert.equal(m.freeActions, 1);
  assert.equal(m.walletCreations, 1);
  const rotate = quoteMetering({ tier: 'pro', tags: [Tag.RotateRoot], networkLamports: 5_000 });
  assert.equal(rotate.actionFeeUsd, 0);
  assert.equal(rotate.gasAdminLamports, 500);
  const h = meteringHeaders(rotate, { settlement: 'devnet-free', meteringId: 'm1' });
  assert.equal(h['x-pq-billable-action'], 'false');
  assert.equal(h['x-pq-action-fee-usd'], '0.000000');
  assert.equal(h['x-pq-metered-actions'], 'RotateRoot');
});

test('metering quotes per tier and the free public Devnet tier', () => {
  const pro = quoteMetering({ tier: 'pro', tags: [Tag.TransferSol], networkLamports: 5_400 });
  assert.equal(pro.actionFeeUsd, 0.015);
  assert.equal(pro.gasAdminLamports, 540);
  assert.ok(pro.billable);
  const biz = quoteMetering({ tier: 'business', tags: [Tag.Execute], networkLamports: 10_000 });
  assert.equal(biz.actionFeeUsd, 0.008);
  assert.equal(biz.gasAdminLamports, 800);
  const free = quoteMetering({ tier: 'public-devnet', tags: [Tag.TransferSol, Tag.SetGuardian], networkLamports: 10_000 });
  assert.equal(free.actionFeeUsd, 0);
  assert.equal(free.gasAdminLamports, 0);
  assert.equal(free.billable, false);
  const h = meteringHeaders(pro, { settlement: 'ledger', meteringId: 'abc' });
  assert.equal(h['x-pq-tier'], 'pro');
  assert.equal(h['x-pq-gas-admin-bps'], '1000');
  assert.equal(h['x-pq-estimated-network-lamports'], '5400');
  assert.equal(h['x-pq-billable-action'], 'true');
});

test('network cost: base fee per signature, priority fee on the CU limit, rent', () => {
  assert.equal(estimateNetworkLamports({ signatures: 1 }), 5_000);
  assert.equal(estimateNetworkLamports({ signatures: 2, computeUnitLimit: 400_000, computeUnitPriceMicroLamports: 1_000 }), 10_400);
  assert.equal(estimateNetworkLamports({ signatures: 1, instructions: 2, computeUnitPriceMicroLamports: 1_000, rentLamports: 7 }), 5_407);
});

test('monthly estimate: included volume, overage, free rotations, gas admin', () => {
  const e = estimateMonthlyPaymasterCost({ tier: 'pro', actionsPerMonth: 20_000, solUsd: 200 });
  assert.equal(e.overageActions, 10_000);
  assert.equal(e.actionFeesUsd, 150);
  assert.equal(e.freeRotations, Math.ceil(20_000 / REGULAR_ACTIONS_PER_TREE));
  assert.equal(REGULAR_ACTIONS_PER_TREE, 61);
  assert.ok(e.gasAdminUsd > 0 && e.totalUsd > 349);
  const within = estimateMonthlyPaymasterCost({ tier: 'business', actionsPerMonth: 100_000, solUsd: 200 });
  assert.equal(within.overageActions, 0);
  const ent = estimateMonthlyPaymasterCost({ tier: 'enterprise', actionsPerMonth: 1_000, solUsd: 200 });
  assert.equal(ent.platformFeeUsd, null);
  assert.equal(ent.actionFeesUsd, 5);
  const free = estimateMonthlyPaymasterCost({ tier: 'public-devnet', actionsPerMonth: 5_000, solUsd: 200 });
  assert.equal(free.actionFeesUsd, 0);
  assert.equal(free.gasAdminUsd, 0);
});

test('client telemetry parser reads the metering headers', () => {
  const h = new Map(Object.entries(meteringHeaders(quoteMetering({ tier: 'business', tags: [Tag.Execute], networkLamports: 5_000 }), { settlement: 'devnet-free', meteringId: 'id-1' })));
  const t = parsePaymasterTelemetry({ get: (k) => h.get(k) ?? null })!;
  assert.equal(t.tier, 'business');
  assert.equal(t.actionFeeUsd, 0.008);
  assert.equal(t.gasAdminBps, 800);
  assert.equal(t.billableAction, true);
  assert.deepEqual(t.meteredActions, ['Execute']);
  assert.equal(t.settlement, 'devnet-free');
  assert.equal(parsePaymasterTelemetry({ get: () => null }), null);
});

// ------------------------------------------------------------ swap fees

test('swap fee tiers follow the plan schedule', () => {
  assert.equal(resolveSwapFeeBps('free'), 35);
  assert.equal(resolveSwapFeeBps('vault-plus'), 20);
  assert.equal(resolveSwapFeeBps('vault-private'), 10);
  assert.equal(resolveSwapFeeBps('treasury-guard-business'), 10);
  assert.equal(resolveSwapFeeBps('enterprise'), 5);
  assert.throws(() => resolveSwapFeeBps('platinum'), /unknown swap fee tier/);
  assert.deepEqual(matchSwapFeeTiers(10).map((t) => t.id), ['vault-private', 'treasury-guard-business']);
  assert.deepEqual(matchSwapFeeTiers(50), []);
  assert.equal(estimateSwapFee(10_000, TREASURY_FEE_TIERS.free.platformFeeBps), 35);
});

const USDC = new PublicKey('EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v');
const SOL = new PublicKey('So11111111111111111111111111111111111111112');
const treasury = Keypair.generate().publicKey;
const taker = Keypair.generate().publicKey;
const feeAccount = treasuryFeeAccount(treasury, USDC);

test('builds a Jupiter Swap V2 /build request with the tier fee and the Execute account cap', () => {
  const q = buildJupiterSwapFeeQuote({ inputMint: SOL, outputMint: USDC, amount: 1_000_000_000n, taker, tier: 'vault-plus', feeAccount });
  const u = new URL(q.url);
  assert.equal(`${u.origin}${u.pathname}`, 'https://api.jup.ag/swap/v2/build');
  assert.equal(u.searchParams.get('platformFeeBps'), '20');
  assert.equal(u.searchParams.get('feeAccount'), feeAccount.toBase58());
  assert.equal(u.searchParams.get('taker'), taker.toBase58());
  assert.equal(u.searchParams.get('maxAccounts'), '16');
  assert.equal(u.searchParams.get('slippageBps'), '50');
  assert.equal(q.onlyDirectRoutes, true);
  assert.equal(buildJupiterSwapFeeQuote({ inputMint: SOL, outputMint: USDC, amount: 1, taker, tier: 'free', feeAccount, maxAccounts: 40 }).maxAccounts, 16);
  assert.throws(() => buildJupiterSwapFeeQuote({ inputMint: SOL, outputMint: USDC, amount: 0, taker, tier: 'free', feeAccount }), /positive/);
});

function routeV2(feeBps: number, steps: number): string {
  const b = Buffer.alloc(8 + 30);
  Buffer.from(anchorDiscriminator('route_v2')).copy(b, 0);
  b.writeBigUInt64LE(1_000_000_000n, 8);
  b.writeBigUInt64LE(150_000_000n, 16);
  b.writeUInt16LE(50, 24);
  b.writeUInt16LE(feeBps, 26);
  b.writeUInt16LE(0, 28);
  b.writeUInt32LE(steps, 30);
  const step = Buffer.from('c20010270001', 'hex');
  return Buffer.concat([b, ...Array.from({ length: steps }, () => step)]).toString('base64');
}

function buildResponse(feeBps: number, steps: number, accounts = 12): JupiterBuildResponse {
  const keys = Array.from({ length: accounts - 2 }, () => ({ pubkey: Keypair.generate().publicKey.toBase58(), isSigner: false, isWritable: true }));
  const swapInfo = { ammKey: Keypair.generate().publicKey.toBase58(), label: 'Pool', inputMint: SOL.toBase58(), outputMint: USDC.toBase58(), inAmount: '1', outAmount: '1' };
  return {
    inputMint: SOL.toBase58(),
    outputMint: USDC.toBase58(),
    inAmount: '1000000000',
    outAmount: '150000000',
    otherAmountThreshold: '149250000',
    swapMode: 'ExactIn',
    slippageBps: 50,
    routePlan: Array.from({ length: steps }, () => ({ swapInfo, percent: 100 })),
    swapInstruction: {
      programId: JUPITER_V6_PROGRAM.toBase58(),
      accounts: [{ pubkey: taker.toBase58(), isSigner: true, isWritable: false }, { pubkey: feeAccount.toBase58(), isSigner: false, isWritable: true }, ...keys],
      data: routeV2(feeBps, steps),
    },
    setupInstructions: [],
  };
}

test('accepts a direct route whose signed fee matches the tier and fits one Execute', () => {
  const q = buildJupiterSwapFeeQuote({ inputMint: SOL, outputMint: USDC, amount: 1_000_000_000n, taker, tier: 'free', feeAccount });
  const plan = checkJupiterBuild(q, buildResponse(35, 1, 6), { wallet: taker });
  assert.deepEqual(plan.problems, []);
  assert.ok(plan.ok);
  assert.equal(plan.decoded?.platformFeeBps, 35);
  assert.ok(plan.budget.txBytes <= 1232);
});

test('a realistic 12-account direct route does not fit a legacy Execute today (needs v0 + lookup tables)', () => {
  const q = buildJupiterSwapFeeQuote({ inputMint: SOL, outputMint: USDC, amount: 1_000_000_000n, taker, tier: 'free', feeAccount });
  const plan = checkJupiterBuild(q, buildResponse(35, 1, 12), { wallet: taker });
  assert.equal(plan.ok, false);
  assert.ok(plan.budget.txBytes > 1232);
  assert.ok(plan.problems.some((p) => /packet limit/.test(p)));
});

test('refuses multi-hop routes, a fee that differs from the tier and routes over 16 accounts', () => {
  const q = buildJupiterSwapFeeQuote({ inputMint: SOL, outputMint: USDC, amount: 1_000_000_000n, taker, tier: 'free', feeAccount });
  assert.ok(checkJupiterBuild(q, buildResponse(35, 2)).problems.some((p) => /only direct/.test(p)));
  assert.ok(checkJupiterBuild(q, buildResponse(50, 1)).problems.some((p) => /50 bps/.test(p)));
  assert.ok(checkJupiterBuild(q, buildResponse(35, 1, 24)).problems.some((p) => /at most 16/.test(p)));
  const r = buildResponse(35, 1, 6);
  r.swapInstruction.accounts.splice(1, 1, { pubkey: Keypair.generate().publicKey.toBase58(), isSigner: false, isWritable: true });
  assert.ok(checkJupiterBuild(q, r).problems.some((p) => /fee account/.test(p)));
});

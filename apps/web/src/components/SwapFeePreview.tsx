'use client';

import { useMemo, useState } from 'react';
import { Keypair, PublicKey } from '@solana/web3.js';
import { Buffer } from 'buffer';
import { anchorDiscriminator, JUPITER_V6_PROGRAM } from '@0xcf02/solana-pq';
import {
  buildJupiterSwapFeeQuote,
  checkJupiterBuild,
  estimateSwapFee,
  SWAP_FEE_TIER_IDS,
  TREASURY_FEE_TIERS,
  treasuryFeeAccount,
  type JupiterBuildResponse,
  type SwapFeeTierId,
} from '@0xcf02/solana-pq/swap-fee';

const SOL = 'So11111111111111111111111111111111111111112';
const USDC = 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v';
/** Accounts of Jupiter's `route_v2` before any pool accounts (authority, token accounts, mints, token programs, event authority, program). */
const ROUTE_V2_FIXED_ACCOUNTS = 10;

/** A synthetic single-step `route_v2` instruction in Jupiter's exact layout, carrying the tier's fee. */
function sampleBuild(feeBps: number, accounts: number, taker: PublicKey, feeAccount: PublicKey, amount: bigint): JupiterBuildResponse {
  const head = Buffer.alloc(8 + 30);
  Buffer.from(anchorDiscriminator('route_v2')).copy(head, 0);
  head.writeBigUInt64LE(amount, 8);
  head.writeBigUInt64LE((amount * 150n) / 1000n, 16);
  head.writeUInt16LE(50, 24);
  head.writeUInt16LE(feeBps, 26);
  head.writeUInt16LE(0, 28);
  head.writeUInt32LE(1, 30);
  const step = Buffer.from('c20010270001', 'hex');
  const pool = Array.from({ length: Math.max(0, accounts - 2) }, () => ({ pubkey: Keypair.generate().publicKey.toBase58(), isSigner: false, isWritable: true }));
  const info = { ammKey: Keypair.generate().publicKey.toBase58(), label: 'sample pool', inputMint: SOL, outputMint: USDC, inAmount: amount.toString(), outAmount: '0' };
  return {
    inputMint: SOL,
    outputMint: USDC,
    inAmount: amount.toString(),
    outAmount: '0',
    otherAmountThreshold: '0',
    swapMode: 'ExactIn',
    slippageBps: 50,
    routePlan: [{ swapInfo: info, percent: 100 }],
    swapInstruction: {
      programId: JUPITER_V6_PROGRAM.toBase58(),
      accounts: [{ pubkey: taker.toBase58(), isSigner: true, isWritable: false }, { pubkey: feeAccount.toBase58(), isSigner: false, isWritable: true }, ...pool],
      data: Buffer.concat([head, step]).toString('base64'),
    },
  };
}

/**
 * Swap routing fee preview: the Jupiter Swap V2 `/build` request a vault
 * would send for each tier, the fee it signs, and whether the swap fits one
 * PQ `Execute` today.
 */
export default function SwapFeePreview({ treasury }: { treasury: string | null }) {
  const [tier, setTier] = useState<SwapFeeTierId>('free');
  const [sol, setSol] = useState(10);
  const [solUsd, setSolUsd] = useState(200);
  const [accounts, setAccounts] = useState(ROUTE_V2_FIXED_ACCOUNTS + 6);

  const view = useMemo(() => {
    const owner = treasury ? new PublicKey(treasury) : PublicKey.default;
    const feeAccount = treasuryFeeAccount(owner, new PublicKey(USDC));
    // Fixed stand-in for the PQ wallet PDA (deterministic, so server and client render the same URL).
    const taker = Keypair.fromSeed(new Uint8Array(32).fill(7)).publicKey;
    const amount = BigInt(Math.max(1, Math.round(sol * 1e9)));
    const quote = buildJupiterSwapFeeQuote({ inputMint: SOL, outputMint: USDC, amount, taker, tier, feeAccount });
    const plan = checkJupiterBuild(quote, sampleBuild(quote.platformFeeBps, accounts, taker, feeAccount, amount), { wallet: taker });
    // The largest direct route that still fits, for this fee and data size.
    let maxFit = 0;
    for (let n = 2; n <= 16; n++) {
      if (checkJupiterBuild(quote, sampleBuild(quote.platformFeeBps, n, taker, feeAccount, amount), { wallet: taker }).budget.fits) maxFit = n;
    }
    return { quote, plan, feeAccount, maxFit };
  }, [tier, sol, accounts, treasury]);

  const { quote, plan } = view;
  const notional = sol * solUsd;
  return (
    <section id="swap-fee" className="card mt-10 space-y-4">
      <div>
        <h2 className="text-xl font-semibold">Swap routing fee: transparent, signed, non-custodial</h2>
        <p className="mt-1 max-w-3xl text-sm text-mute">
          A vault swap would be one Jupiter Swap V2 <span className="mono">/build</span> instruction wrapped in a PQ <span className="mono">Execute</span>. The
          fee is Jupiter&apos;s <span className="mono">platformFeeBps</span> inside the bytes the user signs, paid atomically into a treasury token account. No
          second fee transfer is added, and the helper refuses a route unless its signed fee equals the tier, it is a single direct pool, and it fits the
          1,232-byte packet. This preview uses a sample instruction in Jupiter&apos;s exact <span className="mono">route_v2</span> layout; nothing is sent.
        </p>
      </div>
      <div className="grid gap-4 md:grid-cols-4">
        <label className="block">
          <span className="label">Tier</span>
          <select className="input" value={tier} onChange={(e) => setTier(e.target.value as SwapFeeTierId)}>
            {SWAP_FEE_TIER_IDS.map((id) => (
              <option key={id} value={id}>
                {TREASURY_FEE_TIERS[id].label} ({TREASURY_FEE_TIERS[id].platformFeeBps} bps)
              </option>
            ))}
          </select>
        </label>
        <label className="block">
          <span className="label">Swap SOL to USDC</span>
          <input className="input" type="number" min={0.001} step={1} value={sol} onChange={(e) => setSol(Math.max(0.001, Number(e.target.value) || 0))} />
        </label>
        <label className="block">
          <span className="label">SOL price (USD)</span>
          <input className="input" type="number" min={1} value={solUsd} onChange={(e) => setSolUsd(Math.max(1, Number(e.target.value) || 1))} />
        </label>
        <label className="block">
          <span className="label">Route accounts: {accounts}</span>
          <input className="w-full accent-[var(--color-pq)]" type="range" min={2} max={24} value={accounts} onChange={(e) => setAccounts(Number(e.target.value))} />
          <span className="text-[11px] text-mute">route_v2 needs {ROUTE_V2_FIXED_ACCOUNTS} + pool accounts</span>
        </label>
      </div>
      <div className="grid gap-3 md:grid-cols-4">
        <div className="rounded-xl border border-edge p-3">
          <div className="mono text-2xl text-pq">{quote.platformFeeBps} bps</div>
          <div className="text-[11px] text-mute">platformFeeBps signed in the swap</div>
        </div>
        <div className="rounded-xl border border-edge p-3">
          <div className="mono text-2xl">${estimateSwapFee(notional, quote.platformFeeBps).toFixed(2)}</div>
          <div className="text-[11px] text-mute">fee on a ${notional.toLocaleString('en-US')} swap</div>
        </div>
        <div className="rounded-xl border border-edge p-3">
          <div className={`mono text-2xl ${plan.budget.fits ? 'text-pq' : 'text-bad'}`}>
            {plan.budget.txBytes.toLocaleString('en-US')} B
          </div>
          <div className="text-[11px] text-mute">PQ Execute transaction (limit 1,232)</div>
        </div>
        <div className="rounded-xl border border-edge p-3">
          <div className="mono text-2xl">{view.maxFit}</div>
          <div className="text-[11px] text-mute">max route accounts that fit today</div>
        </div>
      </div>
      <div className={`rounded-xl border p-3 text-sm ${plan.ok ? 'border-pq/40 bg-pq/5 text-pq' : 'border-warn/40 bg-warn/5 text-warn'}`}>
        {plan.ok ? (
          'This route fits one PQ Execute and its signed fee matches the tier.'
        ) : (
          <>
            <b>Refused before signing:</b> {plan.problems.join('; ')}. Real Jupiter routes need more accounts than a legacy Execute can carry, which is why
            swap routing is planned for Q2 2027, with v0 transactions and address lookup tables inside Execute.
          </>
        )}
      </div>
      <div>
        <div className="label">Jupiter Swap V2 /build request (API key sent as x-api-key, never in the URL)</div>
        <pre className="mono overflow-x-auto rounded-xl border border-edge bg-ink p-3 text-[11px] text-slate-300">{quote.url}</pre>
        <div className="mt-1 text-[11px] text-mute">
          Fee account {view.feeAccount.toBase58()}: the USDC associated token account of{' '}
          {treasury ? <span className="mono">{treasury}</span> : 'a placeholder owner (set TREASURY_FEE_RECIPIENT to the treasury PQ wallet)'}.
        </div>
      </div>
    </section>
  );
}

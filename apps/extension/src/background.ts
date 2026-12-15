/**
 * Background service worker: key custody, Devnet client, dApp approvals.
 *
 * dApp transactions arrive through the Wallet Standard
 * (`solana:signAndSendTransaction`). The wallet address is a PDA that cannot
 * produce an Ed25519 signature, so the instruction that needs the wallet's
 * signature is wrapped into a PQ-signed `Execute` and the gas burner pays
 * the fee. The user approves every request in a popup window.
 */
import {
  ComputeBudgetProgram,
  LAMPORTS_PER_SOL,
  PublicKey,
  TransactionInstruction,
  VersionedTransaction,
} from '@solana/web3.js';
import { Buffer } from 'buffer';
import {
  bitmaskString,
  createConnection,
  decodeJupiterSwap,
  estimateExecuteTransactionBytes,
  fromHex,
  inspectWalletInstruction,
  loadOrCreateBurner,
  worstRisk,
  PqWallet,
  PqWalletClient,
  randomBytes,
  remainingLeaves,
  StorageLeafTracker,
  toHex,
  type KeyValueStore,
  type SendResult,
} from '@0xcf02/solana-pq';
import { matchSwapFeeTiers } from '@0xcf02/solana-pq/swap-fee';
import { decryptSeed, encryptSeed, type EncryptedSeed } from './crypto-store.js';
import type { ActionResult, BudgetView, DappRequest, Envelope, PendingView, PopupRequest, Reply, StatusResult, SwapFeeView } from './shared.js';
import { RPC_URL } from './shared.js';

const connection = createConnection(RPC_URL);

const localStore: KeyValueStore = {
  getItem: async (k) => ((await chrome.storage.local.get(k))[k] as string | undefined) ?? null,
  setItem: async (k, v) => chrome.storage.local.set({ [k]: v }),
};
const tracker = new StorageLeafTracker(localStore);

let cached: { seedHex: string; wallet: PqWallet } | null = null;

async function sessionSeed(): Promise<string | null> {
  const { seedHex } = (await chrome.storage.session.get('seedHex')) as { seedHex?: string };
  return seedHex ?? null;
}

async function currentWallet(): Promise<PqWallet | null> {
  const seedHex = await sessionSeed();
  if (!seedHex) return null;
  if (cached?.seedHex !== seedHex) cached = { seedHex, wallet: PqWallet.fromMasterSeed(fromHex(seedHex)) };
  return cached.wallet;
}

async function requireClient(): Promise<PqWalletClient> {
  const wallet = await currentWallet();
  if (!wallet) throw new Error('wallet is locked');
  const burner = await loadOrCreateBurner(localStore);
  return new PqWalletClient(connection, wallet, burner, { tracker, cluster: 'devnet' });
}

async function origins(): Promise<string[]> {
  const { origins: o } = (await chrome.storage.local.get('origins')) as { origins?: string[] };
  return o ?? [];
}

const toResult = (r: SendResult): ActionResult => ({
  signature: r.signature,
  explorerUrl: r.explorerUrl,
  txBytes: r.txBytes,
  computeUnits: r.computeUnits,
  leaf: r.action?.leaf,
  epoch: r.action?.epoch,
});

// ---------------------------------------------------------------- approvals

interface Decision {
  approved: boolean;
  /** The user ticked the high-risk acknowledgment. */
  acknowledged: boolean;
  /** The view on screen when the user decided. */
  shown: PendingView;
}

interface Pending {
  view: PendingView;
  resolve: (d: Decision) => void;
  windowId?: number;
  /** Rebuilds the view when the popup asks for it (after an unlock, the risk review becomes available). */
  build?: () => Promise<Omit<PendingView, 'id'>>;
}
const pending = new Map<string, Pending>();

async function askUser(view: Omit<PendingView, 'id'>, build?: Pending['build']): Promise<Decision> {
  const id = toHex(randomBytes(8));
  const approved = new Promise<Decision>((resolve) => pending.set(id, { view: { ...view, id }, resolve, build }));
  const win = await chrome.windows.create({
    url: chrome.runtime.getURL(`popup.html?approve=${id}`),
    type: 'popup',
    width: 400,
    height: 640,
  });
  const p = pending.get(id);
  if (p && win?.id !== undefined) p.windowId = win.id;
  return approved;
}

chrome.windows.onRemoved.addListener((windowId) => {
  for (const [id, p] of pending) {
    if (p.windowId === windowId) {
      pending.delete(id);
      p.resolve({ approved: false, acknowledged: false, shown: p.view });
    }
  }
});

// --------------------------------------------------------- dApp transactions

function instructionsFromWire(bytes: Uint8Array): TransactionInstruction[] {
  const vtx = VersionedTransaction.deserialize(bytes);
  const msg = vtx.message;
  if ('addressTableLookups' in msg && msg.addressTableLookups.length > 0) {
    throw new Error('address lookup tables are not supported yet');
  }
  const keys = msg.staticAccountKeys;
  return msg.compiledInstructions
    .map(
      (ci) =>
        new TransactionInstruction({
          programId: keys[ci.programIdIndex]!,
          keys: ci.accountKeyIndexes.map((i) => ({
            pubkey: keys[i]!,
            isSigner: msg.isAccountSigner(i),
            isWritable: msg.isAccountWritable(i),
          })),
          data: Buffer.from(ci.data),
        }),
    )
    .filter((ix) => !ix.programId.equals(ComputeBudgetProgram.programId));
}

/**
 * Split a dApp transaction into instructions that need no wallet signature
 * (sent as-is, paid by the burner) and the single instruction that needs the
 * wallet PDA's signature (wrapped into a PQ `Execute`).
 */
function planDappTransaction(wallet: PqWallet, bytes: Uint8Array) {
  const ixs = instructionsFromWire(bytes);
  const needsWallet = ixs.filter((ix) => ix.keys.some((k) => k.isSigner && k.pubkey.equals(wallet.address)));
  if (needsWallet.length !== 1) {
    throw new Error(
      needsWallet.length === 0
        ? 'transaction does not require the PQ wallet signature'
        : 'Solana PQ Wallet signs one wallet instruction per transaction (1,232-byte packet limit)',
    );
  }
  const target = needsWallet[0]!;
  const idx = ixs.indexOf(target);
  if (ixs.slice(idx + 1).length > 0) throw new Error('instructions after the wallet instruction are not supported');
  for (const ix of ixs) {
    for (const k of ix.keys) {
      if (k.isSigner && !k.pubkey.equals(wallet.address)) {
        throw new Error(`instruction requires an extra signer ${k.pubkey.toBase58()}`);
      }
    }
  }
  return { pre: ixs.slice(0, idx), target };
}

/** Swap fee telemetry of the wallet instruction (Jupiter v6 swaps only). */
function swapView(target: TransactionInstruction): SwapFeeView | null {
  const s = decodeJupiterSwap(target);
  if (!s) return null;
  return {
    instruction: s.instruction,
    platformFeeBps: s.platformFeeBps,
    slippageBps: s.slippageBps,
    routeSteps: s.routeSteps,
    matchingTiers: matchSwapFeeTiers(s.platformFeeBps).map((t) => `${t.label} (${t.product})`),
  };
}

/** Exact size of the PQ Execute transaction (setup instructions + Execute), before any leaf is reserved. */
function budgetView(wallet: PqWallet, pre: TransactionInstruction[], target: TransactionInstruction): BudgetView {
  const b = estimateExecuteTransactionBytes({ instruction: target, wallet: wallet.address, state: wallet.state, pre });
  return { txBytes: b.txBytes, limit: b.limit, fits: b.fits, reasons: b.reasons };
}

async function handleDapp(req: DappRequest, origin: string): Promise<unknown> {
  const known = await origins();
  if (req.type === 'dapp:connect') {
    const wallet = await currentWallet();
    if (wallet && known.includes(origin)) return { address: wallet.address.toBase58() };
    if (req.silent) return { address: null };
    const { approved } = await askUser({
      origin,
      kind: 'connect',
      summary: ['Share your PQ wallet address with this site.', 'The site cannot move funds without your approval.'],
    });
    const w = await currentWallet();
    if (!approved || !w) throw new Error('connection rejected');
    await chrome.storage.local.set({ origins: [...new Set([...known, origin])] });
    return { address: w.address.toBase58() };
  }
  if (req.type === 'dapp:disconnect') {
    await chrome.storage.local.set({ origins: known.filter((o) => o !== origin) });
    return null;
  }
  // signAndSend
  if (!known.includes(origin)) throw new Error('site is not connected');
  const bytes = Uint8Array.from(Buffer.from(req.transaction, 'base64'));
  // The review needs the wallet address, so it is (re)built when the
  // approval window asks for it, after any unlock.
  const review = async (): Promise<Omit<PendingView, 'id'>> => {
    const w = await currentWallet();
    if (!w) return { origin, kind: 'signAndSend', summary: ['Unlock the wallet to review this transaction.'] };
    const plan = planDappTransaction(w, bytes);
    const findings = inspectWalletInstruction(plan.target, w.address);
    return {
      origin,
      kind: 'signAndSend',
      summary: [
        `Program: ${plan.target.programId.toBase58()}`,
        `Accounts: ${plan.target.keys.length}, data: ${plan.target.data.length} bytes`,
        plan.pre.length ? `${plan.pre.length} unsigned setup instruction(s) paid by the gas burner` : 'No setup instructions',
        'Wrapped into a PQ Execute: burns one Merkle-Winternitz leaf.',
      ],
      findings,
      risk: worstRisk(findings),
      swap: swapView(plan.target),
      budget: budgetView(w, plan.pre, plan.target),
    };
  };
  const decision = await askUser(await review(), review);
  if (!decision.approved) throw new Error('transaction rejected');

  // Re-derive the review from the bytes that will be signed (defense in
  // depth: never rely on what the approval window reported).
  const client = await requireClient();
  const { pre, target } = planDappTransaction(client.wallet, bytes);
  const findings = inspectWalletInstruction(target, client.wallet.address);
  const risk = worstRisk(findings);
  if (risk === 'block') {
    throw new Error(`blocked by Solana PQ Wallet: ${findings.filter((f) => f.level === 'block').map((f) => f.title).join('; ')}`);
  }
  if (!decision.shown.findings) throw new Error('transaction was not reviewed: unlock the wallet and resubmit it');
  if (risk === 'high' && !decision.acknowledged) throw new Error('high-risk instruction was not acknowledged');
  // Refuse an oversized transaction before a one-time key is reserved for it.
  const budget = budgetView(client.wallet, pre, target);
  if (!budget.fits) throw new Error(`cannot sign as one PQ Execute: ${budget.reasons.join('; ')}`);
  const { state, leaf, expirySlot } = await client.nextAuth();
  const action = client.wallet.execute({ epoch: state.epoch, leaf, expirySlot, instruction: target });
  const res = await client.sendAction(action, pre);
  return toResult(res);
}

// ------------------------------------------------------------- popup calls

async function handlePopup(req: PopupRequest): Promise<unknown> {
  switch (req.type) {
    case 'status': {
      const { vault } = (await chrome.storage.local.get('vault')) as { vault?: EncryptedSeed };
      const out: StatusResult = { hasVault: !!vault, unlocked: false, origins: await origins() };
      const wallet = await currentWallet();
      if (!wallet) return out;
      const client = await requireClient();
      const [st, walletLamports, burnerLamports] = await Promise.all([
        client.fetchState(),
        connection.getBalance(wallet.address),
        connection.getBalance(client.feePayer.publicKey),
      ]);
      return {
        ...out,
        unlocked: true,
        address: wallet.address.toBase58(),
        state: wallet.state.toBase58(),
        initialized: !!st,
        epoch: st?.epoch,
        spentBitmask: st ? bitmaskString(st.spent) : undefined,
        remainingLeaves: st ? remainingLeaves(st.spent) : undefined,
        actions: st?.actions.toString(),
        walletSol: walletLamports / LAMPORTS_PER_SOL,
        burner: client.feePayer.publicKey.toBase58(),
        burnerSol: burnerLamports / LAMPORTS_PER_SOL,
      } satisfies StatusResult;
    }
    case 'create':
    case 'import': {
      if (req.password.length < 8) throw new Error('password must have at least 8 characters');
      const seed = req.type === 'create' ? randomBytes(32) : fromHex(req.seedHex);
      if (seed.length !== 32) throw new Error('seed must be 32 bytes (64 hex characters)');
      await chrome.storage.local.set({ vault: await encryptSeed(seed, req.password) });
      await chrome.storage.session.set({ seedHex: toHex(seed) });
      return { seedHex: req.type === 'create' ? toHex(seed) : undefined };
    }
    case 'unlock': {
      const { vault } = (await chrome.storage.local.get('vault')) as { vault?: EncryptedSeed };
      if (!vault) throw new Error('no wallet found');
      const seed = await decryptSeed(vault, req.password);
      await chrome.storage.session.set({ seedHex: toHex(seed) });
      return null;
    }
    case 'lock':
      await chrome.storage.session.remove('seedHex');
      cached = null;
      return null;
    case 'exportSeed': {
      const { vault } = (await chrome.storage.local.get('vault')) as { vault?: EncryptedSeed };
      if (!vault) throw new Error('no wallet found');
      return { seedHex: toHex(await decryptSeed(vault, req.password)) };
    }
    case 'initialize':
      return toResult(await (await requireClient()).initialize());
    case 'airdrop': {
      const client = await requireClient();
      const sig = await connection.requestAirdrop(client.feePayer.publicKey, LAMPORTS_PER_SOL);
      await connection.confirmTransaction({ signature: sig, ...(await connection.getLatestBlockhash()) });
      return { signature: sig };
    }
    case 'sendSol': {
      const lamports = BigInt(Math.round(parseFloat(req.sol) * LAMPORTS_PER_SOL));
      if (lamports <= 0n) throw new Error('invalid amount');
      return toResult(await (await requireClient()).transferSol(new PublicKey(req.to), lamports));
    }
    case 'sendToken': {
      const client = await requireClient();
      const mint = new PublicKey(req.mint);
      const { getMint } = await import('@solana/spl-token');
      const decimals = (await getMint(connection, mint)).decimals;
      const [whole = '0', frac = ''] = req.amount.split('.');
      const raw = BigInt(whole + frac.padEnd(decimals, '0').slice(0, decimals));
      return toResult(await client.transferToken({ mint, recipient: new PublicKey(req.to), amount: raw, decimals }));
    }
    case 'rotate': {
      const r = await (await requireClient()).rotateRoot();
      return { ...toResult(r), nextEpoch: r.nextEpoch };
    }
    case 'pending': {
      const p = pending.get(req.id);
      if (!p) throw new Error('request expired');
      if (p.build) p.view = { ...(await p.build()), id: req.id };
      return p.view;
    }
    case 'resolve': {
      const p = pending.get(req.id);
      if (p) {
        pending.delete(req.id);
        const blocked = p.view.risk === 'block';
        p.resolve({ approved: req.approved && !blocked, acknowledged: !!req.acknowledged, shown: p.view });
      }
      return null;
    }
    case 'forgetOrigin':
      await chrome.storage.local.set({ origins: (await origins()).filter((o) => o !== req.origin) });
      return null;
  }
}

chrome.runtime.onMessage.addListener((msg: Envelope<PopupRequest | DappRequest>, sender, sendResponse) => {
  const isPopup = sender.id === chrome.runtime.id && sender.url?.startsWith(chrome.runtime.getURL('')) === true;
  const run = async (): Promise<unknown> => {
    if (msg.channel === 'popup') {
      if (!isPopup) throw new Error('forbidden');
      return handlePopup(msg.request as PopupRequest);
    }
    const origin = sender.origin ?? (sender.url ? new URL(sender.url).origin : '');
    if (!origin || isPopup) throw new Error('forbidden');
    return handleDapp(msg.request as DappRequest, origin);
  };
  run().then(
    (result) => sendResponse({ ok: true, result } satisfies Reply),
    (e: unknown) => sendResponse({ ok: false, error: e instanceof Error ? e.message : String(e) } satisfies Reply),
  );
  return true;
});

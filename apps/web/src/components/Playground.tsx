'use client';

import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Keypair,
  LAMPORTS_PER_SOL,
  PublicKey,
  sendAndConfirmTransaction,
  SystemProgram,
  Transaction,
  TransactionInstruction,
} from '@solana/web3.js';
import { createMint, getAccount, getAssociatedTokenAddressSync, getOrCreateAssociatedTokenAccount, mintTo } from '@solana/spl-token';
import { Buffer } from 'buffer';
import {
  AUTH_PATH_BYTES,
  bs58,
  createConnection,
  explorerAddressUrl,
  explorerTxUrl,
  fromHex,
  isLeafSpent,
  LEAVES,
  loadOrCreateBurner,
  PqWallet,
  PqWalletClient,
  PqWalletError,
  randomBytes,
  RelayFeePayer,
  ROTATION_FALLBACK_LEAVES,
  ROTATION_LEAF,
  SIG_BYTES,
  StorageLeafTracker,
  toHex,
  TX_PACKET_LIMIT,
  type KeyValueStore,
  type SendResult,
  type WalletState,
} from '@0xcf02/solana-pq';
import {
  createBufferAccountIx,
  decodeUpgradeableAccount,
  fetchProgramGovernance,
  initializeBufferIx,
  PqUpgradeAuthority,
  BUFFER_METADATA_BYTES,
  type ProgramGovernance,
} from '@0xcf02/solana-pq/governance';
import governance from '@/data/governance-evidence.json';

const RPC = process.env.NEXT_PUBLIC_RPC_URL ?? 'https://api.devnet.solana.com';
const MEMO_PROGRAM = new PublicKey('MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr');
const SEED_KEY = 'pqw:playground:seed';
const MINT_KEY = 'pqw:playground:mint';
const GUARDIAN_KEY = 'pqw:playground:guardian';
const BUFFER_KEY = 'pqw:playground:buffer';
const RELAY_URL = process.env.NEXT_PUBLIC_RELAY_URL ?? '/api/relay';
/** Leaves available to regular actions: 0..60 (61 and 62 are rotation fallbacks, 63 is the rotation leaf). */
const REGULAR_LEAVES = ROTATION_LEAF - ROTATION_FALLBACK_LEAVES;

type FeeMode = 'relay' | 'burner';
type Tab = 'send' | 'security' | 'governance' | 'attack';
type Asset = 'sol' | 'token' | 'cpi';
const governed = governance as { program?: string; authorityWallet?: string; upgradeTx?: string; explorer?: string };

const store: KeyValueStore = {
  getItem: (k) => (typeof window === 'undefined' ? null : window.localStorage.getItem(k)),
  setItem: (k, v) => window.localStorage.setItem(k, v),
};

interface LogEntry {
  id: number;
  label: string;
  ok: boolean;
  signature?: string;
  txBytes?: number;
  cu?: number | null;
  error?: string;
}

interface LastPq {
  label: string;
  leaf: number;
  epoch: number;
  ixBytes: number;
  txBytes: number;
  cu: number | null;
  signature: string;
  payer: FeeMode;
  instruction: TransactionInstruction;
}

interface AttackResult {
  label: string;
  rejected: boolean;
  message: string;
}

const sol = (lamports: number | null) => (lamports === null ? '...' : (lamports / LAMPORTS_PER_SOL).toFixed(4));
const short = (s: string, n = 4) => `${s.slice(0, n)}...${s.slice(-n)}`;

function ExternalIcon() {
  return (
    <svg viewBox="0 0 16 16" className="h-3.5 w-3.5" fill="none" stroke="currentColor" strokeWidth="1.6" aria-hidden>
      <path d="M9 3h4v4M13 3 7 9M12 9.5V13H3V4h3.5" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  );
}

function CopyIcon({ done }: { done: boolean }) {
  return done ? (
    <svg viewBox="0 0 16 16" className="h-3.5 w-3.5" fill="none" stroke="currentColor" strokeWidth="1.8" aria-hidden>
      <path d="m3.5 8.5 3 3 6-7" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  ) : (
    <svg viewBox="0 0 16 16" className="h-3.5 w-3.5" fill="none" stroke="currentColor" strokeWidth="1.5" aria-hidden>
      <rect x="5.5" y="5.5" width="8" height="8" rx="1.5" />
      <path d="M10.5 5.5v-2a1 1 0 0 0-1-1h-6a1 1 0 0 0-1 1v6a1 1 0 0 0 1 1h2" />
    </svg>
  );
}

function Copy({ text, title = 'Copy' }: { text: string; title?: string }) {
  const [done, setDone] = useState(false);
  return (
    <button
      type="button"
      title={title}
      aria-label={title}
      className="grid h-7 w-7 place-items-center rounded-md text-mute hover:bg-edge/60 hover:text-pq"
      onClick={() => void navigator.clipboard.writeText(text).then(() => (setDone(true), setTimeout(() => setDone(false), 1200)))}
    >
      <CopyIcon done={done} />
    </button>
  );
}

function Explorer({ href, title = 'Open in Solana Explorer' }: { href: string; title?: string }) {
  return (
    <a href={href} target="_blank" rel="noreferrer" title={title} aria-label={title} className="grid h-7 w-7 place-items-center rounded-md text-mute hover:bg-edge/60 hover:text-pq">
      <ExternalIcon />
    </a>
  );
}

function Row({ title, hint, children }: { title: string; hint: string; children: React.ReactNode }) {
  return (
    <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-edge/70 bg-ink/50 p-3">
      <div className="min-w-0">
        <div className="text-sm font-medium">{title}</div>
        <div className="truncate text-xs text-mute">{hint}</div>
      </div>
      <div className="flex flex-wrap gap-2">{children}</div>
    </div>
  );
}

export default function Playground() {
  const connection = useMemo(() => createConnection(RPC), []);
  const [booted, setBooted] = useState(false);
  const [seedHex, setSeedHex] = useState<string>('');
  const [importOpen, setImportOpen] = useState(false);
  const [importHex, setImportHex] = useState('');
  const [importError, setImportError] = useState<string | null>(null);
  const [wallet, setWallet] = useState<PqWallet | null>(null);
  const [keygenMs, setKeygenMs] = useState<number | null>(null);
  const [burner, setBurner] = useState<Keypair | null>(null);
  const [state, setState] = useState<WalletState | null>(null);
  const [stateLoaded, setStateLoaded] = useState(false);
  const [attempted, setAttempted] = useState<number[]>([]);
  const [balances, setBalances] = useState<{ burner: number | null; wallet: number | null; token: string | null }>({
    burner: null,
    wallet: null,
    token: null,
  });
  const [mint, setMint] = useState<string>('');
  const [busy, setBusy] = useState<string | null>(null);
  const [log, setLog] = useState<LogEntry[]>([]);
  const [last, setLast] = useState<LastPq | null>(null);
  const [attack, setAttack] = useState<AttackResult | null>(null);
  const [tab, setTab] = useState<Tab>('send');
  const [asset, setAsset] = useState<Asset>('sol');
  const [showKeys, setShowKeys] = useState(false);
  const [showSeed, setShowSeed] = useState(false);
  const [dest, setDest] = useState('');
  const [amount, setAmount] = useState('0.01');
  const [tokenAmount, setTokenAmount] = useState('25');
  const [memo, setMemo] = useState('Authorized by a Merkle-Winternitz signature');
  const [relay, setRelay] = useState<RelayFeePayer | null>(null);
  const [relayError, setRelayError] = useState<string | null>(null);
  const [feeMode, setFeeMode] = useState<FeeMode>('relay');
  const [guardian, setGuardian] = useState<Keypair | null>(null);
  const [buffer, setBuffer] = useState<string>('');
  const [bufferAuthority, setBufferAuthority] = useState<string | null>(null);
  const [newAuthority, setNewAuthority] = useState('');
  const [governedStatus, setGovernedStatus] = useState<ProgramGovernance | null>(null);
  const logId = useRef(0);

  const tracker = useMemo(() => new StorageLeafTracker(store), []);
  const feePayer = feeMode === 'relay' ? relay : burner;
  const client = useMemo(
    () =>
      wallet && feePayer
        ? new PqWalletClient(connection, wallet, feePayer, { tracker, cluster: 'devnet', guardian: guardian ?? undefined })
        : null,
    [connection, wallet, feePayer, tracker, guardian],
  );

  const push = useCallback((e: Omit<LogEntry, 'id'>) => {
    logId.current += 1;
    setLog((l) => [{ ...e, id: logId.current }, ...l].slice(0, 40));
  }, []);

  // Boot: relay, burner, guardian, saved seed.
  useEffect(() => {
    void loadOrCreateBurner(store).then(setBurner);
    RelayFeePayer.connect(RELAY_URL)
      .then(setRelay)
      .catch((e: Error) => {
        setRelayError(e.message);
        setFeeMode('burner');
      });
    const g = window.localStorage.getItem(GUARDIAN_KEY);
    if (g) setGuardian(Keypair.fromSecretKey(bs58.decode(g)));
    const b = window.localStorage.getItem(BUFFER_KEY);
    if (b) setBuffer(b);
    const saved = window.localStorage.getItem(SEED_KEY);
    if (saved) setSeedHex(saved);
    const savedMint = window.localStorage.getItem(MINT_KEY);
    if (savedMint) setMint(savedMint);
    setBooted(true);
  }, []);

  // Derive the tree whenever the seed changes (off the main paint).
  useEffect(() => {
    if (!seedHex) return;
    const t = setTimeout(() => {
      const t0 = performance.now();
      const w = PqWallet.fromMasterSeed(fromHex(seedHex));
      setKeygenMs(Math.round(performance.now() - t0));
      setWallet(w);
    }, 30);
    return () => clearTimeout(t);
  }, [seedHex]);

  const refresh = useCallback(async () => {
    if (governed.program) {
      fetchProgramGovernance(connection, new PublicKey(governed.program)).then(setGovernedStatus).catch(() => undefined);
    }
    if (buffer) {
      connection
        .getAccountInfo(new PublicKey(buffer))
        .then((acc) => {
          if (!acc) return setBufferAuthority('closed');
          const d = decodeUpgradeableAccount(acc.data);
          setBufferAuthority(d.kind === 'buffer' ? (d.authority?.toBase58() ?? 'none') : d.kind);
        })
        .catch(() => undefined);
    }
    if (!wallet || !burner || !client) return;
    const [st, b, w] = await Promise.all([
      client.fetchState(),
      connection.getBalance(burner.publicKey),
      connection.getBalance(wallet.address),
    ]);
    setState(st);
    setStateLoaded(true);
    if (st) setAttempted(await tracker.attempted(wallet.state.toBase58(), st.epoch));
    let token: string | null = null;
    if (mint) {
      try {
        const ata = getAssociatedTokenAddressSync(new PublicKey(mint), wallet.address, true);
        const acc = await getAccount(connection, ata);
        token = (Number(acc.amount) / 1e6).toLocaleString();
      } catch {
        token = '0';
      }
    }
    setBalances({ burner: b, wallet: w, token });
  }, [wallet, burner, client, connection, tracker, mint, buffer]);

  useEffect(() => {
    void refresh().catch(() => undefined);
  }, [refresh]);

  const run = async (label: string, fn: () => Promise<void>) => {
    setBusy(label);
    try {
      await fn();
    } catch (e) {
      const msg = e instanceof PqWalletError || e instanceof Error ? e.message : String(e);
      push({ label, ok: false, error: msg });
    } finally {
      setBusy(null);
      void refresh().catch(() => undefined);
    }
  };

  const recordPq = (label: string, r: SendResult) => {
    push({ label, ok: true, signature: r.signature, txBytes: r.txBytes, cu: r.computeUnits });
    if (r.action) {
      setLast({
        label,
        leaf: r.action.leaf,
        epoch: r.action.epoch,
        ixBytes: r.action.instructionDataBytes,
        txBytes: r.txBytes,
        cu: r.computeUnits,
        signature: r.signature,
        payer: feeMode,
        instruction: r.action.instruction,
      });
      setAttack(null);
    }
  };

  const createWallet = () => {
    const hex = toHex(randomBytes(32));
    window.localStorage.setItem(SEED_KEY, hex);
    setState(null);
    setStateLoaded(false);
    setLast(null);
    setLog([]);
    setWallet(null);
    setSeedHex(hex);
    setTab('send');
  };

  const importSeed = () => {
    const hex = importHex.trim().replace(/^0x/, '');
    if (!/^[0-9a-fA-F]{64}$/.test(hex)) return setImportError('Expected 64 hex characters.');
    window.localStorage.setItem(SEED_KEY, hex.toLowerCase());
    setImportError(null);
    setState(null);
    setStateLoaded(false);
    setLast(null);
    setWallet(null);
    setSeedHex(hex.toLowerCase());
    setImportHex('');
  };

  const recipient = (): PublicKey => {
    try {
      return new PublicKey(dest.trim());
    } catch {
      return burner!.publicKey;
    }
  };

  const ensureGuardian = (): Keypair => {
    if (guardian) return guardian;
    const kp = Keypair.generate();
    window.localStorage.setItem(GUARDIAN_KEY, bs58.encode(kp.secretKey));
    setGuardian(kp);
    return kp;
  };

  // The Devnet RPC faucet is closed (HTTP 410): the gas burner is funded from faucet.solana.com.
  const ensureBurnerSol = async (min: number) => {
    const bal = await connection.getBalance(burner!.publicKey);
    if (bal < min * LAMPORTS_PER_SOL) {
      throw new Error(`gas burner needs ${min} SOL: copy its address and fund it at faucet.solana.com, or switch to the relayer`);
    }
  };

  const addSol = async () => {
    if (feeMode === 'relay') {
      const r = await relay!.drip(wallet!.state, wallet!.address);
      // The relayer returns as soon as the drip is sent: wait for it to land,
      // or the balance refresh after this action reads the old balance.
      const bh = await connection.getLatestBlockhash('confirmed');
      await connection.confirmTransaction({ signature: r.signature, ...bh }, 'confirmed');
      push({ label: `Relayer drip: ${sol(r.lamports)} SOL`, ok: true, signature: r.signature });
    } else {
      await ensureBurnerSol(0.15);
      const tx = new Transaction().add(
        SystemProgram.transfer({ fromPubkey: burner!.publicKey, toPubkey: wallet!.address, lamports: 0.1 * LAMPORTS_PER_SOL }),
      );
      const sig = await sendAndConfirmTransaction(connection, tx, [burner!]);
      push({ label: 'Funded wallet with 0.1 SOL from the gas burner', ok: true, signature: sig });
    }
  };

  const initAndFund = () =>
    run('Initialize & fund', async () => {
      if (feeMode === 'burner') await ensureBurnerSol(0.15);
      recordPq('Initialize wallet', await client!.initialize());
      await addSol();
    });

  const mintTestTokens = () =>
    run('Mint test tokens', async () => {
      await ensureBurnerSol(0.05);
      const m = await createMint(connection, burner!, burner!.publicKey, null, 6);
      const ata = await getOrCreateAssociatedTokenAccount(connection, burner!, m, wallet!.address, true);
      const sig = await mintTo(connection, burner!, m, ata.address, burner!, 1_000_000_000n);
      window.localStorage.setItem(MINT_KEY, m.toBase58());
      setMint(m.toBase58());
      push({ label: `Minted 1,000 test tokens (${m.toBase58().slice(0, 6)}...)`, ok: true, signature: sig });
    });

  const send = () => {
    if (asset === 'sol') {
      return run('PQ SOL transfer', async () => {
        const lamports = BigInt(Math.round(parseFloat(amount) * LAMPORTS_PER_SOL));
        recordPq(`Sent ${amount} SOL`, await client!.transferSol(recipient(), lamports));
      });
    }
    if (asset === 'token') {
      return run('PQ token transfer', async () => {
        const raw = BigInt(Math.round(parseFloat(tokenAmount) * 1e6));
        recordPq(`Sent ${tokenAmount} test tokens`, await client!.transferToken({ mint: new PublicKey(mint), recipient: recipient(), amount: raw, decimals: 6 }));
      });
    }
    return run('PQ CPI: memo', async () => {
      const ix = new TransactionInstruction({
        programId: MEMO_PROGRAM,
        keys: [{ pubkey: wallet!.address, isSigner: true, isWritable: false }],
        data: Buffer.from(memo),
      });
      recordPq('Arbitrary CPI: SPL Memo signed by the wallet PDA', await client!.execute(ix));
    });
  };

  const simulateAttack = async (label: string, ix: TransactionInstruction) => {
    const sim = await client!.simulate([ix]);
    const message = sim.ok ? 'UNEXPECTED: accepted' : `${sim.error?.name ?? 'Rejected'}${sim.error?.message ? `: ${sim.error.message}` : ''}`;
    setAttack({ label, rejected: !sim.ok, message });
    push({ label: `${label}: ${sim.ok ? 'accepted' : 'rejected on chain'}`, ok: !sim.ok, error: message });
  };

  const replayAttack = () => run('Replay spent signature', () => simulateAttack(`Replay of leaf ${last!.leaf}`, last!.instruction));

  const tamperAttack = () =>
    run('Tamper intent', async () => {
      // Same signature and proof, but a forged unspent leaf, no expiry and a
      // flipped payload byte: the bitmask and expiry checks pass, so the
      // program must reject it at signature verification.
      const data = Buffer.from(last!.instruction.data);
      const spent = state?.spent ?? 0n;
      let forged = -1;
      for (let i = 0; i < REGULAR_LEAVES; i++) if (i !== last!.leaf && !isLeafSpent(spent, i)) { forged = i; break; }
      if (forged < 0) throw new Error('no unspent leaf to forge: rotate the root first');
      data.writeUInt32LE(forged, 1);
      data.writeBigUInt64LE(0n, 5);
      data[data.length - 1] ^= 0x01;
      const ix = new TransactionInstruction({ programId: last!.instruction.programId, keys: last!.instruction.keys, data });
      await simulateAttack(`Tampered intent (leaf ${last!.leaf} -> ${forged}, payload changed)`, ix);
    });

  const dropGuardianAttack = () =>
    run('PQ signature without guardian', async () => {
      // nextAuth reserves the leaf (recorded as attempted) before anything is
      // signed. Leave the guardian out on purpose and only simulate: the
      // signature still reaches the RPC node, so this one-time key never
      // signs anything else.
      const { state: st, leaf, expirySlot } = await client!.nextAuth();
      const a = wallet!.transferSol({ epoch: st.epoch, leaf, expirySlot, destination: recipient(), lamports: 1n });
      await simulateAttack('Valid PQ signature, guardian missing', a.instruction);
    });

  const ready = !!client && !busy;
  const initialized = !!state;
  const hybrid = !!state?.guardian;
  const spent = state?.spent ?? 0n;
  const keysLeft = Array.from({ length: REGULAR_LEAVES }, (_, i) => i).filter((i) => !isLeafSpent(spent, i) && !attempted.includes(i)).length;
  /** Leaves this browser signed with that never landed: their signatures may be public (protocol v3 RevokeLeaves burns them). */
  const exposed = attempted.filter((i) => i < REGULAR_LEAVES && !isLeafSpent(spent, i));
  const health = keysLeft / REGULAR_LEAVES;
  const latest = log[0];

  // ---------- Empty state: no wallet in this browser ----------
  if (!booted) return <div className="mt-24 text-center text-sm text-mute">Loading...</div>;

  if (!seedHex) {
    return (
      <div className="mx-auto mt-16 max-w-md">
        <div className="card !p-8 text-center">
          <div className="mx-auto grid h-14 w-14 place-items-center rounded-2xl bg-pq/15 text-xl font-black text-pq">PQ</div>
          <h1 className="mt-5 text-2xl font-bold">Create Post-Quantum Wallet</h1>
          <p className="mt-2 text-sm text-mute">Hash-based one-time keys. One address, forever.</p>
          <p className="text-sm text-mute">{relay ? 'Devnet · fees sponsored by the relayer.' : 'Devnet · keys stay in this browser.'}</p>
          <button className="btn-primary mt-6 w-full !py-3 text-base" onClick={createWallet}>
            Create wallet
          </button>
          <button className="mt-4 text-xs text-mute hover:text-pq" onClick={() => setImportOpen((v) => !v)}>
            {importOpen ? 'Cancel import' : 'Import seed'}
          </button>
          {importOpen && (
            <div className="mt-3 flex gap-2">
              <input className="input" placeholder="64-hex master seed" value={importHex} onChange={(e) => setImportHex(e.target.value)} />
              <button className="btn-ghost" onClick={importSeed} disabled={!importHex}>Import</button>
            </div>
          )}
          {importError && <p className="mt-2 text-xs text-bad">{importError}</p>}
        </div>
      </div>
    );
  }

  if (!wallet) {
    return (
      <div className="mx-auto mt-24 max-w-md text-center">
        <div className="mx-auto h-8 w-8 animate-spin rounded-full border-2 border-edge border-t-pq" />
        <p className="mt-4 text-sm text-mute">Deriving 64 one-time keys...</p>
      </div>
    );
  }

  // ---------- Active dashboard ----------
  const address = wallet.address.toBase58();
  const tabs: { id: Tab; label: string }[] = [
    { id: 'send', label: 'Send' },
    { id: 'security', label: 'Security' },
    { id: 'governance', label: 'Governance' },
    { id: 'attack', label: 'Attack Lab' },
  ];

  return (
    <div className="mt-6 grid gap-5 lg:grid-cols-[1fr_20rem]">
      <section className="card !p-0">
        {/* Header */}
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-edge px-5 py-3">
          <div className="flex min-w-0 items-center gap-1">
            <span className="mono truncate text-sm" title={address}>{short(address, 6)}</span>
            <Copy text={address} title="Copy address" />
            <Explorer href={explorerAddressUrl(address)} />
          </div>
          <div className="flex items-center gap-2">
            {!stateLoaded ? (
              <span className="rounded-full border border-edge px-2.5 py-0.5 text-xs text-mute">Loading...</span>
            ) : initialized ? (
              <span className="rounded-full border border-pq/50 bg-pq/10 px-2.5 py-0.5 text-xs text-pq">Active · Epoch {state.epoch}</span>
            ) : (
              <span className="rounded-full border border-warn/50 bg-warn/10 px-2.5 py-0.5 text-xs text-warn">Not initialized</span>
            )}
            {hybrid && <span className="rounded-full border border-rot/50 bg-rot/10 px-2.5 py-0.5 text-xs text-rot">Hybrid</span>}
            <div className="flex rounded-full border border-edge p-0.5 text-xs" role="radiogroup" aria-label="Fee payer">
              {(['relay', 'burner'] as const).map((m) => (
                <button
                  key={m}
                  role="radio"
                  aria-checked={feeMode === m}
                  disabled={!!busy || (m === 'relay' && !relay)}
                  title={m === 'relay' ? (relay ? `Relayer ${relay.publicKey.toBase58()}` : `Relayer offline${relayError ? `: ${relayError}` : ''}`) : 'Your own Ed25519 gas burner (fees only)'}
                  onClick={() => setFeeMode(m)}
                  className={`rounded-full px-2.5 py-0.5 transition disabled:opacity-40 ${feeMode === m ? 'bg-pq text-ink' : 'text-mute hover:text-pq'}`}
                >
                  {m === 'relay' ? 'Relayer' : 'Gas burner'}
                </button>
              ))}
            </div>
          </div>
        </div>
        {feeMode === 'burner' && burner && (
          <div className="flex flex-wrap items-center gap-x-3 gap-y-1 border-b border-edge/60 bg-ink/40 px-5 py-2 text-xs text-mute">
            <span className="flex items-center">Gas burner <span className="mono ml-1">{short(burner.publicKey.toBase58())}</span></span>
            <span className="mono text-slate-200">{sol(balances.burner)} SOL</span>
            <Copy text={burner.publicKey.toBase58()} title="Copy gas burner address" />
            <a className="text-pq hover:underline" href="https://faucet.solana.com" target="_blank" rel="noreferrer">Fund at faucet.solana.com ↗</a>
          </div>
        )}

        {/* Balances */}
        <div className="px-5 pt-6">
          <div className="flex flex-wrap items-end justify-between gap-4">
            <div>
              <div className="mono text-4xl font-semibold tracking-tight">{sol(balances.wallet)} <span className="text-lg text-mute">SOL</span></div>
              <div className="mono mt-1 text-sm text-mute">{balances.token ?? '0'} TEST</div>
            </div>
            {initialized ? (
              <button className="btn-ghost !py-1.5 text-xs" disabled={!ready} onClick={() => run('Add Devnet SOL', addSol)}>
                + Devnet SOL
              </button>
            ) : (
              stateLoaded && (
                <button className="btn-primary !px-5 !py-2.5" disabled={!ready} onClick={initAndFund}>
                  {busy === 'Initialize & fund' ? 'Initializing...' : 'Initialize & Fund'}
                </button>
              )
            )}
          </div>

          {/* Key health */}
          <div className="mt-6">
            <div className="flex items-center justify-between text-xs">
              <span className="text-mute">Key health</span>
              <button className="flex items-center gap-2 text-mute hover:text-pq" onClick={() => setShowKeys((v) => !v)} aria-expanded={showKeys}>
                <span className={`mono ${health < 0.15 ? 'text-warn' : 'text-slate-200'}`}>{keysLeft} / {REGULAR_LEAVES} keys left</span>
                <span>{showKeys ? '▴' : '▾'}</span>
              </button>
            </div>
            <div className="mt-2 h-1.5 overflow-hidden rounded-full bg-ink">
              <div className={`h-full rounded-full ${health < 0.15 ? 'bg-warn' : 'bg-pq'}`} style={{ width: `${health * 100}%` }} />
            </div>
            {showKeys && (
              <div className="mt-3">
                <div className="grid gap-1" style={{ gridTemplateColumns: 'repeat(16, minmax(0, 1fr))' }}>
                  {Array.from({ length: LEAVES }, (_, i) => {
                    const isSpent = isLeafSpent(spent, i);
                    const tried = attempted.includes(i);
                    const cls = isSpent
                      ? 'bg-bad/80 text-ink'
                      : tried
                        ? 'bg-warn/70 text-ink'
                        : i >= REGULAR_LEAVES
                          ? 'border border-rot/70 text-rot'
                          : 'border border-edge text-mute';
                    return (
                      <div key={i} title={`leaf ${i}`} className={`mono grid h-6 place-items-center rounded text-[9px] ${cls}`}>
                        {i}
                      </div>
                    );
                  })}
                </div>
                <div className="mt-2 flex flex-wrap gap-4 text-[11px] text-mute">
                  <span><span className="mr-1 inline-block h-2 w-2 rounded-sm bg-bad/80" />spent on chain</span>
                  <span><span className="mr-1 inline-block h-2 w-2 rounded-sm bg-warn/70" />burned locally</span>
                  <span><span className="mr-1 inline-block h-2 w-2 rounded-sm border border-rot" />61–63 reserved for rotation</span>
                  {keygenMs !== null && <span className="ml-auto">tree derived in {keygenMs} ms</span>}
                </div>
              </div>
            )}
          </div>
        </div>

        {/* Action tabs */}
        <div className="mt-6 flex gap-1 overflow-x-auto border-b border-edge px-5" role="tablist">
          {tabs.map((t) => (
            <button
              key={t.id}
              role="tab"
              aria-selected={tab === t.id}
              onClick={() => setTab(t.id)}
              className={`-mb-px whitespace-nowrap border-b-2 px-3 py-2 text-sm transition ${tab === t.id ? 'border-pq text-pq' : 'border-transparent text-mute hover:text-slate-200'}`}
            >
              {t.label}
            </button>
          ))}
        </div>

        <div className="space-y-3 p-5">
          {!initialized && stateLoaded && <p className="text-xs text-warn">Initialize the wallet to unlock PQ actions.</p>}

          {tab === 'send' && (
            <>
              <div className="flex rounded-lg border border-edge p-0.5 text-xs" role="radiogroup" aria-label="Asset">
                {([['sol', 'SOL'], ['token', 'Test token'], ['cpi', 'Memo CPI']] as const).map(([id, label]) => (
                  <button key={id} role="radio" aria-checked={asset === id} onClick={() => setAsset(id)}
                    className={`flex-1 rounded-md px-3 py-1.5 ${asset === id ? 'bg-edge text-slate-100' : 'text-mute hover:text-slate-200'}`}>
                    {label}
                  </button>
                ))}
              </div>
              {asset === 'cpi' ? (
                <input className="input" value={memo} onChange={(e) => setMemo(e.target.value)} aria-label="Memo" />
              ) : (
                <div className="grid grid-cols-[1fr_8rem] gap-2">
                  <input className="input" placeholder="Recipient (blank = your gas burner)" value={dest} onChange={(e) => setDest(e.target.value)} aria-label="Recipient" />
                  {asset === 'sol' ? (
                    <input className="input text-right" value={amount} onChange={(e) => setAmount(e.target.value)} aria-label="Amount in SOL" />
                  ) : (
                    <input className="input text-right" value={tokenAmount} onChange={(e) => setTokenAmount(e.target.value)} aria-label="Token amount" />
                  )}
                </div>
              )}
              {asset === 'token' && !mint ? (
                <button className="btn-ghost w-full" disabled={!ready || !initialized} onClick={mintTestTokens}>
                  Mint 1,000 test tokens <span className="text-xs text-mute">(gas burner pays)</span>
                </button>
              ) : (
                <button className="btn-primary w-full !py-2.5" disabled={!ready || !initialized} onClick={send}>
                  {busy && busy.startsWith('PQ') ? 'Signing...' : asset === 'cpi' ? 'Sign & execute memo' : 'Sign with PQ key & send'}
                </button>
              )}
              <p className="text-center text-[11px] text-mute">One WOTS+ one-time key per action · 560 B signature + 96 B Merkle proof</p>
            </>
          )}

          {tab === 'security' && (
            <>
              <Row title={`Hybrid guardian ${hybrid ? '· ON' : '· off'}`} hint={hybrid ? `Ed25519 co-signer ${short(state!.guardian!.toBase58())}` : 'Require an Ed25519 co-signature on every PQ action.'}>
                {hybrid ? (
                  <button className="btn-ghost !py-1.5" disabled={!ready} onClick={() => run('Disable hybrid mode', async () => recordPq('Hybrid mode OFF', await client!.setGuardian(null)))}>Disable</button>
                ) : (
                  <button className="btn-primary !py-1.5" disabled={!ready || !initialized} onClick={() => run('Enable hybrid mode', async () => recordPq('Hybrid mode ON (PQ + guardian)', await client!.setGuardian(ensureGuardian())))}>Enable</button>
                )}
              </Row>
              <Row title="Rotate root" hint={initialized ? `Epoch ${state!.epoch} → ${state!.epoch + 1}: fresh 64-key tree, same address.` : 'Fresh 64-key tree, same address.'}>
                <button
                  className="btn-ghost !py-1.5 border-rot/50 text-rot"
                  disabled={!ready || !initialized}
                  onClick={() =>
                    run('Rotate root', async () => {
                      const r = await client!.rotateRoot();
                      recordPq(`Rotated root → epoch ${r.nextEpoch}${r.resumed ? ' (resent stored intent)' : ''}`, r);
                    })
                  }
                >
                  Rotate
                </button>
              </Row>
              <Row
                title="Revoke leaves"
                hint={
                  exposed.length
                    ? `Burn ${exposed.length} signed-but-unlanded leaf${exposed.length > 1 ? 's' : ''} (${exposed.slice(0, 6).join(', ')}${exposed.length > 6 ? '…' : ''}) on chain.`
                    : 'Burns leaves whose signatures were broadcast but never landed. None now.'
                }
              >
                <button
                  className="btn-ghost !py-1.5"
                  disabled={!ready || !initialized || exposed.length === 0}
                  onClick={() =>
                    run('Revoke leaves', async () => {
                      const r = await client!.revokeLeaves(exposed);
                      recordPq(`RevokeLeaves: burned ${exposed.join(', ')}`, r);
                    })
                  }
                >
                  Revoke
                </button>
              </Row>
              <Row title="Master seed" hint="Devnet demo only: stored in this browser's localStorage.">
                <button className="btn-ghost !py-1.5" onClick={() => setShowSeed((v) => !v)}>{showSeed ? 'Hide' : 'Reveal'}</button>
                <button className="btn-ghost !py-1.5 border-bad/40 text-bad" disabled={!!busy} onClick={() => window.confirm('Replace this wallet with a new one? Back up the seed first.') && createWallet()}>New wallet</button>
              </Row>
              {showSeed && <div className="mono break-all rounded-lg border border-warn/40 bg-warn/5 p-2 text-xs text-warn">{seedHex}</div>}
            </>
          )}

          {tab === 'governance' && (
            <>
              {governed.program && (
                <Row
                  title="Governed demo program"
                  hint={
                    governedStatus
                      ? governedStatus.authority?.toBase58() === governed.authorityWallet
                        ? `Upgrade authority is a PQ wallet PDA (${short(governed.authorityWallet!)}), read live.`
                        : `Authority: ${governedStatus.authority?.toBase58() ?? 'immutable'}`
                      : 'Reading upgrade authority live...'
                  }
                >
                  <Explorer href={explorerAddressUrl(governed.program)} title="Program in Explorer" />
                  {governed.upgradeTx && <a className="btn-ghost !py-1.5 text-xs" href={explorerTxUrl(governed.upgradeTx)} target="_blank" rel="noreferrer">PQ upgrade tx ↗</a>}
                </Row>
              )}
              {buffer ? (
                <>
                  <Row
                    title="Your governed buffer"
                    hint={`${short(buffer)} · authority ${bufferAuthority === address ? 'your PQ wallet' : bufferAuthority ? short(bufferAuthority) : '...'}`}
                  >
                    <Explorer href={explorerAddressUrl(buffer)} />
                    <button
                      className="btn-ghost !py-1.5"
                      disabled={!ready || bufferAuthority !== address}
                      onClick={() =>
                        run('PQ-signed Close', async () => {
                          recordPq('Buffer closed by PQ signature (rent reclaimed)', await new PqUpgradeAuthority(client!).closeBuffer(new PublicKey(buffer), wallet.address));
                          window.localStorage.removeItem(BUFFER_KEY);
                          setBuffer('');
                        })
                      }
                    >
                      Close
                    </button>
                  </Row>
                  <div className="flex gap-2">
                    <input className="input" placeholder="New authority address" value={newAuthority} onChange={(e) => setNewAuthority(e.target.value)} />
                    <button
                      className="btn-primary whitespace-nowrap"
                      disabled={!ready || bufferAuthority !== address || !newAuthority}
                      onClick={() =>
                        run('PQ-signed SetAuthority', async () => {
                          recordPq('Authority handed off by PQ signature', await new PqUpgradeAuthority(client!).setBufferAuthority(new PublicKey(buffer), new PublicKey(newAuthority.trim())));
                        })
                      }
                    >
                      Hand off
                    </button>
                  </div>
                </>
              ) : (
                <Row title="Create governed buffer" hint="A loader-v3 buffer whose upgrade authority is your PQ wallet.">
                  <button
                    className="btn-primary !py-1.5"
                    disabled={!ready || !initialized}
                    onClick={() =>
                      run('Create governed buffer', async () => {
                        const kp = Keypair.generate();
                        const rent = await connection.getMinimumBalanceForRentExemption(BUFFER_METADATA_BYTES);
                        const r = await client!.send(
                          [createBufferAccountIx(client!.feePayer.publicKey, kp.publicKey, 0, rent), initializeBufferIx(kp.publicKey, wallet.address, wallet.state)],
                          [kp],
                        );
                        window.localStorage.setItem(BUFFER_KEY, kp.publicKey.toBase58());
                        setBuffer(kp.publicKey.toBase58());
                        push({ label: 'Buffer created, authority = PQ wallet', ok: true, signature: r.signature, txBytes: r.txBytes, cu: r.computeUnits });
                      })
                    }
                  >
                    Create
                  </button>
                </Row>
              )}
            </>
          )}

          {tab === 'attack' && (
            <>
              <Row title="Replay spent signature" hint={last ? `Resubmit leaf ${last.leaf} as is: expect LeafAlreadySpent (SignatureExpired after ~2 min).` : 'Send a PQ transaction first.'}>
                <button className="btn-ghost !py-1.5 border-bad/50 text-bad" disabled={!ready || !last} onClick={replayAttack}>Replay</button>
              </Row>
              <Row title="Tamper intent" hint={last ? 'Same signature, forged leaf and payload: expect InvalidSignature.' : 'Send a PQ transaction first.'}>
                <button className="btn-ghost !py-1.5 border-bad/50 text-bad" disabled={!ready || !last} onClick={tamperAttack}>Tamper</button>
              </Row>
              {hybrid && (
                <Row title="Drop the guardian" hint="Valid PQ signature, no co-signer: expect GuardianSignatureMissing. Burns one key.">
                  <button className="btn-ghost !py-1.5 border-bad/50 text-bad" disabled={!ready} onClick={dropGuardianAttack}>Attack</button>
                </Row>
              )}
              {attack && (
                <div className={`rounded-xl border p-3 text-sm ${attack.rejected ? 'border-pq/40 bg-pq/5' : 'border-bad/50 bg-bad/10'}`}>
                  <div className={attack.rejected ? 'text-pq' : 'text-bad'}>{attack.rejected ? '✓ Rejected by the program' : '✗ Accepted'}</div>
                  <div className="mono mt-1 break-all text-xs text-mute">{attack.label} → {attack.message}</div>
                </div>
              )}
              <p className="text-[11px] text-mute">Attacks are simulated against Devnet: nothing lands, no SOL moves.</p>
            </>
          )}

          {(busy || latest) && (
            <div className="flex items-center gap-2 border-t border-edge/60 pt-3 text-xs">
              {busy ? (
                <>
                  <span className="h-3 w-3 animate-spin rounded-full border border-edge border-t-pq" />
                  <span className="text-warn">{busy}...</span>
                </>
              ) : (
                latest && <span className={`truncate ${latest.ok ? 'text-mute' : 'text-bad'}`}>{latest.ok ? '✓' : '✗'} {latest.label}{latest.error && !latest.ok ? `: ${latest.error}` : ''}</span>
              )}
            </div>
          )}
        </div>
      </section>

      {/* Right rail */}
      <aside className="space-y-4">
        <div className="card !p-4">
          <div className="flex items-center justify-between">
            <h2 className="text-xs uppercase tracking-wider text-mute">Last PQ transaction</h2>
            {last && <Explorer href={explorerTxUrl(last.signature)} title="Transaction in Explorer" />}
          </div>
          {last ? (
            <>
              <div className="mt-1 truncate text-sm">{last.label}</div>
              <div className="mt-3 grid grid-cols-2 gap-2 text-xs">
                <div className="rounded-lg bg-ink/60 p-2"><div className="text-mute">Bytes</div><div className="mono text-slate-100">{last.txBytes} / {TX_PACKET_LIMIT}</div></div>
                <div className="rounded-lg bg-ink/60 p-2"><div className="text-mute">CU</div><div className="mono text-pq">{last.cu?.toLocaleString() ?? '...'}</div></div>
                <div className="rounded-lg bg-ink/60 p-2"><div className="text-mute">Leaf #</div><div className="mono text-slate-100">{last.leaf} <span className="text-mute">· ep {last.epoch}</span></div></div>
                <div className="rounded-lg bg-ink/60 p-2"><div className="text-mute">Fee payer</div><div className="text-slate-100">{last.payer === 'relay' ? 'Relayer' : 'Gas burner'}</div></div>
              </div>
              <div className="mt-3 flex h-1.5 overflow-hidden rounded-full bg-ink" title={`signature ${SIG_BYTES} B · proof ${AUTH_PATH_BYTES} B · rest ${last.txBytes - SIG_BYTES - AUTH_PATH_BYTES} B`}>
                <div className="bg-pq" style={{ width: `${(SIG_BYTES / TX_PACKET_LIMIT) * 100}%` }} />
                <div className="bg-rot" style={{ width: `${(AUTH_PATH_BYTES / TX_PACKET_LIMIT) * 100}%` }} />
                <div className="bg-slate-500" style={{ width: `${(Math.max(0, last.txBytes - SIG_BYTES - AUTH_PATH_BYTES) / TX_PACKET_LIMIT) * 100}%` }} />
              </div>
              <div className="mt-1 flex justify-between text-[10px] text-mute">
                <span><span className="text-pq">sig</span> · <span className="text-rot">proof</span> · rest</span>
                <span>{TX_PACKET_LIMIT - last.txBytes} B headroom</span>
              </div>
            </>
          ) : (
            <p className="mt-2 text-xs text-mute">Send something to see its bytes and compute units.</p>
          )}
        </div>

        <div className="card !p-4">
          <h2 className="text-xs uppercase tracking-wider text-mute">Activity</h2>
          <ul className="mt-2 max-h-[26rem] space-y-1 overflow-y-auto text-xs">
            {log.length === 0 && <li className="py-2 text-mute">No activity yet.</li>}
            {log.map((e) => (
              <li key={e.id} className="flex items-start justify-between gap-2 border-b border-edge/40 py-2 last:border-0">
                <div className="min-w-0">
                  <div className={`truncate ${e.ok ? 'text-slate-200' : 'text-bad'}`} title={e.error ?? e.label}>{e.label}</div>
                  {e.txBytes ? (
                    <div className="mono text-[11px] text-mute">{e.txBytes} B · {e.cu?.toLocaleString() ?? '?'} CU</div>
                  ) : (
                    e.error && <div className="truncate text-[11px] text-mute" title={e.error}>{e.error}</div>
                  )}
                </div>
                {e.signature && <Explorer href={explorerTxUrl(e.signature)} title="Transaction in Explorer" />}
              </li>
            ))}
          </ul>
        </div>
      </aside>
    </div>
  );
}

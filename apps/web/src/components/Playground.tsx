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
  remainingLeaves,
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

type FeeMode = 'relay' | 'burner';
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
  digest: string;
  ixBytes: number;
  txBytes: number;
  cu: number | null;
  signature: string;
  instruction: TransactionInstruction;
}

const sol = (lamports: number | null) => (lamports === null ? '...' : (lamports / LAMPORTS_PER_SOL).toFixed(4));

export default function Playground() {
  const connection = useMemo(() => createConnection(RPC), []);
  const [seedHex, setSeedHex] = useState<string>('');
  const [importHex, setImportHex] = useState('');
  const [wallet, setWallet] = useState<PqWallet | null>(null);
  const [keygenMs, setKeygenMs] = useState<number | null>(null);
  const [burner, setBurner] = useState<Keypair | null>(null);
  const [state, setState] = useState<WalletState | null>(null);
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
  const [replay, setReplay] = useState<string | null>(null);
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
    void refresh();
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
      void refresh();
    }
  };

  const recordPq = (label: string, r: SendResult) => {
    push({ label, ok: true, signature: r.signature, txBytes: r.txBytes, cu: r.computeUnits });
    if (r.action) {
      setLast({
        label,
        leaf: r.action.leaf,
        epoch: r.action.epoch,
        digest: toHex(r.action.digest),
        ixBytes: r.action.instructionDataBytes,
        txBytes: r.txBytes,
        cu: r.computeUnits,
        signature: r.signature,
        instruction: r.action.instruction,
      });
      setReplay(null);
    }
  };

  const newSeed = () => {
    const hex = toHex(randomBytes(32));
    window.localStorage.setItem(SEED_KEY, hex);
    setState(null);
    setLast(null);
    setSeedHex(hex);
  };

  const importSeed = () => {
    const hex = importHex.trim().replace(/^0x/, '');
    if (!/^[0-9a-fA-F]{64}$/.test(hex)) return push({ label: 'Import seed', ok: false, error: 'expected 64 hex characters' });
    window.localStorage.setItem(SEED_KEY, hex.toLowerCase());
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

  const ready = !!client && !busy;
  const initialized = !!state;
  const hybrid = !!state?.guardian;

  const ensureGuardian = (): Keypair => {
    if (guardian) return guardian;
    const kp = Keypair.generate();
    window.localStorage.setItem(GUARDIAN_KEY, bs58.encode(kp.secretKey));
    setGuardian(kp);
    return kp;
  };

  return (
    <div className="mt-8 grid gap-6 lg:grid-cols-[1fr_1.1fr]">
      <div className="space-y-5">
        <div className="card">
          <h2 className="font-semibold">1. Master seed and XMSS tree</h2>
          {seedHex ? (
            <div className="mt-3 space-y-2 text-sm">
              <div>
                <span className="label">Master seed (back this up; Devnet demo only)</span>
                <div className="mono break-all rounded-lg bg-ink p-2 text-xs text-warn">{seedHex}</div>
              </div>
              {wallet && (
                <>
                  <div className="grid grid-cols-2 gap-2 text-xs">
                    <div><span className="label">Tree #0 root</span><span className="mono">{toHex(wallet.keys(0).root)}</span></div>
                    <div><span className="label">Key generation</span><span className="mono">{keygenMs} ms for 64 one-time keys</span></div>
                  </div>
                  <div>
                    <span className="label">Persistent wallet address (PDA)</span>
                    <a className="mono break-all text-sm text-pq underline" href={explorerAddressUrl(wallet.address.toBase58())} target="_blank" rel="noreferrer">
                      {wallet.address.toBase58()}
                    </a>
                  </div>
                </>
              )}
            </div>
          ) : (
            <p className="mt-2 text-sm text-mute">No wallet yet in this browser.</p>
          )}
          <div className="mt-4 flex flex-wrap gap-2">
            <button className="btn-primary" onClick={newSeed} disabled={!!busy}>Generate new wallet</button>
            <input className="input max-w-xs" placeholder="or paste a 64-hex seed" value={importHex} onChange={(e) => setImportHex(e.target.value)} />
            <button className="btn-ghost" onClick={importSeed} disabled={!importHex}>Import</button>
          </div>
        </div>

        <div className="card">
          <h2 className="font-semibold">2. Transaction fees</h2>
          <p className="mt-1 text-xs text-mute">
            Solana still needs one Ed25519 fee-payer signature per transaction. Neither option has any authority over the
            wallet: every action is authorized by the Merkle-Winternitz signature.
          </p>
          <div className="mt-3 flex flex-wrap gap-2 text-sm">
            <button className={feeMode === 'relay' ? 'btn-primary' : 'btn-ghost'} disabled={!relay || !!busy} onClick={() => setFeeMode('relay')}>
              Sponsored (Devnet relayer)
            </button>
            <button className={feeMode === 'burner' ? 'btn-primary' : 'btn-ghost'} disabled={!!busy} onClick={() => setFeeMode('burner')}>
              My own gas burner
            </button>
          </div>
          {feeMode === 'relay' && relay && (
            <div className="mt-3 space-y-1 text-xs">
              <div><span className="label">Relayer (fee payer)</span><span className="mono">{relay.publicKey.toBase58()}</span></div>
              <p className="text-mute">
                No Ed25519 key needed: the <span className="mono">/api/relay</span> paymaster checks each transaction against a strict
                policy, signs as fee payer and broadcasts. It can refuse, but it cannot change or redirect anything you signed.
              </p>
            </div>
          )}
          {relayError && <p className="mt-2 text-xs text-warn">Relayer unavailable ({relayError}): using the gas burner.</p>}
          {feeMode === 'burner' && burner && (
            <>
              <div className="mt-3 flex flex-wrap items-center gap-3 text-sm">
                <span className="mono text-xs">{burner.publicKey.toBase58()}</span>
                <span className="mono text-pq">{sol(balances.burner)} SOL</span>
              </div>
              <div className="mt-3 flex flex-wrap gap-2">
                <button
                  className="btn-ghost"
                  disabled={!!busy}
                  onClick={() =>
                    run('Airdrop 1 SOL to gas burner', async () => {
                      const sig = await connection.requestAirdrop(burner.publicKey, LAMPORTS_PER_SOL);
                      const bh = await connection.getLatestBlockhash();
                      await connection.confirmTransaction({ signature: sig, ...bh });
                      push({ label: 'Airdrop 1 SOL to gas burner', ok: true, signature: sig });
                    })
                  }
                >
                  Request airdrop
                </button>
                <a className="btn-ghost" href="https://faucet.solana.com" target="_blank" rel="noreferrer">Open faucet.solana.com</a>
              </div>
            </>
          )}
        </div>

        <div className="card">
          <h2 className="font-semibold">3. Create and fund the PQ wallet</h2>
          <div className="mt-3 grid grid-cols-3 gap-2 text-sm">
            <div><span className="label">Wallet SOL</span><span className="mono text-pq">{sol(balances.wallet)}</span></div>
            <div><span className="label">Test token</span><span className="mono">{balances.token ?? '-'}</span></div>
            <div><span className="label">Status</span><span className={initialized ? 'text-pq' : 'text-warn'}>{initialized ? 'initialized' : 'not initialized'}</span></div>
          </div>
          <div className="mt-3 flex flex-wrap gap-2">
            <button className="btn-primary" disabled={!ready || initialized} onClick={() => run('Initialize wallet', async () => recordPq('Initialize wallet', await client!.initialize()))}>
              Initialize
            </button>
            {feeMode === 'relay' && (
              <button
                className="btn-ghost"
                disabled={!ready || !initialized || !relay}
                onClick={() =>
                  run('Devnet SOL drip from the relayer', async () => {
                    const r = await relay!.drip(wallet!.state, wallet!.address);
                    push({ label: `Relayer drip: ${sol(r.lamports)} SOL to the PQ wallet`, ok: true, signature: r.signature });
                  })
                }
              >
                Get Devnet SOL
              </button>
            )}
            <button
              className="btn-ghost"
              disabled={!ready || feeMode !== 'burner'}
              title="Paid by the gas burner"
              onClick={() =>
                run('Fund wallet with 0.1 SOL', async () => {
                  const tx = new Transaction().add(
                    SystemProgram.transfer({ fromPubkey: burner!.publicKey, toPubkey: wallet!.address, lamports: 0.1 * LAMPORTS_PER_SOL }),
                  );
                  const sig = await sendAndConfirmTransaction(connection, tx, [burner!]);
                  push({ label: 'Fund wallet with 0.1 SOL', ok: true, signature: sig });
                })
              }
            >
              Fund 0.1 SOL
            </button>
            <button
              className="btn-ghost"
              disabled={!ready || feeMode !== 'burner'}
              title="Paid by the gas burner"
              onClick={() =>
                run('Create test SPL token and mint 1,000 to the wallet', async () => {
                  const m = await createMint(connection, burner!, burner!.publicKey, null, 6);
                  const ata = await getOrCreateAssociatedTokenAccount(connection, burner!, m, wallet!.address, true);
                  const sig = await mintTo(connection, burner!, m, ata.address, burner!, 1_000_000_000n);
                  window.localStorage.setItem(MINT_KEY, m.toBase58());
                  setMint(m.toBase58());
                  push({ label: `Minted 1,000 test tokens (${m.toBase58().slice(0, 6)}...)`, ok: true, signature: sig });
                })
              }
            >
              Mint test SPL
            </button>
          </div>
        </div>

        <div className="card">
          <h2 className="font-semibold">4. Post-quantum actions</h2>
          <div className="mt-3 grid grid-cols-[1fr_auto] gap-2">
            <input className="input" placeholder="Recipient (default: gas burner)" value={dest} onChange={(e) => setDest(e.target.value)} />
            <input className="input w-28" value={amount} onChange={(e) => setAmount(e.target.value)} />
          </div>
          <div className="mt-2 flex flex-wrap gap-2">
            <button
              className="btn-primary"
              disabled={!ready || !initialized}
              onClick={() =>
                run('PQ SOL transfer', async () => {
                  const lamports = BigInt(Math.round(parseFloat(amount) * LAMPORTS_PER_SOL));
                  recordPq(`PQ transfer ${amount} SOL`, await client!.transferSol(recipient(), lamports));
                })
              }
            >
              Send SOL
            </button>
            <input className="input w-24" value={tokenAmount} onChange={(e) => setTokenAmount(e.target.value)} />
            <button
              className="btn-ghost"
              disabled={!ready || !initialized || !mint}
              onClick={() =>
                run('PQ SPL transfer', async () => {
                  const raw = BigInt(Math.round(parseFloat(tokenAmount) * 1e6));
                  recordPq(
                    `PQ SPL transfer ${tokenAmount} tokens`,
                    await client!.transferToken({ mint: new PublicKey(mint), recipient: recipient(), amount: raw, decimals: 6 }),
                  );
                })
              }
            >
              Send SPL
            </button>
          </div>
          <div className="mt-3 flex gap-2">
            <input className="input" value={memo} onChange={(e) => setMemo(e.target.value)} />
            <button
              className="btn-ghost whitespace-nowrap"
              disabled={!ready || !initialized}
              onClick={() =>
                run('Arbitrary CPI: memo', async () => {
                  const ix = new TransactionInstruction({
                    programId: MEMO_PROGRAM,
                    keys: [{ pubkey: wallet!.address, isSigner: true, isWritable: false }],
                    data: Buffer.from(memo),
                  });
                  recordPq('Arbitrary CPI (SPL Memo signed by wallet PDA)', await client!.execute(ix));
                })
              }
            >
              CPI: Memo
            </button>
          </div>
          <div className="mt-3 flex flex-wrap gap-2">
            <button
              className="btn-ghost border-rot/50 text-rot"
              disabled={!ready || !initialized}
              onClick={() =>
                run('rotate_root', async () => {
                  const r = await client!.rotateRoot();
                  recordPq(`rotate_root -> epoch ${r.nextEpoch}${r.resumed ? ' (resent stored signed intent)' : ''}`, r);
                })
              }
            >
              rotate_root (new tree, same address)
            </button>
            <button
              className="btn-ghost border-bad/50 text-bad"
              disabled={!ready || !last || last.label.startsWith('Initialize')}
              onClick={() =>
                run('Replay last PQ transaction', async () => {
                  const sim = await client!.simulate([last!.instruction]);
                  const msg = sim.ok ? 'UNEXPECTED: replay succeeded' : `${sim.error?.name ?? 'rejected'}: ${sim.error?.message ?? ''}`;
                  setReplay(msg);
                  push({ label: `Replay of leaf ${last!.leaf} rejected by program`, ok: !sim.ok, error: msg });
                })
              }
            >
              Replay last signature
            </button>
          </div>
        </div>
        <div className="card">
          <div className="flex items-center justify-between">
            <h2 className="font-semibold">5. Hybrid mode: Ed25519 guardian + XMSS</h2>
            <span className={`mono text-xs ${hybrid ? 'text-pq' : 'text-mute'}`}>{hybrid ? 'ON' : 'off'}</span>
          </div>
          <p className="mt-1 text-xs text-mute">
            For the transition period an institution can require <em>both</em> signature families: every PQ action must also be
            co-signed by a classical Ed25519 guardian. Zero extra instruction bytes; one key and one signature on the wire (or one
            byte if the guardian pays the fees). Enabling, changing and disabling it are PQ-signed too.
          </p>
          <div className="mt-3 space-y-1 text-xs">
            <div><span className="label">On-chain guardian</span><span className="mono break-all">{state?.guardian?.toBase58() ?? 'none (PQ only)'}</span></div>
            {guardian && <div><span className="label">Guardian key in this browser</span><span className="mono break-all">{guardian.publicKey.toBase58()}</span></div>}
          </div>
          <div className="mt-3 flex flex-wrap gap-2">
            <button
              className="btn-primary"
              disabled={!ready || !initialized || hybrid}
              onClick={() =>
                run('Enable hybrid mode', async () => {
                  const g = ensureGuardian();
                  recordPq('SetGuardian: hybrid mode ON (PQ + guardian signatures)', await client!.setGuardian(g));
                })
              }
            >
              Enable hybrid mode
            </button>
            <button
              className="btn-ghost"
              disabled={!ready || !initialized || !hybrid}
              onClick={() => run('Disable hybrid mode', async () => recordPq('SetGuardian: hybrid mode OFF', await client!.setGuardian(null)))}
            >
              Disable
            </button>
            <button
              className="btn-ghost border-bad/50 text-bad"
              disabled={!ready || !initialized || !hybrid}
              onClick={() =>
                run('PQ-only attempt in hybrid mode', async () => {
                  // nextAuth reserves the leaf (recorded as attempted) before
                  // anything is signed. Leave the guardian out on purpose and
                  // only simulate: the signature still reaches the RPC node, so
                  // this one-time key never signs anything else.
                  const { state: st, leaf, expirySlot } = await client!.nextAuth();
                  const a = wallet!.transferSol({ epoch: st.epoch, leaf, expirySlot, destination: recipient(), lamports: 1n });
                  const sim = await client!.simulate([a.instruction]);
                  const msg = sim.ok ? 'UNEXPECTED: accepted without guardian' : `${sim.error?.name ?? 'rejected'}: ${sim.error?.message ?? ''}`;
                  push({ label: 'PQ signature without the guardian (simulated)', ok: !sim.ok, error: msg });
                })
              }
            >
              Try without guardian
            </button>
          </div>
        </div>

        <div className="card">
          <h2 className="font-semibold">6. Program governance: PQ upgrade authority</h2>
          <p className="mt-1 text-xs text-mute">
            A program&apos;s <span className="mono">BPFLoaderUpgradeable</span> authority is usually a hot Ed25519 key. Here it is the PQ
            wallet PDA: only a Merkle-Winternitz signature, wrapped by <span className="mono">Execute</span>, can upgrade the program or
            move its authority.
          </p>
          {governed.program && (
            <div className="mt-3 space-y-1 rounded-lg border border-edge/60 p-2 text-xs">
              <div className="font-semibold text-slate-200">Live Devnet program governed by a PQ wallet</div>
              <div>
                <span className="label">Program</span>
                <a className="mono break-all text-pq underline" href={explorerAddressUrl(governed.program)} target="_blank" rel="noreferrer">{governed.program}</a>
              </div>
              <div>
                <span className="label">Upgrade authority (read live from ProgramData)</span>
                <span className="mono break-all">{governedStatus ? (governedStatus.authority?.toBase58() ?? 'immutable') : '...'}</span>
              </div>
              <div className={governedStatus?.authority?.toBase58() === governed.authorityWallet ? 'text-pq' : 'text-mute'}>
                {governedStatus?.authority?.toBase58() === governed.authorityWallet ? 'Authority is a PQ wallet PDA (no private key exists for it).' : 'See docs/DEVNET.md for its history.'}
              </div>
              {governed.upgradeTx && (
                <a className="text-pq underline" href={explorerTxUrl(governed.upgradeTx)} target="_blank" rel="noreferrer">PQ-signed upgrade transaction</a>
              )}
            </div>
          )}
          <div className="mt-3 text-xs">
            <span className="label">Try it: a loader-v3 buffer whose authority is your PQ wallet</span>
            {buffer ? (
              <div className="space-y-1">
                <a className="mono break-all text-pq underline" href={explorerAddressUrl(buffer)} target="_blank" rel="noreferrer">{buffer}</a>
                <div><span className="label">Authority</span><span className="mono break-all">{bufferAuthority ?? '...'}</span></div>
              </div>
            ) : (
              <span className="text-mute">none yet</span>
            )}
          </div>
          <div className="mt-3 flex flex-wrap gap-2">
            <button
              className="btn-ghost"
              disabled={!ready || !initialized}
              onClick={() =>
                run('Create governed buffer', async () => {
                  const kp = Keypair.generate();
                  const rent = await connection.getMinimumBalanceForRentExemption(BUFFER_METADATA_BYTES);
                  const r = await client!.send(
                    [createBufferAccountIx(client!.feePayer.publicKey, kp.publicKey, 0, rent), initializeBufferIx(kp.publicKey, wallet!.address, wallet!.state)],
                    [kp],
                  );
                  window.localStorage.setItem(BUFFER_KEY, kp.publicKey.toBase58());
                  setBuffer(kp.publicKey.toBase58());
                  push({ label: 'Loader-v3 buffer created, authority = PQ wallet PDA', ok: true, signature: r.signature, txBytes: r.txBytes, cu: r.computeUnits });
                })
              }
            >
              Create governed buffer
            </button>
            <input className="input max-w-[14rem]" placeholder="new authority address" value={newAuthority} onChange={(e) => setNewAuthority(e.target.value)} />
            <button
              className="btn-primary"
              disabled={!ready || !initialized || !buffer || bufferAuthority !== wallet?.address.toBase58() || !newAuthority}
              onClick={() =>
                run('PQ-signed SetAuthority', async () => {
                  const next = new PublicKey(newAuthority.trim());
                  recordPq('PQ-signed loader-v3 SetAuthority (authority hand-off)', await new PqUpgradeAuthority(client!).setBufferAuthority(new PublicKey(buffer), next));
                })
              }
            >
              PQ SetAuthority
            </button>
            <button
              className="btn-ghost"
              disabled={!ready || !initialized || !buffer || bufferAuthority !== wallet?.address.toBase58()}
              onClick={() =>
                run('PQ-signed Close', async () => {
                  recordPq('PQ-signed loader-v3 Close (rent back to the PQ wallet)', await new PqUpgradeAuthority(client!).closeBuffer(new PublicKey(buffer), wallet!.address));
                  window.localStorage.removeItem(BUFFER_KEY);
                  setBuffer('');
                })
              }
            >
              PQ Close (reclaim rent)
            </button>
          </div>
        </div>
      </div>

      <div className="space-y-5">
        <div className="card">
          <div className="flex items-center justify-between">
            <h2 className="font-semibold">Spent-leaf bitmask</h2>
            <span className="mono text-xs text-mute">
              epoch {state?.epoch ?? '-'} | {state ? remainingLeaves(state.spent) : '-'} keys left | {state ? state.actions.toString() : '-'} actions{hybrid ? ' | hybrid' : ''}
            </span>
          </div>
          <div className="mt-4 grid grid-cols-16 gap-1" style={{ gridTemplateColumns: 'repeat(16, minmax(0, 1fr))' }}>
            {Array.from({ length: LEAVES }, (_, i) => {
              const spent = state ? isLeafSpent(state.spent, i) : false;
              const tried = attempted.includes(i);
              const cls = spent
                ? 'bg-bad/80 text-ink'
                : tried
                  ? 'bg-warn/70 text-ink'
                  : i === ROTATION_LEAF
                    ? 'border border-rot/70 text-rot'
                    : 'border border-edge text-mute';
              return (
                <div key={i} title={`leaf ${i}`} className={`mono grid aspect-square place-items-center rounded text-[9px] ${cls}`}>
                  {i}
                </div>
              );
            })}
          </div>
          <div className="mt-3 flex flex-wrap gap-4 text-xs text-mute">
            <span><span className="mr-1 inline-block h-2 w-2 rounded-sm bg-bad/80" />spent on chain</span>
            <span><span className="mr-1 inline-block h-2 w-2 rounded-sm bg-warn/70" />burned locally (attempted)</span>
            <span><span className="mr-1 inline-block h-2 w-2 rounded-sm border border-rot" />reserved for rotate_root</span>
          </div>
        </div>

        <div className="card">
          <h2 className="font-semibold">Last post-quantum transaction</h2>
          {last ? (
            <div className="mt-3 space-y-3 text-sm">
              <div className="flex justify-between"><span className="text-mute">{last.label}</span>
                <a className="mono text-xs text-pq underline" href={explorerTxUrl(last.signature)} target="_blank" rel="noreferrer">{last.signature.slice(0, 16)}...</a>
              </div>
              <div>
                <div className="mb-1 flex justify-between text-xs text-mute"><span>Transaction size</span><span className="mono">{last.txBytes} / {TX_PACKET_LIMIT} bytes</span></div>
                <div className="flex h-3 overflow-hidden rounded bg-ink">
                  <div className="bg-pq" style={{ width: `${(SIG_BYTES / TX_PACKET_LIMIT) * 100}%` }} title="WOTS+ signature 560 B" />
                  <div className="bg-rot" style={{ width: `${(AUTH_PATH_BYTES / TX_PACKET_LIMIT) * 100}%` }} title="Merkle proof 96 B" />
                  <div className="bg-slate-500" style={{ width: `${(Math.max(0, last.txBytes - SIG_BYTES - AUTH_PATH_BYTES) / TX_PACKET_LIMIT) * 100}%` }} title="accounts, header, fee-payer signature" />
                </div>
                <div className="mt-1 flex gap-4 text-[11px] text-mute">
                  <span className="text-pq">signature {SIG_BYTES} B</span><span className="text-rot">proof {AUTH_PATH_BYTES} B</span>
                  <span>rest {last.txBytes - SIG_BYTES - AUTH_PATH_BYTES} B</span><span>headroom {TX_PACKET_LIMIT - last.txBytes} B</span>
                </div>
              </div>
              <div className="grid grid-cols-3 gap-2 text-xs">
                <div><span className="label">Compute units</span><span className="mono text-lg text-pq">{last.cu?.toLocaleString() ?? '...'}</span></div>
                <div><span className="label">Leaf / epoch</span><span className="mono text-lg">{last.leaf} / {last.epoch}</span></div>
                <div><span className="label">Ix data</span><span className="mono text-lg">{last.ixBytes} B</span></div>
              </div>
              <div><span className="label">Signed digest</span><span className="mono break-all text-xs">{last.digest}</span></div>
              {replay && <div className="rounded-lg border border-bad/40 bg-bad/10 p-2 text-xs text-bad">Replay result: {replay}</div>}
            </div>
          ) : (
            <p className="mt-2 text-sm text-mute">Run a PQ action to inspect it here.</p>
          )}
        </div>

        <div className="card">
          <div className="flex items-center justify-between">
            <h2 className="font-semibold">Activity</h2>
            {busy && <span className="text-xs text-warn">{busy}...</span>}
          </div>
          <ul className="mt-3 max-h-80 space-y-2 overflow-y-auto text-xs">
            {log.length === 0 && <li className="text-mute">No activity yet.</li>}
            {log.map((e) => (
              <li key={e.id} className="rounded-lg border border-edge/60 p-2">
                <div className="flex justify-between gap-2">
                  <span className={e.ok ? 'text-slate-200' : 'text-bad'}>{e.label}</span>
                  {e.signature && (
                    <a className="mono text-pq underline" href={explorerTxUrl(e.signature)} target="_blank" rel="noreferrer">{e.signature.slice(0, 8)}...</a>
                  )}
                </div>
                {(e.txBytes || e.cu) && <div className="mono mt-1 text-mute">{e.txBytes} bytes | {e.cu?.toLocaleString() ?? '?'} CU</div>}
                {e.error && <div className="mt-1 text-mute">{e.error}</div>}
              </li>
            ))}
          </ul>
        </div>
      </div>
    </div>
  );
}

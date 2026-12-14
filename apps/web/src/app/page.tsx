import Link from 'next/link';
import benchmarks from '@/data/benchmarks.json';
import deployment from '@/data/deployment.json';
import evidence from '@/data/devnet-evidence.json';

type Bench = { action: string; samples: number; cuMin: number; cuMean: number; cuMax: number; ixDataBytes: number; txBytes: number };
type Ev = { step: string; signature: string; explorer: string; txBytes?: number; computeUnits?: number | null; error?: string; note?: string };

const PROGRAM_ID = 'PqV5rUyp4YAwKAwkoezzbZJaM5N4kZ1AkKyB9pW9Hsp';
const ACTION_LABEL: Record<string, string> = {
  initialize: 'Initialize (no PQ signature)',
  transfer_sol: 'PQ SOL transfer',
  transfer_token: 'PQ SPL transfer (TransferChecked)',
  execute_system_transfer: 'PQ arbitrary CPI (Execute)',
  rotate: 'rotate_root',
};

function Stat({ k, v }: { k: string; v: string }) {
  return (
    <div className="card !p-4">
      <div className="mono text-2xl font-semibold text-pq">{v}</div>
      <div className="mt-1 text-xs text-mute">{k}</div>
    </div>
  );
}

function FlowBox({ title, body, accent = 'border-edge' }: { title: string; body: string; accent?: string }) {
  return (
    <div className={`rounded-xl border ${accent} bg-ink/60 p-4`}>
      <div className="text-sm font-semibold">{title}</div>
      <div className="mt-1 text-xs leading-relaxed text-mute">{body}</div>
    </div>
  );
}

export default function Home() {
  const results = ((benchmarks as { results?: Bench[] }).results ?? []) as Bench[];
  const ev = ((evidence as { evidence?: Ev[] }).evidence ?? []) as Ev[];
  const dep = deployment as { deployTx?: string; elfSha256?: string; elfBytes?: number };
  const maxTx = results.reduce((m, r) => Math.max(m, r.txBytes), 0);

  return (
    <div className="space-y-24 pt-16">
      <section className="grid items-center gap-10 md:grid-cols-[1.2fr_1fr]">
        <div>
          <p className="mono mb-4 text-xs uppercase tracking-[0.25em] text-pq">Quantum Solana hackathon</p>
          <h1 className="text-4xl font-bold leading-tight md:text-5xl">
            A Solana wallet that a quantum computer cannot drain. <span className="text-pq">Usable today.</span>
          </h1>
          <p className="mt-5 max-w-xl text-lg text-mute">
            Solana PQ Wallet keeps your funds in a persistent smart-wallet address controlled only by hash-based
            Merkle-Winternitz signatures. It verifies them on chain with native SHA-256 syscalls and fits every
            transaction under the 1,232-byte packet limit, without waiting for protocol upgrades.
          </p>
          <div className="mt-8 flex flex-wrap gap-3">
            <Link href="/playground" className="btn-primary">Try it on Devnet</Link>
            <a href="/downloads/solana-pq-wallet-extension.zip" className="btn-ghost">Download Chrome extension</a>
            <a href="#mobile" className="btn-ghost">Mobile app</a>
          </div>
        </div>
        <div className="grid grid-cols-2 gap-3">
          <Stat v="560 B" k="WOTS+ signature (35 x 16 bytes)" />
          <Stat v="96 B" k="Merkle proof (height 6)" />
          <Stat v={maxTx ? `${maxTx} B` : '< 1,232 B'} k="Largest transaction (SPL transfer)" />
          <Stat v="~40k CU" k="Mean on-chain verification + action" />
          <Stat v="64" k="One-time keys per Merkle root" />
          <Stat v="Unlimited" k="Root rotations, same address forever" />
        </div>
      </section>

      <section className="grid gap-6 md:grid-cols-2">
        <div className="card">
          <h2 className="text-xl font-semibold">The problem</h2>
          <ul className="mt-4 space-y-3 text-sm leading-relaxed text-mute">
            <li>
              <b className="text-slate-200">Every Solana address is an Ed25519 public key.</b> Shor&apos;s algorithm on a
              cryptographically relevant quantum computer recovers the private key from the public key, and on Solana the
              public key <i>is</i> the address. Every balance is exposed the day such a machine exists.
            </li>
            <li>
              <b className="text-slate-200">Harvest now, drain later.</b> Addresses and balances are public forever.
              Nothing has to leak again for an attacker to act later.
            </li>
            <li>
              <b className="text-slate-200">Protocol-level migration takes time.</b> The Solana Foundation&apos;s roadmap{' '}
              <a className="text-pq underline" href="https://solana.com/news/solana-is-going-post-quantum" target="_blank" rel="noreferrer">
                (Solana is going post-quantum, Dec 3, 2026)
              </a>{' '}
              targets post-quantum protection of mainnet assets by March 31, 2027 and post-quantum consensus by the end of
              2027. A 60-company working group coordinates the migration. Until then, lattice signatures such as ML-DSA-44
              (2,420 bytes) do not fit a 1,232-byte transaction and have no SBF syscall.
            </li>
          </ul>
        </div>
        <div className="card">
          <h2 className="text-xl font-semibold">The answer, shipped today</h2>
          <ul className="mt-4 space-y-3 text-sm leading-relaxed text-mute">
            <li>
              <b className="text-slate-200">Hash-based security only.</b> WOTS+ and Merkle trees rely on SHA-256
              preimage resistance. Grover only halves the exponent, and SLH-DSA (FIPS 205) is built on the same assumption.
            </li>
            <li>
              <b className="text-slate-200">Matches the roadmap&apos;s first step.</b> Post-quantum keys derived from
              one backed-up seed, and the same address forever.
            </li>
            <li>
              <b className="text-slate-200">Persistent address.</b> Funds live in a wallet PDA derived from your first
              Merkle root. A u64 bitmask burns each one-time key, and <span className="mono">rotate_root</span> installs a
              fresh tree before you run out, so the address never changes.
            </li>
            <li>
              <b className="text-slate-200">Real wallet, not a vault demo.</b> SOL, SPL Token and Token-2022 transfers,
              arbitrary CPIs (DeFi, DAO execution, program upgrade authority), a Wallet Standard browser extension and a
              mobile app.
            </li>
          </ul>
        </div>
      </section>

      <section id="how">
        <h2 className="text-2xl font-semibold">How it works</h2>
        <div className="mt-6 grid gap-3 md:grid-cols-4">
          <FlowBox title="1. Master seed (32 bytes)" body="Deterministically derives 64 WOTS+ one-time keys per epoch (SLH-DSA-style PRF). Back it up once; every future tree is derived from it." />
          <FlowBox title="2. Merkle root (16 bytes)" body="The 64 compressed WOTS+ public keys are hashed into a height-6 tree. Only the root and a public seed are stored on chain." accent="border-pq/50" />
          <FlowBox title="3. State PDA + wallet PDA" body="State holds root, epoch and spent-leaf bitmask. The wallet PDA (your address) holds SOL, owns token accounts and signs CPIs." />
          <FlowBox title="4. Ed25519 gas burner" body="A throwaway key only pays fees. It has zero authority: a quantum attacker who breaks it gets a few cents of gas." accent="border-warn/50" />
        </div>
        <div className="card mt-4 mono overflow-x-auto text-xs leading-6 text-mute">
          <div>digest = Trunc16(SHA-256(&quot;SOLANA-PQ-WALLET-v1&quot; || program_id || state || epoch || leaf || expiry_slot || tag || action))</div>
          <div>sig_i = F^d_i(sk_i), i = 0..34 (32 message digits + 3 checksum digits, base 16)</div>
          <div>on chain: pk_i = F^(15-d_i)(sig_i) -&gt; leaf = T(pk) -&gt; root&apos; via 6 sibling hashes -&gt; root&apos; == root and bit[leaf] == 0</div>
          <div>then: bit[leaf] = 1 -&gt; invoke_signed(action, seeds = [&quot;pq-wallet&quot;, vault_id, bump])</div>
        </div>
      </section>

      <section className="grid gap-6 md:grid-cols-2">
        <div className="card">
          <h3 className="font-semibold">Cryptographic parameters</h3>
          <table className="mt-3 w-full text-sm">
            <tbody className="[&_td]:py-1.5 [&_td:first-child]:text-mute">
              <tr><td>Hash</td><td className="mono">SHA-256 (sol_sha256 syscall), truncated to n = 16 bytes</td></tr>
              <tr><td>Tweakable hash</td><td className="mono">T(PK.seed, ADRS, M), 8-byte ADRS</td></tr>
              <tr><td>Winternitz w</td><td className="mono">16 (4 bits per chain)</td></tr>
              <tr><td>Chains</td><td className="mono">len1 = 32, len2 = 3, len = 35</td></tr>
              <tr><td>Merkle height</td><td className="mono">h = 6, 64 leaves, leaf 63 reserved for rotation</td></tr>
              <tr><td>Signature + proof</td><td className="mono">560 + 96 = 656 bytes</td></tr>
              <tr><td>Security level</td><td className="mono">SLH-DSA-128 parameters (NIST category 1)</td></tr>
              <tr><td>Replay protection</td><td className="mono">u64 spent-leaf bitmask + epoch + expiry slot</td></tr>
            </tbody>
          </table>
        </div>
        <div className="card">
          <h3 className="font-semibold">Why not 160 or 192-bit hashes?</h3>
          <p className="mt-3 text-sm leading-relaxed text-mute">
            With w = 16, n = 20 bytes needs 43 chains (860-byte signature) and n = 24 needs 51 chains (1,224 bytes).
            Adding the Merkle proof, the account keys of an SPL transfer and the fee-payer signature pushes both past
            the 1,232-byte packet. n = 16 is exactly the SLH-DSA-128 security parameter standardized in FIPS 205. Every
            hash is domain-separated by its address (tweak) and public seed, which rules out multi-target attacks.
          </p>
        </div>
      </section>

      <section id="benchmarks">
        <h2 className="text-2xl font-semibold">Measured benchmarks</h2>
        <p className="mt-2 text-sm text-mute">
          LiteSVM (Agave 4.3 SVM), SBPFv3 build. WOTS+ verification cost depends on the signed digest, so each action
          is sampled over many leaves.
        </p>
        <div className="card mt-4 overflow-x-auto !p-0">
          <table className="w-full text-sm">
            <thead className="border-b border-edge text-left text-xs uppercase tracking-wider text-mute">
              <tr>
                <th className="p-3">Action</th><th className="p-3 text-right">Samples</th><th className="p-3 text-right">CU min</th>
                <th className="p-3 text-right">CU mean</th><th className="p-3 text-right">CU max</th>
                <th className="p-3 text-right">Ix data</th><th className="p-3 text-right">Tx bytes / 1,232</th>
              </tr>
            </thead>
            <tbody className="mono">
              {results.map((r) => (
                <tr key={r.action} className="border-b border-edge/50">
                  <td className="p-3 font-sans">{ACTION_LABEL[r.action] ?? r.action}</td>
                  <td className="p-3 text-right">{r.samples}</td>
                  <td className="p-3 text-right">{r.cuMin.toLocaleString()}</td>
                  <td className="p-3 text-right text-pq">{r.cuMean.toLocaleString()}</td>
                  <td className="p-3 text-right">{r.cuMax.toLocaleString()}</td>
                  <td className="p-3 text-right">{r.ixDataBytes}</td>
                  <td className="p-3 text-right">{r.txBytes}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      <section>
        <h2 className="text-2xl font-semibold">Live on Devnet</h2>
        <p className="mt-2 text-sm text-mute">
          Program <a className="mono text-pq underline" href={`https://explorer.solana.com/address/${PROGRAM_ID}?cluster=devnet`} target="_blank" rel="noreferrer">{PROGRAM_ID}</a>
          {dep.elfBytes ? ` (SBPFv3, ${dep.elfBytes.toLocaleString()} bytes, sha256 ${dep.elfSha256?.slice(0, 16)}...)` : ''}
        </p>
        {ev.length > 0 && (
          <div className="card mt-4 overflow-x-auto !p-0">
            <table className="w-full text-sm">
              <thead className="border-b border-edge text-left text-xs uppercase tracking-wider text-mute">
                <tr><th className="p-3">Step</th><th className="p-3 text-right">Bytes</th><th className="p-3 text-right">CU</th><th className="p-3">Result</th><th className="p-3">Tx</th></tr>
              </thead>
              <tbody>
                {ev.map((e) => (
                  <tr key={e.signature} className="border-b border-edge/50">
                    <td className="p-3">{e.step}</td>
                    <td className="mono p-3 text-right">{e.txBytes ?? ''}</td>
                    <td className="mono p-3 text-right">{e.computeUnits ?? ''}</td>
                    <td className={`p-3 text-xs ${e.note ? 'text-warn' : 'text-pq'}`}>{e.error ?? 'success'}</td>
                    <td className="p-3"><a className="mono text-xs text-pq underline" href={e.explorer} target="_blank" rel="noreferrer">{e.signature.slice(0, 10)}...</a></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <section id="download" className="grid gap-6 md:grid-cols-2">
        <div className="card">
          <h2 className="text-xl font-semibold">Browser extension (Chrome, Brave, Edge)</h2>
          <p className="mt-2 text-sm text-mute">
            Manifest V3 wallet implementing the Solana Wallet Standard. dApps see your PQ wallet address; every
            approved transaction is wrapped into a PQ-signed <span className="mono">Execute</span>.
          </p>
          <a href="/downloads/solana-pq-wallet-extension.zip" className="btn-primary mt-4">Download solana-pq-wallet-extension.zip</a>
          <ol className="mt-4 list-decimal space-y-1 pl-5 text-sm text-mute">
            <li>Unzip the file.</li>
            <li>Open <span className="mono">chrome://extensions</span> and enable Developer mode.</li>
            <li>Click <b>Load unpacked</b> and select the unzipped folder.</li>
            <li>Pin Solana PQ Wallet, create a wallet with a password, fund the gas burner from the Devnet faucet.</li>
          </ol>
        </div>
        <div id="mobile" className="card">
          <h2 className="text-xl font-semibold">Mobile wallet (iOS and Android, Expo)</h2>
          <p className="mt-2 text-sm text-mute">
            React Native app on the same <span className="mono">@0xcf02/solana-pq</span> SDK. The master seed is kept in
            the OS keychain via <span className="mono">expo-secure-store</span>.
          </p>
          <pre className="mono mt-4 overflow-x-auto rounded-lg bg-ink p-3 text-xs text-slate-300">{`git clone https://github.com/0xcf02/solana-pq-wallet
cd solana-pq-wallet && npm install && npm run build:sdk
cd apps/mobile && npm install
npx expo start          # scan the QR code with Expo Go
eas build -p android --profile preview   # installable APK`}</pre>
        </div>
      </section>

      <section className="card">
        <h2 className="text-xl font-semibold">Roadmap</h2>
        <div className="mt-4 grid gap-4 text-sm text-mute md:grid-cols-3">
          <div>
            <div className="font-semibold text-slate-200">Now (Devnet MVP)</div>
            Persistent PQ wallet program, SDK, Wallet Standard extension, Expo app, public benchmarks.
          </div>
          <div>
            <div className="font-semibold text-slate-200">Next (Q1 2027)</div>
            Independent audit, relayer network with fee sponsorship, address lookup tables for large CPIs, PQ multisig
            (M-of-N roots), treasury and upgrade-authority templates.
          </div>
          <div>
            <div className="font-semibold text-slate-200">After the protocol migration (2027+)</div>
            Swap the Ed25519 gas burner for native PQ transaction signatures when Solana ships them; wallet addresses
            and funds stay where they are.
          </div>
        </div>
      </section>
    </div>
  );
}

/** Popup UI (vanilla TypeScript, no framework, strict CSP compatible). */
import type { ActionResult, Envelope, Finding, PendingView, PopupRequest, Reply, StatusResult } from './shared.js';

const app = document.getElementById('app')!;
const approveId = new URLSearchParams(location.search).get('approve');
let tab: 'send' | 'token' | 'more' = 'send';
let showKeys = false;
let showImport = false;
let flash: { kind: 'ok' | 'err'; html: string } | null = null;

function send<T>(request: PopupRequest): Promise<T> {
  const envelope: Envelope<PopupRequest> = { channel: 'popup', request };
  return new Promise((resolve, reject) => {
    chrome.runtime.sendMessage(envelope, (reply: Reply<T> | undefined) => {
      if (!reply) return reject(new Error(chrome.runtime.lastError?.message ?? 'no response'));
      if (reply.ok) resolve(reply.result);
      else reject(new Error(reply.error));
    });
  });
}

const esc = (s: string) => s.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
const $ = <T extends HTMLElement>(id: string) => document.getElementById(id) as T;
const val = (id: string) => $<HTMLInputElement>(id).value.trim();
const short = (a: string) => `${a.slice(0, 4)}...${a.slice(-4)}`;
const explorer = (a: string) => `https://explorer.solana.com/address/${a}?cluster=devnet`;

/** Shortened address with copy and Explorer buttons; the full address stays in the tooltip. */
function addressHtml(addr: string, big = false): string {
  return `<div class="addr${big ? ' big-addr' : ''}"><span class="mono" title="${esc(addr)}">${esc(short(addr))}</span>
    <button class="icon" data-copy="${esc(addr)}" title="Copy address">Copy</button>
    <a class="icon" href="${explorer(addr)}" target="_blank" title="Open in Solana Explorer">&#8599;</a></div>`;
}

function wireCopy() {
  document.querySelectorAll<HTMLButtonElement>('[data-copy]').forEach(
    (b) =>
      (b.onclick = () =>
        void navigator.clipboard.writeText(b.dataset.copy!).then(() => {
          b.textContent = 'Copied';
          setTimeout(() => (b.textContent = 'Copy'), 1200);
        })),
  );
}

function txFlash(label: string, r: ActionResult) {
  flash = {
    kind: 'ok',
    html: `${esc(label)}: <span class="mono">${r.txBytes} B | ${r.computeUnits?.toLocaleString() ?? '?'} CU${
      r.leaf !== undefined ? ` | leaf ${r.leaf}` : ''
    }</span><br/><a href="${r.explorerUrl}" target="_blank">View on Explorer</a>`,
  };
}

async function act(label: string, fn: () => Promise<void>) {
  document.querySelectorAll('button').forEach((b) => ((b as HTMLButtonElement).disabled = true));
  flash = { kind: 'ok', html: `${esc(label)}...` };
  paintFlash();
  try {
    await fn();
  } catch (e) {
    flash = { kind: 'err', html: esc(e instanceof Error ? e.message : String(e)) };
  }
  await render();
}

function paintFlash() {
  const el = document.getElementById('flash');
  if (el) el.innerHTML = flash ? `<div class="card ${flash.kind}">${flash.html}</div>` : '';
}

function onboarding() {
  app.innerHTML = `
    <div class="card">
      <b>Create a post-quantum wallet</b>
      <p class="muted">Hash-based one-time keys. One address, forever.</p>
      <label>Password</label>
      <input id="pw" type="password" placeholder="8+ characters, encrypts the seed here" />
      <div class="row" style="margin-top:10px"><button class="primary wide" id="create">Create wallet</button></div>
      <button class="link" id="toggle-import">${showImport ? 'Cancel import' : 'Import seed'}</button>
      ${
        showImport
          ? `<label>Master seed (64 hex)</label><input id="seed" class="mono" />
             <div class="row" style="margin-top:10px"><button id="import">Import with this password</button></div>`
          : ''
      }
    </div>
    <div id="flash"></div>`;
  $('toggle-import').onclick = () => {
    const pw = val('pw');
    showImport = !showImport;
    onboarding();
    $<HTMLInputElement>('pw').value = pw;
    paintFlash();
  };
  $('create').onclick = () =>
    act('Creating wallet', async () => {
      const r = await send<{ seedHex: string }>({ type: 'create', password: val('pw') });
      flash = {
        kind: 'ok',
        html: `Wallet created. Back up this master seed now, it is shown once:<div class="mono warn" style="margin-top:6px">${r.seedHex}</div>`,
      };
    });
  if (showImport)
    $('import').onclick = () =>
      act('Importing', async () => {
        await send({ type: 'import', seedHex: val('seed'), password: val('pw') });
        flash = { kind: 'ok', html: 'Wallet imported.' };
      });
}

function locked(after?: () => void) {
  app.innerHTML = `
    <div class="card"><b>Unlock</b><label>Password</label><input id="pw" type="password" />
    <div class="row" style="margin-top:10px"><button class="primary" id="unlock">Unlock</button></div></div>
    <div id="flash"></div>`;
  const go = () =>
    act('Unlocking (deriving 64 one-time keys)', async () => {
      await send({ type: 'unlock', password: val('pw') });
      flash = null;
      after?.();
    });
  $('unlock').onclick = go;
  $<HTMLInputElement>('pw').onkeydown = (e) => e.key === 'Enter' && go();
}

function dashboard(s: StatusResult) {
  const total = s.keyTotal ?? 61;
  const left = s.remainingLeaves ?? 0;
  const low = left / total < 0.15;
  const cells = (s.spentBitmask ?? '0'.repeat(64))
    .split('')
    .map((c, i) => `<div class="cell ${c === '1' ? 'spent' : ''} ${i >= total && c !== '1' ? 'rot' : ''}" title="leaf ${i}"></div>`)
    .join('');
  const health = `
      <div class="health-head">
        <span class="muted">Epoch ${s.epoch} &middot; ${s.actions} PQ actions</span>
        <button class="link${low ? ' warn' : ''}" id="keys">${left} / ${total} keys left ${showKeys ? '&#9652;' : '&#9662;'}</button>
      </div>
      <div class="bar"><div class="${low ? 'low' : ''}" style="width:${(left / total) * 100}%"></div></div>
      ${
        showKeys
          ? `<div class="grid">${cells}</div>
             <div class="legend"><span><i class="sw spent"></i>spent</span><span><i class="sw rot"></i>${total}&ndash;63 reserved for rotation</span></div>`
          : ''
      }`;
  app.innerHTML = `
    <div class="card">
      ${addressHtml(s.address!, true)}
      <div class="big" style="margin-top:6px">${s.walletSol?.toFixed(4)} SOL</div>
      ${
        s.initialized
          ? health
          : `<p class="warn">Not initialized on chain yet.</p><button class="primary" id="init">Initialize wallet</button>`
      }
    </div>
    <div class="card burner">
      <div class="burner-row"><span class="muted">Gas burner</span>${addressHtml(s.burner!)}<span class="mono">${s.burnerSol?.toFixed(4)} SOL</span></div>
      <a href="https://faucet.solana.com" target="_blank">Fund it at faucet.solana.com &#8599;</a>
    </div>
    <div class="tabs"><button id="t-send">Send SOL</button><button id="t-token">Send SPL</button><button id="t-more">More</button></div>
    <div class="card" id="pane"></div>
    <div id="flash"></div>`;
  $(`t-${tab}`).classList.add('active');
  wireCopy();
  if (s.initialized) $('keys').onclick = () => ((showKeys = !showKeys), dashboard(s), paintFlash());
  (['send', 'token', 'more'] as const).forEach((t) => ($(`t-${t}`).onclick = () => ((tab = t), dashboard(s), paintFlash())));
  const pane = $('pane');
  if (tab === 'send') {
    pane.innerHTML = `<label>Recipient</label><input id="to" class="mono" /><label>Amount (SOL)</label><input id="amt" value="0.01" />
      <div class="row" style="margin-top:10px"><button class="primary" id="go">Sign with PQ key and send</button></div>`;
    $('go').onclick = () =>
      act('Signing (WOTS+) and sending', async () => txFlash('Sent', await send<ActionResult>({ type: 'sendSol', to: val('to'), sol: val('amt') })));
  } else if (tab === 'token') {
    pane.innerHTML = `<label>Mint</label><input id="mint" class="mono" /><label>Recipient wallet</label><input id="to" class="mono" />
      <label>Amount</label><input id="amt" value="1" />
      <div class="row" style="margin-top:10px"><button class="primary" id="go">Send SPL tokens</button></div>`;
    $('go').onclick = () =>
      act('Sending SPL', async () =>
        txFlash('Sent', await send<ActionResult>({ type: 'sendToken', mint: val('mint'), to: val('to'), amount: val('amt') })),
      );
  } else {
    pane.innerHTML = `
      <p class="muted">rotate_root installs the next 64-key tree from your seed. Your address does not change.</p>
      <div class="row"><button id="rotate">rotate_root</button><button id="lock">Lock</button><button id="export" class="danger">Reveal seed</button></div>
      <label>Connected sites</label>
      ${s.origins.length ? s.origins.map((o) => `<div class="row" style="align-items:center"><span class="mono">${esc(o)}</span><button data-o="${esc(o)}" class="forget">forget</button></div>`).join('') : '<div class="muted">none</div>'}`;
    $('rotate').onclick = () => act('Rotating root', async () => txFlash('Root rotated', await send<ActionResult>({ type: 'rotate' })));
    $('lock').onclick = () => act('Locking', async () => void (await send({ type: 'lock' })));
    $('export').onclick = () => {
      const pw = prompt('Password');
      if (pw) act('Decrypting', async () => {
        const r = await send<{ seedHex: string }>({ type: 'exportSeed', password: pw });
        flash = { kind: 'ok', html: `<span class="mono warn">${r.seedHex}</span>` };
      });
    };
    document.querySelectorAll<HTMLButtonElement>('.forget').forEach(
      (b) => (b.onclick = () => act('Forgetting site', async () => void (await send({ type: 'forgetOrigin', origin: b.dataset.o! })))),
    );
  }
  if (!s.initialized) $('init').onclick = () => act('Initializing', async () => txFlash('Initialized', await send<ActionResult>({ type: 'initialize' })));
}

const RISK_LABEL: Record<Finding['level'], string> = { block: 'BLOCKED', high: 'HIGH RISK', warn: 'MOVES VALUE', info: 'INFO' };

function findingsHtml(findings: Finding[]): string {
  return findings
    .map(
      (f) => `<div class="finding ${f.level}"><div class="finding-head"><span class="badge">${RISK_LABEL[f.level]}</span><b>${esc(f.title)}</b></div>
        <div class="mono finding-detail">${esc(f.detail)}</div></div>`,
    )
    .join('');
}

function swapHtml(view: PendingView): string {
  const parts: string[] = [];
  const s = view.swap;
  if (s) {
    const ours = s.matchingTiers.length
      ? `Matches the Solana PQ Wallet ${esc(s.matchingTiers.join(' / '))} rate.`
      : `Not a Solana PQ Wallet tier: this fee goes to the site's own fee account.`;
    parts.push(`<div class="finding ${s.platformFeeBps > 100 ? 'high' : 'info'}"><div class="finding-head"><span class="badge">SWAP FEE</span><b>Jupiter ${esc(s.instruction)}</b></div>
      <div class="mono finding-detail">Platform fee ${s.platformFeeBps} bps (${(s.platformFeeBps / 100).toFixed(2)}%), signed into the swap bytes. ${ours}
      Slippage ${s.slippageBps} bps. Route: ${s.routeSteps === 1 ? 'direct, 1 pool' : `${s.routeSteps} steps`}.${s.platformFeeBps > 100 ? ' Above 1%: check the site before approving.' : ''}</div></div>`);
  }
  const b = view.budget;
  if (b) {
    parts.push(`<div class="finding ${b.fits ? 'info' : 'block'}"><div class="finding-head"><span class="badge">${b.fits ? 'FITS' : 'TOO LARGE'}</span><b>PQ transaction size</b></div>
      <div class="mono finding-detail">${b.txBytes} of ${b.limit} bytes (Execute adds a 685-byte PQ authorization)${b.fits ? '' : `: ${esc(b.reasons.join('; '))}. It will be refused before any one-time key is used.`}</div></div>`);
  }
  return parts.length ? `<div class="card"><label>Fees and routing</label>${parts.join('')}</div>` : '';
}

async function approval(id: string) {
  // Unlock first: the risk review is built with the unlocked wallet.
  const status = await send<StatusResult>({ type: 'status' });
  if (!status.unlocked) return locked(() => void approval(id));
  let view: PendingView;
  try {
    view = await send<PendingView>({ type: 'pending', id });
  } catch (e) {
    app.innerHTML = `<div class="card err">${esc(e instanceof Error ? e.message : String(e))}</div>`;
    return;
  }
  const blocked = view.risk === 'block';
  const needsAck = view.risk === 'high';
  app.innerHTML = `
    <div class="card">
      <b>${view.kind === 'connect' ? 'Connection request' : 'Transaction request'}</b>
      <div class="mono" style="margin:6px 0">${esc(view.origin)}</div>
      ${view.summary.map((l) => `<div class="muted">${esc(l)}</div>`).join('')}
    </div>
    ${view.findings ? `<div class="card"><label>What the wallet PDA would sign</label>${findingsHtml(view.findings)}</div>` : ''}
    ${swapHtml(view)}
    ${
      blocked
        ? '<div class="card err">Solana PQ Wallet never signs this for a website: it would hand the wallet account to another program.</div>'
        : needsAck
          ? `<div class="card"><label class="ack"><input type="checkbox" id="ack" /> I understand this instruction can move funds or authorities held by my wallet, and I trust ${esc(view.origin)}.</label></div>`
          : ''
    }
    <div class="card"><label>Signing as</label>${addressHtml(status.address!)}
      <div class="muted">${status.remainingLeaves ?? '?'} / ${status.keyTotal ?? 61} keys left &middot; epoch ${status.epoch ?? '?'}</div></div>
    <div class="row">${blocked ? '' : `<button class="primary" id="yes"${needsAck ? ' disabled' : ''}>Approve</button>`}<button class="danger" id="no">Reject</button></div>`;
  const done = async (approved: boolean) => {
    const acknowledged = needsAck && $<HTMLInputElement>('ack').checked;
    await send({ type: 'resolve', id, approved, acknowledged });
    window.close();
  };
  if (!blocked) {
    $('yes').onclick = () => void done(true);
    if (needsAck) $<HTMLInputElement>('ack').onchange = () => ($<HTMLButtonElement>('yes').disabled = !$<HTMLInputElement>('ack').checked);
  }
  $('no').onclick = () => void done(false);
  wireCopy();
}

async function render() {
  if (approveId) return approval(approveId);
  try {
    const s = await send<StatusResult>({ type: 'status' });
    if (!s.hasVault) onboarding();
    else if (!s.unlocked) locked();
    else dashboard(s);
  } catch (e) {
    app.innerHTML = `<div class="card err">${esc(e instanceof Error ? e.message : String(e))}</div><div id="flash"></div>`;
  }
  paintFlash();
}

void render();

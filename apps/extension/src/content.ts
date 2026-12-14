/**
 * Content script: injects the Wallet Standard provider into the page and
 * relays its requests to the background worker. The page never talks to the
 * extension directly; only `dapp:*` requests are forwarded.
 */
import type { DappRequest, Envelope, Reply } from './shared.js';

const script = document.createElement('script');
script.src = chrome.runtime.getURL('inpage.js');
script.async = false;
(document.head ?? document.documentElement).appendChild(script);
script.onload = () => script.remove();

const ALLOWED = new Set(['dapp:connect', 'dapp:disconnect', 'dapp:signAndSend']);

window.addEventListener('message', (event: MessageEvent) => {
  if (event.source !== window) return;
  const data = event.data as { source?: string; id?: string; request?: DappRequest };
  if (data?.source !== 'pqw-inpage' || !data.id || !data.request || !ALLOWED.has(data.request.type)) return;
  const envelope: Envelope<DappRequest> = { channel: 'dapp', request: data.request };
  chrome.runtime.sendMessage(envelope, (reply: Reply | undefined) => {
    const r: Reply = reply ?? { ok: false, error: chrome.runtime.lastError?.message ?? 'no response' };
    window.postMessage({ source: 'pqw-content', id: data.id, reply: r }, window.location.origin);
  });
});

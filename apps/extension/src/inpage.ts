/**
 * Page-context Wallet Standard provider. Registers "Solana PQ Wallet" so any
 * Wallet Standard dApp (wallet-adapter, framework-kit, ConnectorKit...) can
 * discover it. The account address is the persistent post-quantum wallet PDA.
 */
import { registerWallet } from '@wallet-standard/wallet';
import type { IdentifierArray, Wallet, WalletAccount } from '@wallet-standard/base';
import {
  StandardConnect,
  StandardDisconnect,
  StandardEvents,
  type StandardConnectFeature,
  type StandardConnectMethod,
  type StandardDisconnectFeature,
  type StandardEventsFeature,
  type StandardEventsListeners,
  type StandardEventsNames,
  type StandardEventsOnMethod,
} from '@wallet-standard/features';
import {
  SolanaSignAndSendTransaction,
  type SolanaSignAndSendTransactionFeature,
  type SolanaSignAndSendTransactionMethod,
  type SolanaSignAndSendTransactionOutput,
} from '@solana/wallet-standard-features';
import { bs58 } from '@0xcf02/solana-pq';
import type { ActionResult, DappRequest, Reply } from './shared.js';
import { CHAIN } from './shared.js';

const ICON_SVG =
  '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><rect width="64" height="64" rx="14" fill="#5eead4"/>' +
  '<text x="32" y="41" font-family="Arial,Helvetica,sans-serif" font-size="24" font-weight="900" text-anchor="middle" fill="#07090d">PQ</text></svg>';
const ICON = `data:image/svg+xml;base64,${btoa(ICON_SVG)}` as const;

let seq = 0;
function call<T>(request: DappRequest): Promise<T> {
  const id = `${Date.now()}-${++seq}`;
  return new Promise<T>((resolve, reject) => {
    const onMessage = (event: MessageEvent) => {
      const data = event.data as { source?: string; id?: string; reply?: Reply<T> };
      if (event.source !== window || data?.source !== 'pqw-content' || data.id !== id) return;
      window.removeEventListener('message', onMessage);
      if (data.reply?.ok) resolve(data.reply.result);
      else reject(new Error(data.reply && !data.reply.ok ? data.reply.error : 'request failed'));
    };
    window.addEventListener('message', onMessage);
    window.postMessage({ source: 'pqw-inpage', id, request }, window.location.origin);
  });
}

class PqAccount implements WalletAccount {
  readonly address: string;
  readonly publicKey: Uint8Array;
  readonly chains: IdentifierArray = [CHAIN];
  readonly features: IdentifierArray = [SolanaSignAndSendTransaction];
  readonly label = 'PQ Wallet';
  readonly icon = ICON;
  constructor(address: string) {
    this.address = address;
    this.publicKey = bs58.decode(address);
  }
}

class PqStandardWallet implements Wallet {
  readonly version = '1.0.0' as const;
  readonly name = 'Solana PQ Wallet';
  readonly icon = ICON;
  readonly chains: IdentifierArray = [CHAIN];
  #accounts: PqAccount[] = [];
  #changeListeners: StandardEventsListeners['change'][] = [];

  get accounts(): readonly WalletAccount[] {
    return this.#accounts.slice();
  }

  get features(): StandardConnectFeature & StandardDisconnectFeature & StandardEventsFeature & SolanaSignAndSendTransactionFeature {
    return {
      [StandardConnect]: { version: '1.0.0', connect: this.#connect },
      [StandardDisconnect]: { version: '1.0.0', disconnect: this.#disconnect },
      [StandardEvents]: { version: '1.0.0', on: this.#on },
      [SolanaSignAndSendTransaction]: {
        version: '1.0.0',
        supportedTransactionVersions: ['legacy', 0],
        signAndSendTransaction: this.#signAndSendTransaction,
      },
    };
  }

  #emit(accounts: PqAccount[]) {
    this.#accounts = accounts;
    for (const l of this.#changeListeners) l({ accounts: this.accounts });
  }

  #on: StandardEventsOnMethod = <E extends StandardEventsNames>(event: E, listener: StandardEventsListeners[E]) => {
    // 'change' is the only event defined by the standard.
    if (event !== 'change') return () => {};
    const l = listener as StandardEventsListeners['change'];
    this.#changeListeners.push(l);
    return () => {
      this.#changeListeners = this.#changeListeners.filter((x) => x !== l);
    };
  };

  #connect: StandardConnectMethod = async (input) => {
    const { address } = await call<{ address: string | null }>({ type: 'dapp:connect', silent: input?.silent });
    if (address && this.#accounts[0]?.address !== address) this.#emit([new PqAccount(address)]);
    return { accounts: this.accounts };
  };

  #disconnect = async () => {
    await call<null>({ type: 'dapp:disconnect' });
    this.#emit([]);
  };

  #signAndSendTransaction: SolanaSignAndSendTransactionMethod = async (...inputs) => {
    const outputs: SolanaSignAndSendTransactionOutput[] = [];
    for (const input of inputs) {
      if (!this.#accounts.some((a) => a.address === input.account.address)) throw new Error('unknown account');
      let bin = '';
      for (const b of input.transaction) bin += String.fromCharCode(b);
      const res = await call<ActionResult>({ type: 'dapp:signAndSend', transaction: btoa(bin) });
      outputs.push({ signature: bs58.decode(res.signature) });
    }
    return outputs;
  };
}

registerWallet(new PqStandardWallet());

import { Connection, type Commitment } from '@solana/web3.js';

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

/**
 * `fetch` wrapper that retries transient failures of public RPC endpoints:
 * connection timeouts / resets and HTTP 429 / 502 / 503, with exponential
 * backoff. JSON-RPC requests are idempotent reads or signed transactions
 * (re-sending a signed transaction cannot double-execute it).
 */
export function createRetryingFetch(retries = 6, baseDelayMs = 400): typeof fetch {
  return (async (input: Parameters<typeof fetch>[0], init?: Parameters<typeof fetch>[1]) => {
    let lastErr: unknown;
    for (let attempt = 0; attempt <= retries; attempt++) {
      try {
        const res = await fetch(input, init);
        if ((res.status === 429 || res.status === 502 || res.status === 503) && attempt < retries) {
          await sleep(baseDelayMs * 2 ** attempt);
          continue;
        }
        return res;
      } catch (e) {
        lastErr = e;
        if (attempt === retries) break;
        await sleep(baseDelayMs * 2 ** attempt);
      }
    }
    throw lastErr;
  }) as typeof fetch;
}

/** A web3.js Connection with retrying fetch and web3.js's own 429 retry disabled. */
export function createConnection(rpcUrl: string, commitment: Commitment = 'confirmed'): Connection {
  return new Connection(rpcUrl, { commitment, fetch: createRetryingFetch(), disableRetryOnRateLimit: true });
}

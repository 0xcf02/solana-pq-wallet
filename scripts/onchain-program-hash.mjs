#!/usr/bin/env node
// SHA-256 of the first ELF_LEN bytes of a loader-v3 program's ProgramData
// (after its 45-byte header), read with plain JSON-RPC (read-only).
// Usage: node scripts/onchain-program-hash.mjs PROGRAM_ID ELF_LEN [RPC_URL]
import { createHash } from 'node:crypto';

const [program, elfLen, rpc = 'https://api.devnet.solana.com'] = process.argv.slice(2);
const call = async (method, params) => {
  const r = await fetch(rpc, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }) });
  const b = await r.json();
  if (b.error) throw new Error(JSON.stringify(b.error));
  return b.result.value;
};
const A = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
const b58 = (bytes) => {
  let n = BigInt('0x' + Buffer.from(bytes).toString('hex'));
  let s = '';
  while (n > 0n) { s = A[Number(n % 58n)] + s; n /= 58n; }
  for (const x of bytes) { if (x) break; s = '1' + s; }
  return s;
};
const prog = await call('getAccountInfo', [program, { encoding: 'base64' }]);
const programData = b58(Buffer.from(prog.data[0], 'base64').subarray(4, 36));
const pd = await call('getAccountInfo', [programData, { encoding: 'base64' }]);
const elf = Buffer.from(pd.data[0], 'base64').subarray(45, 45 + Number(elfLen));
console.log(createHash('sha256').update(elf).digest('hex'));

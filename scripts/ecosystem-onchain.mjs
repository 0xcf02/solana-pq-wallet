#!/usr/bin/env node
// Read-only snapshot of the on-chain status of the ecosystem programs the
// whitepaper compares with (second review, item 11): whether each program id
// is a deployed program on Devnet and mainnet, and who can upgrade it. Plain
// JSON-RPC, no keys. Writes docs/ecosystem-onchain.json.
//
// Usage: node scripts/ecosystem-onchain.mjs
import { writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const PROGRAMS = {
  'Blueshift Vector': 'vectorcLBXJ2TuoKuUygkEi6FWqvBnbHDEDWoYamfjV',
  'Vector Falcon-512 verifier': 'Fa1con512JSkR6QYzxz7Sm3GVs6ETLwoSyexMSrMcHMb',
  'Vector ML-DSA-44 verifier': 'MLDSA44TaUaTDm3hyxNPM5JTq4ZnjVLeRKicWeXuWzA',
  'Vector XMSS verifier': 'xmssJw63Hfa9EfEjaWf4ukGsBp2XNRYoMeyxQb1HmFt',
  'Vector Winternitz verifier': '9hvXnkBzR3WgFzx5BhVR4NDhKwHRtFR2EK1UjcdJorv',
  'Squads v4': 'SQDS4ep65T869zMMBKyuUq6aD6EgTu8psMjkvj52pCf',
  'Solana PQ Wallet': 'PqV5rUyp4YAwKAwkoezzbZJaM5N4kZ1AkKyB9pW9Hsp',
};
const CLUSTERS = { devnet: 'https://api.devnet.solana.com', mainnet: 'https://api.mainnet-beta.solana.com' };
const LOADER_V3 = 'BPFLoaderUpgradeab1e11111111111111111111111';
const A = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
const b58 = (b) => {
  let n = BigInt('0x' + Buffer.from(b).toString('hex'));
  let s = '';
  while (n > 0n) { s = A[Number(n % 58n)] + s; n /= 58n; }
  for (const x of b) { if (x) break; s = '1' + s; }
  return s;
};
async function info(url, address, slice) {
  for (let attempt = 1; ; attempt++) {
    try {
      const r = await fetch(url, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'getAccountInfo', params: [address, { encoding: 'base64', commitment: 'finalized', ...(slice ? { dataSlice: slice } : {}) }] }) });
      const b = await r.json();
      if (b.error) throw new Error(JSON.stringify(b.error));
      return b.result.value;
    } catch (e) {
      if (attempt >= 5) throw e;
      await new Promise((res) => setTimeout(res, 1500 * attempt));
    }
  }
}
const out = { generator: 'scripts/ecosystem-onchain.mjs', readAt: new Date().toISOString(), programs: {} };
for (const [name, id] of Object.entries(PROGRAMS)) {
  out.programs[name] = { programId: id };
  for (const [cluster, url] of Object.entries(CLUSTERS)) {
    const acc = await info(url, id, { offset: 0, length: 36 });
    if (!acc) { out.programs[name][cluster] = { deployed: false, account: 'none' }; continue; }
    if (!acc.executable || acc.owner !== LOADER_V3) {
      out.programs[name][cluster] = { deployed: false, account: `owner ${acc.owner}, not a program` };
      continue;
    }
    const programData = b58(Buffer.from(acc.data[0], 'base64').subarray(4, 36));
    const pd = Buffer.from((await info(url, programData, { offset: 0, length: 45 })).data[0], 'base64');
    const authority = pd[12] === 1 ? b58(pd.subarray(13, 45)) : null;
    let authorityKind = 'none (immutable)';
    if (authority) {
      const a = await info(url, authority, { offset: 0, length: 0 });
      authorityKind = !a ? 'no account' : a.owner === '11111111111111111111111111111111' && !a.executable ? 'system-owned (an Ed25519 key)' : `owned by ${a.owner}`;
    }
    out.programs[name][cluster] = { deployed: true, programData, lastDeploySlot: pd.readBigUInt64LE(4).toString(), upgradeAuthority: authority, authorityKind };
  }
  console.log(name, JSON.stringify(out.programs[name]));
}
writeFileSync(join(dirname(fileURLToPath(import.meta.url)), '..', 'docs', 'ecosystem-onchain.json'), JSON.stringify(out, null, 2) + '\n');

#!/usr/bin/env node
// Fetch the Squads v4 program ELF and its ProgramConfig account from mainnet
// (read-only JSON-RPC, no keys) into target/fixtures/squads/ for the LiteSVM
// tests in tests/integration/tests/squads.rs.
//
// Squads v4 is AGPL-3.0, so its binary is fetched at test time and never
// committed. The script prints the SHA-256 of what it fetched; compare it with
// `solana-verify get-program-hash` and with Squads' verifiable build
// (https://github.com/Squads-Protocol/v4, audited commit 64af733).
//
// Usage: node scripts/fetch-squads-fixture.mjs [RPC_URL]
import { createHash } from "node:crypto";
import { mkdirSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const RPC = process.argv[2] ?? process.env.SQUADS_RPC_URL ?? "https://api.mainnet-beta.solana.com";
const PROGRAM = "SQDS4ep65T869zMMBKyuUq6aD6EgTu8psMjkvj52pCf";
const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const out = join(root, "target", "fixtures", "squads");

async function rpc(method, params) {
  for (let attempt = 1; ; attempt++) {
    try {
      const res = await fetch(RPC, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
      });
      const body = await res.json();
      if (body.error) throw new Error(`${method}: ${JSON.stringify(body.error)}`);
      return body.result;
    } catch (e) {
      if (attempt >= 4) throw e;
      await new Promise((r) => setTimeout(r, 1500 * attempt));
    }
  }
}

async function account(address) {
  const r = await rpc("getAccountInfo", [address, { encoding: "base64", commitment: "finalized" }]);
  if (!r.value) throw new Error(`account ${address} not found`);
  return { ...r.value, bytes: Buffer.from(r.value.data[0], "base64") };
}

const sha256 = (b) => createHash("sha256").update(b).digest("hex");
const bs58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
function encode58(bytes) {
  let n = BigInt("0x" + Buffer.from(bytes).toString("hex"));
  let s = "";
  while (n > 0n) {
    s = bs58[Number(n % 58n)] + s;
    n /= 58n;
  }
  for (const b of bytes) {
    if (b !== 0) break;
    s = "1" + s;
  }
  return s;
}

const program = await account(PROGRAM);
// UpgradeableLoaderState::Program { programdata_address }
const programData = encode58(program.bytes.subarray(4, 36));
const pd = await account(programData);
// ProgramData: tag u32, slot u64, Option<authority> (1 + 32) = 45-byte header.
const elf = pd.bytes.subarray(45);
const authority = pd.bytes[12] === 1 ? encode58(pd.bytes.subarray(13, 45)) : null;

// PDA(["multisig", "program_config"], SQDS4...): fixed, so no dependency is
// needed to derive it (squadsProgramConfigPda in packages/sdk/src/squads.ts).
const config = { toBase58: () => "BSTq9w3kZwNwpBXJEvTZz2G9ZTNyKBvoSeXMvwb4cNZr" };
const cfg = await account(config.toBase58());

mkdirSync(out, { recursive: true });
writeFileSync(join(out, "squads_multisig_program.so"), elf);
writeFileSync(
  join(out, "program_config.json"),
  JSON.stringify(
    { address: config.toBase58(), owner: cfg.owner, lamports: cfg.lamports, data: cfg.bytes.toString("base64") },
    null,
    2,
  ),
);
const meta = {
  program: PROGRAM,
  programData,
  upgradeAuthority: authority,
  programDataSlot: Number(pd.bytes.readBigUInt64LE(4)),
  elfBytesWithPadding: elf.length,
  elfSha256WithPadding: sha256(elf),
  programConfig: config.toBase58(),
  programConfigSha256: sha256(cfg.bytes),
  rpc: RPC,
  fetchedAt: new Date().toISOString(),
};
writeFileSync(join(out, "fetch.json"), JSON.stringify(meta, null, 2));
console.log(JSON.stringify(meta, null, 2));

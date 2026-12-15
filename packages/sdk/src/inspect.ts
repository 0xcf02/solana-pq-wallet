/**
 * Risk review of an instruction the wallet PDA is asked to sign (wrapped
 * into a PQ `Execute`), for wallet approval screens.
 *
 * The wallet PDA's signature extends to whatever the inner program does with
 * it, so a single approval of a hostile instruction can hand over the
 * wallet's SOL (System `Assign`), a token account (`SetAuthority`,
 * `CloseAccount`, `Approve`) or a program it governs (loader-v3 `Upgrade`,
 * `SetAuthority`). This module decodes the well-known programs and labels
 * everything else as an unverified CPI.
 *
 * Levels:
 * * `block`: never signed for an external request (System `Assign` /
 *   `Allocate` of the wallet PDA itself: the new owner program could debit
 *   all of the wallet's SOL).
 * * `high`:  needs an explicit acknowledgment (authority changes, closes,
 *   delegations, upgrades, any unrecognized program).
 * * `warn`:  moves value (transfers, burns, account funding).
 * * `info`:  bookkeeping (memos, account creation by others, ...).
 */
import { PublicKey, SystemProgram, type TransactionInstruction } from '@solana/web3.js';

export type RiskLevel = 'block' | 'high' | 'warn' | 'info';

export interface InstructionFinding {
  level: RiskLevel;
  title: string;
  detail: string;
}

export const TOKEN_PROGRAM = new PublicKey('TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA');
export const TOKEN_2022_PROGRAM = new PublicKey('TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb');
export const ASSOCIATED_TOKEN_PROGRAM = new PublicKey('ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL');
export const LOADER_V3_PROGRAM = new PublicKey('BPFLoaderUpgradeab1e11111111111111111111111');
export const MEMO_PROGRAMS = [
  new PublicKey('MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr'),
  new PublicKey('Memo1UhkJRfHyvLMcVucJwxXeuD728EqVDDwQDxFMNo'),
];

const RANK: Record<RiskLevel, number> = { info: 0, warn: 1, high: 2, block: 3 };

/** The most severe level among `findings` (`info` when empty). */
export function worstRisk(findings: InstructionFinding[]): RiskLevel {
  return findings.reduce<RiskLevel>((w, f) => (RANK[f.level] > RANK[w] ? f.level : w), 'info');
}

const sol = (lamports: bigint) => `${(Number(lamports) / 1e9).toLocaleString('en-US', { maximumFractionDigits: 9 })} SOL`;
const short = (k: PublicKey | undefined) => (k ? k.toBase58() : '(missing account)');

class Reader {
  constructor(private readonly d: Uint8Array) {}
  ok(len: number) {
    return this.d.length >= len;
  }
  u8(o: number) {
    return this.d[o]!;
  }
  u32(o: number) {
    return new DataView(this.d.buffer, this.d.byteOffset, this.d.byteLength).getUint32(o, true);
  }
  u64(o: number) {
    return new DataView(this.d.buffer, this.d.byteOffset, this.d.byteLength).getBigUint64(o, true);
  }
  key(o: number) {
    return new PublicKey(this.d.subarray(o, o + 32));
  }
}

function unverified(ix: TransactionInstruction, why: string): InstructionFinding {
  return {
    level: 'high',
    title: 'Unverified CPI (High Risk)',
    detail: `${why} Program ${ix.programId.toBase58()} receives the wallet PDA's signature: it can move any SOL, token or authority the wallet holds.`,
  };
}

function system(ix: TransactionInstruction, wallet: PublicKey): InstructionFinding[] {
  const r = new Reader(ix.data);
  if (!r.ok(4)) return [unverified(ix, 'Malformed System instruction.')];
  const k = ix.keys.map((m) => m.pubkey);
  const isWallet = (i: number) => !!k[i]?.equals(wallet);
  switch (r.u32(0)) {
    case 0: // CreateAccount { lamports, space, owner }
      if (!r.ok(52)) break;
      if (isWallet(1)) return [{ level: 'block', title: 'Re-create the wallet account', detail: 'The wallet PDA cannot be re-created or re-owned.' }];
      return [{
        level: isWallet(0) ? 'warn' : 'info',
        title: 'Create account',
        detail: `Funds ${short(k[1])} with ${sol(r.u64(4))} (${r.u64(12)} bytes, owner ${r.key(20).toBase58()})${isWallet(0) ? ' from the wallet' : ''}.`,
      }];
    case 1: // Assign { owner }
      if (!r.ok(36)) break;
      if (isWallet(0)) {
        return [{
          level: 'block',
          title: 'Assign the wallet to another program',
          detail: `Program ${r.key(4).toBase58()} would own the wallet PDA and could debit all of its SOL.`,
        }];
      }
      return [{ level: 'high', title: 'Assign account owner', detail: `${short(k[0])} would be owned by ${r.key(4).toBase58()}.` }];
    case 2: // Transfer { lamports }
      if (!r.ok(12)) break;
      return [{
        level: isWallet(0) ? 'warn' : 'info',
        title: 'Transfer SOL',
        detail: `${sol(r.u64(4))} from ${isWallet(0) ? 'the wallet' : short(k[0])} to ${short(k[1])}.`,
      }];
    case 8: // Allocate { space }
      if (isWallet(0)) {
        return [{ level: 'block', title: 'Allocate data in the wallet account', detail: 'A wallet PDA with data can no longer send SOL through the System program.' }];
      }
      return [{ level: 'high', title: 'Allocate account data', detail: `Allocates space in ${short(k[0])}.` }];
    case 9: // AllocateWithSeed
    case 10: // AssignWithSeed
      if (isWallet(0)) {
        return [{ level: 'block', title: 'Re-own or allocate the wallet account', detail: 'The wallet PDA must stay an empty System account.' }];
      }
      return [{ level: 'high', title: r.u32(0) === 9 ? 'Allocate account data (with seed)' : 'Assign account owner (with seed)', detail: `Account ${short(k[0])}, base ${short(k[1])}.` }];
    case 3: // CreateAccountWithSeed
      return [{ level: isWallet(0) ? 'warn' : 'info', title: 'Create account with seed', detail: `Funds ${short(k[1])}${isWallet(0) ? ' from the wallet' : ''}.` }];
    case 11: // TransferWithSeed
      return [{ level: 'warn', title: 'Transfer SOL (with seed)', detail: `From ${short(k[0])} (base ${short(k[1])}) to ${short(k[2])}.` }];
    case 5: // WithdrawNonceAccount
    case 7: // AuthorizeNonceAccount
      return [{ level: 'high', title: 'Nonce account authority operation', detail: `Nonce account ${short(k[0])}.` }];
    case 4: // AdvanceNonceAccount
    case 6: // InitializeNonceAccount
    case 12: // UpgradeNonceAccount
      return [{ level: 'info', title: 'Nonce account maintenance', detail: `Nonce account ${short(k[0])}.` }];
  }
  return [unverified(ix, 'Unrecognized or malformed System instruction.')];
}

const TOKEN_AUTHORITY = ['mint tokens', 'freeze account', 'account owner', 'close account'];

function token(ix: TransactionInstruction): InstructionFinding[] {
  const r = new Reader(ix.data);
  if (!r.ok(1)) return [unverified(ix, 'Malformed token instruction.')];
  const k = ix.keys.map((m) => m.pubkey);
  const tag = r.u8(0);
  switch (tag) {
    case 3: // Transfer { amount }
      return [{ level: 'warn', title: 'Transfer tokens', detail: `${r.ok(9) ? r.u64(1) : '?'} base units from ${short(k[0])} to ${short(k[1])}.` }];
    case 12: // TransferChecked { amount, decimals }
      return [{ level: 'warn', title: 'Transfer tokens', detail: `${r.ok(9) ? r.u64(1) : '?'} base units of mint ${short(k[1])} from ${short(k[0])} to ${short(k[2])}.` }];
    case 4: // Approve
    case 13: // ApproveChecked
      return [{
        level: 'high',
        title: 'Approve a token delegate',
        detail: `${short(tag === 4 ? k[1] : k[2])} could spend up to ${r.ok(9) ? r.u64(1) : '?'} base units from ${short(k[0])} without further approval.`,
      }];
    case 6: { // SetAuthority { type, COption<Pubkey> }
      const kind = r.ok(2) ? (TOKEN_AUTHORITY[r.u8(1)] ?? `type ${r.u8(1)}`) : '?';
      const next = r.ok(35) && r.u8(2) === 1 ? r.key(3).toBase58() : 'nobody (irreversible)';
      return [{ level: 'high', title: 'Change a token authority', detail: `Sets the "${kind}" authority of ${short(k[0])} to ${next}.` }];
    }
    case 9: // CloseAccount
      return [{ level: 'high', title: 'Close a token account', detail: `Closes ${short(k[0])}; its rent goes to ${short(k[1])}.` }];
    case 8: // Burn
    case 15: // BurnChecked
      return [{ level: 'warn', title: 'Burn tokens', detail: `${r.ok(9) ? r.u64(1) : '?'} base units from ${short(k[0])}.` }];
    case 7: // MintTo
    case 14: // MintToChecked
      return [{ level: 'warn', title: 'Mint tokens', detail: `${r.ok(9) ? r.u64(1) : '?'} base units of ${short(k[0])} to ${short(k[1])}.` }];
    case 5: // Revoke
      return [{ level: 'info', title: 'Revoke a token delegate', detail: `Account ${short(k[0])}.` }];
    case 10: // FreezeAccount
    case 11: // ThawAccount
      return [{ level: 'warn', title: tag === 10 ? 'Freeze a token account' : 'Thaw a token account', detail: `Account ${short(k[0])}.` }];
    case 0: case 1: case 2: case 16: case 17: case 18: case 20: case 22:
      return [{ level: 'info', title: 'Initialize a token account or mint', detail: `Account ${short(k[0])}.` }];
    case 21: case 23: case 24:
      return [{ level: 'info', title: 'Read-only token helper', detail: 'No state change.' }];
  }
  return [unverified(ix, `Token instruction ${tag} (extension or unknown) is not decoded.`)];
}

function loaderV3(ix: TransactionInstruction): InstructionFinding[] {
  const r = new Reader(ix.data);
  if (!r.ok(4)) return [unverified(ix, 'Malformed loader-v3 instruction.')];
  const k = ix.keys.map((m) => m.pubkey);
  switch (r.u32(0)) {
    case 0:
      return [{ level: 'info', title: 'Initialize a program buffer', detail: `Buffer ${short(k[0])}, authority ${short(k[1])}.` }];
    case 1:
      return [{ level: 'info', title: 'Write to a program buffer', detail: `Buffer ${short(k[0])}.` }];
    case 2:
      return [{ level: 'high', title: 'Deploy a program', detail: `Program ${short(k[2])} from buffer ${short(k[3])}.` }];
    case 3:
      return [{ level: 'high', title: 'Upgrade a program', detail: `Replaces the code of ${short(k[1])} with buffer ${short(k[2])}.` }];
    case 4:
      return [{
        level: 'high',
        title: 'Change a program or buffer upgrade authority',
        detail: k[2] ? `${short(k[0])}: new authority ${k[2].toBase58()}.` : `${short(k[0])} becomes immutable (irreversible).`,
      }];
    case 7:
      return [{ level: 'high', title: 'Change a program or buffer upgrade authority', detail: `${short(k[0])}: new authority ${short(k[2])}.` }];
    case 5:
      return [{ level: 'high', title: 'Close a program or buffer', detail: `Closes ${short(k[0])}; lamports go to ${short(k[1])}.` }];
    case 6:
      return [{ level: 'warn', title: 'Extend a program', detail: `Program data ${short(k[0])}.` }];
  }
  return [unverified(ix, 'Unrecognized loader-v3 instruction.')];
}

/** Decode and grade one instruction that the wallet PDA would sign. */
export function inspectWalletInstruction(ix: TransactionInstruction, wallet: PublicKey): InstructionFinding[] {
  const p = ix.programId;
  if (p.equals(SystemProgram.programId)) return system(ix, wallet);
  if (p.equals(TOKEN_PROGRAM) || p.equals(TOKEN_2022_PROGRAM)) return token(ix);
  if (p.equals(LOADER_V3_PROGRAM)) return loaderV3(ix);
  if (p.equals(ASSOCIATED_TOKEN_PROGRAM)) {
    const tag = ix.data.length === 0 ? 0 : ix.data[0];
    if (tag === 0 || tag === 1) return [{ level: 'info', title: 'Create an associated token account', detail: `Account ${short(ix.keys[1]?.pubkey)}.` }];
    return [{ level: 'high', title: 'Recover a nested token account', detail: 'Moves tokens out of a nested associated account.' }];
  }
  if (MEMO_PROGRAMS.some((m) => m.equals(p))) {
    return [{ level: 'info', title: 'Memo', detail: new TextDecoder().decode(ix.data).slice(0, 120) }];
  }
  return [unverified(ix, 'This program is not recognized by the wallet.')];
}

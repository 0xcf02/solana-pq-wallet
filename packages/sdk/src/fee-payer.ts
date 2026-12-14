/**
 * Ed25519 fee-payer abstraction ("gas burner").
 *
 * Solana L1 still requires one Ed25519 signature per transaction to pay
 * fees. The burner is a throwaway key that only ever holds a few cents of
 * SOL for fees. It has zero authority over the PQ wallet: a quantum attacker
 * who recovers it can steal the gas money and nothing else.
 */
import { Connection, Keypair, LAMPORTS_PER_SOL } from '@solana/web3.js';
import bs58 from './bs58.js';
import type { KeyValueStore } from './leaf-tracker.js';

const BURNER_KEY = 'pqw:gas-burner';

export async function loadOrCreateBurner(store: KeyValueStore): Promise<Keypair> {
  const raw = await store.getItem(BURNER_KEY);
  if (raw) return Keypair.fromSecretKey(bs58.decode(raw));
  const kp = Keypair.generate();
  await store.setItem(BURNER_KEY, bs58.encode(kp.secretKey));
  return kp;
}

export function burnerFromSecret(secretBase58: string): Keypair {
  return Keypair.fromSecretKey(bs58.decode(secretBase58));
}

/** Devnet faucet helper (rate-limited by the public RPC). */
export async function requestDevnetAirdrop(connection: Connection, kp: Keypair, sol = 1): Promise<string> {
  const sig = await connection.requestAirdrop(kp.publicKey, Math.round(sol * LAMPORTS_PER_SOL));
  const bh = await connection.getLatestBlockhash('confirmed');
  await connection.confirmTransaction({ signature: sig, ...bh }, 'confirmed');
  return sig;
}

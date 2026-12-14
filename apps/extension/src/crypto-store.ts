/**
 * Password-based encryption of the 32-byte master seed at rest:
 * PBKDF2-HMAC-SHA256 (600,000 iterations) -> AES-256-GCM, via WebCrypto.
 * The decrypted seed only lives in chrome.storage.session (memory-backed,
 * cleared when the browser closes) while the wallet is unlocked.
 */
import { fromHex, toHex } from '@0xcf02/solana-pq';

export interface EncryptedSeed {
  v: 1;
  kdf: 'PBKDF2-SHA256';
  iterations: number;
  salt: string;
  iv: string;
  ciphertext: string;
}

const ITERATIONS = 600_000;

async function deriveKey(password: string, salt: Uint8Array, iterations: number): Promise<CryptoKey> {
  const base = await crypto.subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', hash: 'SHA-256', salt: salt as BufferSource, iterations },
    base,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  );
}

export async function encryptSeed(seed: Uint8Array, password: string): Promise<EncryptedSeed> {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveKey(password, salt, ITERATIONS);
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: iv as BufferSource }, key, seed as BufferSource));
  return { v: 1, kdf: 'PBKDF2-SHA256', iterations: ITERATIONS, salt: toHex(salt), iv: toHex(iv), ciphertext: toHex(ct) };
}

export async function decryptSeed(enc: EncryptedSeed, password: string): Promise<Uint8Array> {
  const key = await deriveKey(password, fromHex(enc.salt), enc.iterations);
  try {
    const pt = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: fromHex(enc.iv) as BufferSource },
      key,
      fromHex(enc.ciphertext) as BufferSource,
    );
    return new Uint8Array(pt);
  } catch {
    throw new Error('wrong password');
  }
}

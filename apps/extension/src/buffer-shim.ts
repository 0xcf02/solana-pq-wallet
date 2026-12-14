// Injected into every bundle: web3.js and spl-token expect a global Buffer.
import { Buffer } from 'buffer';

if (!(globalThis as { Buffer?: unknown }).Buffer) (globalThis as { Buffer?: unknown }).Buffer = Buffer;

export { Buffer };

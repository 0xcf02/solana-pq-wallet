import { PublicKey } from '@solana/web3.js';

/** Devnet program id of the Solana PQ Wallet program. */
export const PROGRAM_ID = new PublicKey('PqV5rUyp4YAwKAwkoezzbZJaM5N4kZ1AkKyB9pW9Hsp');

/** Security parameter: bytes per hash value (SLH-DSA category 1). */
export const N = 16;
/** Bits per Winternitz digit. */
export const LOG_W = 4;
/** Winternitz parameter. */
export const W = 16;
/** Message digits. */
export const LEN1 = 32;
/** Checksum digits. */
export const LEN2 = 3;
/** Total WOTS+ chains per one-time key. */
export const LEN = LEN1 + LEN2;
/** Merkle tree height. */
export const HEIGHT = 6;
/** One-time keys per tree (one bit each in the on-chain u64 bitmask). */
export const LEAVES = 1 << HEIGHT;
/** Leaf reserved for `RotateRoot` in every tree. */
export const ROTATION_LEAF = LEAVES - 1;
/**
 * Regular leaves kept free below the rotation leaf (61 and 62): regular
 * actions stop before them, so a rotation can still move to the next tree
 * if leaf 63 already carries a different signature (for example, a v0.3.0
 * intent that expired without landing).
 */
export const ROTATION_FALLBACK_LEAVES = 2;
/**
 * @deprecated Validity of a `RotateRoot` intent signed by SDK v0.3.0 (about
 * 24 hours of 400 ms slots). Since v0.3.1 a leaf-63 rotation is signed with
 * expiry 0 so every retry re-signs identical bytes; kept to recognise older
 * intents.
 */
export const ROTATION_EXPIRY_SLOTS = 216_000;
/**
 * Default validity of a signed intent, in slots (300 slots, about two
 * minutes at 400 ms). Applies to every action that needs an expiry,
 * including a rotation stage from a spare leaf. A leaf whose signature was
 * published stays burned after its intent expires: expiry bounds when the
 * signature can land, not whether its one-time key may sign again (never).
 */
export const DEFAULT_EXPIRY_SLOTS = 300;
/** WOTS+ signature size in bytes. */
export const SIG_BYTES = LEN * N;
/** Merkle authentication path size in bytes. */
export const AUTH_PATH_BYTES = HEIGHT * N;
/** Per-signature message randomizer R (SLH-DSA style). */
export const RANDOMIZER_BYTES = N;
/** `tag || leaf || expiry || R || signature || auth_path`. */
export const AUTH_HEADER_BYTES = 1 + 4 + 8 + RANDOMIZER_BYTES + SIG_BYTES + AUTH_PATH_BYTES;
/** Legacy / v0 transaction packet limit (IPv6 MTU minus headers). */
export const TX_PACKET_LIMIT = 1232;
/** v1 transaction size limit (SIMD-0385). */
export const TX_V1_LIMIT = 4096;
/** Maximum accounts of an inner instruction wrapped by `Execute`. */
export const MAX_EXEC_ACCOUNTS = 16;
/** Size of the on-chain state account (same 128-byte layout in v2, v3 and v4). */
export const STATE_LEN = 128;
/** State version written by the protocol v4 program. */
export const STATE_VERSION = 4;
/** State versions the v4 program reads (v2 and v3 are relabeled on their first action). */
export const SUPPORTED_STATE_VERSIONS: readonly number[] = [2, 3, 4];
/** First state version whose `escapeAfter` is a unix timestamp (v3 stored a slot). */
export const ESCAPE_TIMESTAMP_VERSION = 4;
/** Size of the escape-policy account (protocol v4). */
export const ESCAPE_POLICY_LEN = 48;
/** Shortest guardian-escape delay a wallet may opt into, in seconds (1 day). */
export const MIN_ESCAPE_DELAY_SECS = 86_400;
/** Longest guardian-escape delay, in seconds (365 days). */
export const MAX_ESCAPE_DELAY_SECS = 31_536_000;
/** Size of the pending-rotation account (`RotateRoot` stage). */
export const PENDING_LEN = 8 + 2 * 16;
/** Leaf of the new tree the SDK uses for `ConfirmRotation` (burned in the new tree). */
export const CONFIRM_LEAF = 0;
/** Longest validity window the program accepts, in slots (7 days at 400 ms). */
export const MAX_EXPIRY_HORIZON_SLOTS = 1_512_000;
/** Most Token-2022 transfer-hook accounts `TransferToken` forwards. */
export const MAX_HOOK_ACCOUNTS = 8;
/** Size of the hash address (tweak). */
export const ADRS_BYTES = 16;

const enc = new TextEncoder();
export const MESSAGE_DOMAIN = enc.encode('SOLANA-PQ-WALLET-v2');
export const TWEAK_DOMAIN = enc.encode('SOLANA-PQ-WALLET/v2/tweak');
export const SK_SEED_DOMAIN = enc.encode('SOLANA-PQ-WALLET/v2/sk-seed');
export const PUB_SEED_DOMAIN = enc.encode('SOLANA-PQ-WALLET/v2/pub-seed');
export const RANDOMIZER_DOMAIN = enc.encode('SOLANA-PQ-WALLET/v2/msg-rand');
export const STATE_SEED = enc.encode('pq-state');
export const WALLET_SEED = enc.encode('pq-wallet');
export const PENDING_SEED = enc.encode('pq-pending');
export const ESCAPE_SEED = enc.encode('pq-escape');

export const Tag = {
  Initialize: 0,
  TransferSol: 1,
  TransferToken: 2,
  Execute: 3,
  RotateRoot: 4,
  SetGuardian: 5,
  RevokeLeaves: 6,
  ConfirmRotation: 7,
  GuardianEscape: 8,
  SetEscapeDelay: 9,
} as const;
export type Tag = (typeof Tag)[keyof typeof Tag];

/**
 * Whether the program accepts `tag` signed by `leaf` without an expiry slot
 * (protocol v4, mirror of `policy::allows_no_expiry`): `ConfirmRotation`,
 * `RevokeLeaves`, and a `RotateRoot` on the rotation leaf 63 only.
 */
export function allowsNoExpiry(tag: number, leaf: number): boolean {
  if (tag === Tag.ConfirmRotation || tag === Tag.RevokeLeaves) return true;
  return tag === Tag.RotateRoot && leaf === ROTATION_LEAF;
}

/** Hash address types (first byte of ADRS). */
export const AdrsType = {
  WotsHash: 0,
  WotsPk: 1,
  Tree: 2,
  WotsPrf: 3,
} as const;

/** Custom program errors, indexed by code. */
export const PROGRAM_ERRORS: Record<number, { name: string; message: string }> = {
  0: { name: 'InvalidInstruction', message: 'Instruction data has the wrong length or layout' },
  1: { name: 'InvalidLeafIndex', message: 'Leaf index is outside the 64-leaf tree' },
  2: { name: 'LeafAlreadySpent', message: 'One-time key already used (replay rejected)' },
  3: { name: 'InvalidSignature', message: 'Merkle-Winternitz signature does not verify' },
  4: { name: 'SignatureExpired', message: 'The signed intent expired' },
  5: { name: 'ReservedLeaf', message: 'Leaf 63 is reserved for RotateRoot' },
  6: { name: 'InvalidStateAccount', message: 'Invalid state account' },
  7: { name: 'InvalidWalletAccount', message: 'Account is not the wallet PDA' },
  8: { name: 'InvalidProgram', message: 'Unexpected program account' },
  9: { name: 'TooManyAccounts', message: 'Execute supports at most 16 inner accounts' },
  10: { name: 'SelfCpiForbidden', message: 'Execute may not call the wallet program' },
  11: { name: 'AlreadyInitialized', message: 'Wallet already initialized' },
  12: { name: 'InvalidPda', message: 'PDA does not match its seeds' },
  13: { name: 'InvalidAccountFlags', message: 'Unknown account flag bits' },
  14: { name: 'GuardianSignatureMissing', message: 'Hybrid mode: the Ed25519 guardian must co-sign' },
  15: { name: 'InvalidGuardian', message: 'The guardian cannot be the wallet PDA, the state PDA or the program' },
  16: { name: 'ExpiryRequired', message: 'Only ConfirmRotation, RevokeLeaves and a leaf-63 RotateRoot may omit the expiry slot' },
  17: { name: 'ExpiryTooFar', message: 'The expiry slot is more than 1,512,000 slots ahead' },
  18: { name: 'InvalidRevocation', message: 'Revocation mask is empty or includes the rotation leaf' },
  19: { name: 'InvalidPendingRotation', message: 'No valid staged rotation for this wallet' },
  20: { name: 'InvalidRotation', message: 'Rotation would install the current tree or an all-zero root' },
  21: { name: 'NoGuardian', message: 'The wallet has no guardian to escape from' },
  22: { name: 'EscapeNotReady', message: 'The guardian-escape delay has not passed' },
  23: { name: 'UnsupportedStateVersion', message: 'The state account version is not readable by this program' },
  24: { name: 'TooManyHookAccounts', message: 'TransferToken supports at most 8 transfer-hook accounts' },
  25: { name: 'EscapeDisabled', message: 'Owner and guardian have not opted into the guardian escape (SetEscapeDelay)' },
  26: { name: 'InvalidEscapeDelay', message: 'The escape delay must be 0 (off) or between 1 and 365 days' },
  27: { name: 'InvalidEscapePolicy', message: 'The escape-policy account is missing, malformed or not this wallet\'s' },
  28: { name: 'RotationAlreadyPending', message: 'A leaf-63 RotateRoot cannot replace a pending rotation: restage from another leaf' },
};

/**
 * Planning of a dApp transaction for a PQ wallet (Wallet Standard
 * `signAndSendTransaction`), security review SR-04.
 *
 * The wallet address is a PDA that cannot produce an Ed25519 signature, so
 * the one instruction that needs the wallet's signature is wrapped into a
 * PQ-signed `Execute`, and the instructions before it are sent as they are,
 * with the wallet's local fee payer (the gas burner) paying the fee.
 *
 * A fee payer signs the whole message, so every instruction that lists the
 * burner, in any position and whatever signer flag the dApp declared, runs
 * with the burner's signer privilege: `System.Transfer` from it, `Assign`
 * of it, and so on. The planner therefore refuses any instruction that
 * references the fee payer, refuses extra signers, and returns a review of
 * every setup instruction for the approval screen. Compute Budget
 * instructions are dropped (the wallet sets its own).
 */
import { ComputeBudgetProgram, PublicKey, type TransactionInstruction } from '@solana/web3.js';
import { inspectWalletInstruction, worstRisk, type InstructionFinding, type RiskLevel } from './inspect.js';

export interface SetupInstructionReview {
  /** Position among the setup instructions (0 = first). */
  index: number;
  program: string;
  accounts: number;
  dataBytes: number;
  findings: InstructionFinding[];
  risk: RiskLevel;
}

export interface DappPlan {
  /** Setup instructions, sent as they are before the `Execute`. */
  pre: TransactionInstruction[];
  /** The instruction the wallet PDA signs through a PQ `Execute`. */
  target: TransactionInstruction;
  /** One review per setup instruction, for the approval screen. */
  setup: SetupInstructionReview[];
}

/** The dApp transaction cannot be signed safely: nothing was reserved or signed. */
export class DappPlanError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'DappPlanError';
  }
}

/**
 * Split a dApp transaction's instructions into setup instructions and the
 * single wallet instruction, or throw `DappPlanError`.
 *
 * Refused: no wallet instruction or more than one; instructions after it;
 * any signer other than the wallet PDA; any instruction (setup or wallet)
 * that lists `feePayer`, which would run with the fee payer's signature.
 */
export function planDappTransaction(
  walletAddress: PublicKey,
  instructions: TransactionInstruction[],
  feePayer: PublicKey,
): DappPlan {
  const ixs = instructions.filter((ix) => !ix.programId.equals(ComputeBudgetProgram.programId));
  for (const [n, ix] of ixs.entries()) {
    if (ix.programId.equals(feePayer) || ix.keys.some((k) => k.pubkey.equals(feePayer))) {
      throw new DappPlanError(
        `instruction ${n} lists the gas burner ${feePayer.toBase58()}: as fee payer it signs every instruction, ` +
          'so this instruction could spend or reassign it',
      );
    }
    for (const k of ix.keys) {
      if (k.isSigner && !k.pubkey.equals(walletAddress)) {
        throw new DappPlanError(`instruction ${n} requires an extra signer ${k.pubkey.toBase58()}`);
      }
    }
  }
  const needsWallet = ixs.filter((ix) => ix.keys.some((k) => k.isSigner && k.pubkey.equals(walletAddress)));
  if (needsWallet.length !== 1) {
    throw new DappPlanError(
      needsWallet.length === 0
        ? 'transaction does not require the PQ wallet signature'
        : 'Solana PQ Wallet signs one wallet instruction per transaction (1,232-byte packet limit)',
    );
  }
  const target = needsWallet[0]!;
  const idx = ixs.indexOf(target);
  if (idx !== ixs.length - 1) throw new DappPlanError('instructions after the wallet instruction are not supported');
  const pre = ixs.slice(0, idx);
  const setup = pre.map((ix, index) => {
    // Graded as if the burner were the signer: these instructions carry no
    // signature of the user's, and the burner is refused above.
    const findings = inspectWalletInstruction(ix, feePayer);
    return {
      index,
      program: ix.programId.toBase58(),
      accounts: ix.keys.length,
      dataBytes: ix.data.length,
      findings,
      risk: worstRisk(findings),
    };
  });
  return { pre, target, setup };
}

/** One line per setup instruction, for an approval screen. */
export function describeSetup(setup: SetupInstructionReview[]): string[] {
  return setup.map(
    (s) =>
      `Setup ${s.index + 1}: ${s.findings[0]?.title ?? 'instruction'} (program ${s.program}, ${s.accounts} accounts, ` +
      `${s.dataBytes} bytes; runs without any signature of yours)`,
  );
}

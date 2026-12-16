/**
 * Squads v4 builders (gaps 2, 4, 10): byte-identical to the Rust builders
 * that tests/integration/tests/squads.rs executes against the real Squads v4
 * program (vectors in squads-vectors.json).
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { PublicKey, type TransactionInstruction } from '@solana/web3.js';
import {
  squadsGuardianExpiry,
  squadsMultisigCreateIx,
  squadsMultisigPda,
  squadsProposalApproveIx,
  squadsProposalCreateIx,
  squadsVaultMessage,
  squadsVaultPda,
  squadsVaultTransactionCreateIx,
  squadsVaultTransactionExecuteIx,
  toHex,
  upgradeIx,
} from '../src/index.js';

const v = JSON.parse(readFileSync(new URL('./squads-vectors.json', import.meta.url), 'utf8'));
const pk = (s: string) => new PublicKey(s);
const same = (ix: TransactionInstruction, want: { dataHex: string; keys: { pubkey: string; isSigner: boolean; isWritable: boolean }[] }, name: string) => {
  assert.equal(toHex(ix.data), want.dataHex, `${name} data`);
  assert.deepEqual(
    ix.keys.map((k) => ({ pubkey: k.pubkey.toBase58(), isSigner: k.isSigner, isWritable: k.isWritable })),
    want.keys,
    `${name} accounts`,
  );
};

test('Squads v4 builders match the Rust builders run against the real program', () => {
  const i = v.inputs;
  const members = (i.members as string[]).map(pk);
  const multisig = squadsMultisigPda(pk(i.createKey));
  assert.equal(multisig.toBase58(), v.multisig);
  const vault = squadsVaultPda(multisig, 0);
  assert.equal(vault.toBase58(), v.vault);
  same(squadsMultisigCreateIx({ treasury: pk(i.treasury), createKey: pk(i.createKey), creator: pk(i.creator), members, threshold: 2, timeLockSeconds: 3600 }), v.multisigCreateV2, 'multisig_create_v2');

  const { message, remaining } = squadsVaultMessage(vault, [upgradeIx(pk(i.program), pk(i.buffer), pk(i.creator), vault)]);
  assert.equal(toHex(message), v.vaultMessageHex, 'vault message');
  assert.deepEqual(remaining.map((k) => ({ pubkey: k.pubkey.toBase58(), isSigner: k.isSigner, isWritable: k.isWritable })), v.remaining);

  same(squadsVaultTransactionCreateIx({ multisig, index: 1n, creator: members[0]!, rentPayer: pk(i.creator), message }), v.vaultTransactionCreate, 'vault_transaction_create');
  same(squadsProposalCreateIx({ multisig, index: 1n, creator: members[0]!, rentPayer: pk(i.creator) }), v.proposalCreate, 'proposal_create');
  same(squadsProposalApproveIx({ multisig, index: 1n, member: members[1]! }), v.proposalApprove, 'proposal_approve');
  same(squadsVaultTransactionExecuteIx({ multisig, index: 1n, member: members[0]!, remaining }), v.vaultTransactionExecute, 'vault_transaction_execute');
});

test('item 10: the expiry of a Squads-co-signed PQ action covers time lock and voting, within the horizon', () => {
  // 24 h time lock + 24 h voting at 350 ms per slot.
  assert.equal(squadsGuardianExpiry({ currentSlot: 1_000, timeLockSeconds: 86_400, votingWindowSeconds: 86_400 }), 1_000n + 493_715n);
  // 7 days of time lock cannot be covered by a 1,512,000-slot expiry at 350 ms.
  assert.throws(() => squadsGuardianExpiry({ currentSlot: 0, timeLockSeconds: 7 * 86_400, votingWindowSeconds: 0 }), /exceed the 1512000-slot/);
});

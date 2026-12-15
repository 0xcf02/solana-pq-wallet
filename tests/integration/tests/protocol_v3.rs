//! Regression tests for every protocol v3 change (v0.4.0): mandatory and
//! bounded expiry (SR-10), on-chain leaf revocation (gap 9), two-phase
//! rotation with proof of possession (SR-11), the timelocked guardian escape
//! (gap 10), version dispatch for v2 state (SR-26) and key-management events
//! (SR-47). Each test fails if its fix is reverted.

use pq_wallet_tests::*;
use solana_keypair::Keypair;
use solana_signer::Signer;

const SOL: u64 = 1_000_000_000;
/// Above the rent-exempt minimum of an empty account (890,880 lamports).
const SMALL: u64 = 1_000_000;

fn init_vault(svm: &mut litesvm::LiteSVM, payer: &Keypair, seed: u8) -> Vault {
    let vault = Vault::new([seed; 32]);
    send(svm, payer, &[vault.initialize_ix(&payer.pubkey())]).unwrap();
    svm.airdrop(&vault.wallet, 10 * SOL).unwrap();
    vault
}

#[test]
fn expiry_is_mandatory_and_bounded_off_rotation() {
    let (mut svm, payer) = setup();
    let vault = init_vault(&mut svm, &payer, 1);
    let dest = det_keypair(1).pubkey();
    // v2 accepted expiry 0 ("never expires") for every action.
    assert_custom(send(&mut svm, &payer, &[vault.transfer_sol_ix(0, 0, &dest, 1)]), err::EXPIRY_REQUIRED);
    // u64::MAX is no longer a back door.
    assert_custom(send(&mut svm, &payer, &[vault.transfer_sol_ix(0, u64::MAX, &dest, 1)]), err::EXPIRY_TOO_FAR);
    let far = slot(&svm) + MAX_EXPIRY_HORIZON_SLOTS + 1;
    assert_custom(send(&mut svm, &payer, &[vault.transfer_sol_ix(0, far, &dest, 1)]), err::EXPIRY_TOO_FAR);
    // At the horizon exactly: accepted.
    let edge = slot(&svm) + MAX_EXPIRY_HORIZON_SLOTS;
    send(&mut svm, &payer, &[vault.transfer_sol_ix(0, edge, &dest, SMALL)]).unwrap();
    // Rotation and revocation may still use expiry 0 (deterministic retries).
    send(&mut svm, &payer, &[vault.revoke_leaves_ix(1, 0, 1 << 2)]).unwrap();
    assert_eq!(read_state(&svm, &vault.state).spent, 0b111);
}

#[test]
fn revoked_leaf_kills_a_leaked_signature() {
    let (mut svm, payer) = setup();
    let vault = init_vault(&mut svm, &payer, 2);
    let dest = det_keypair(2).pubkey();
    // Leaf 5 signs a transfer the wallet cannot cover: it fails on chain,
    // the spent bit rolls back, and the signature is now public.
    let leaked = vault.transfer_sol_ix(5, EXP, &dest, 1_000 * SOL);
    assert!(send(&mut svm, &payer, &[leaked.clone()]).is_err());
    assert_eq!(read_state(&svm, &vault.state).spent, 0, "failed transaction burned nothing");
    // Later the wallet is funded: v2 had no way to stop the leaked intent.
    svm.airdrop(&vault.wallet, 2_000 * SOL).unwrap();
    // v3: revoke leaf 5 with leaf 6.
    let l = send(&mut svm, &payer, &[vault.revoke_leaves_ix(6, EXP, 1 << 5)]).unwrap();
    println!("revoke_leaves: {} CU, {} bytes", l.compute_units, l.tx_bytes);
    assert_eq!(read_state(&svm, &vault.state).spent, (1 << 5) | (1 << 6));
    assert_custom(send(&mut svm, &payer, &[leaked]), err::LEAF_ALREADY_SPENT);
    assert_eq!(svm.get_balance(&dest).unwrap_or(0), 0);
}

#[test]
fn revocation_cannot_reach_the_rotation_leaf() {
    let (mut svm, payer) = setup();
    let vault = init_vault(&mut svm, &payer, 3);
    assert_custom(send(&mut svm, &payer, &[vault.revoke_leaves_ix(0, EXP, 0)]), err::INVALID_REVOCATION);
    assert_custom(send(&mut svm, &payer, &[vault.revoke_leaves_ix(0, EXP, 1 << 63)]), err::INVALID_REVOCATION);
    assert_custom(send(&mut svm, &payer, &[vault.revoke_leaves_ix(0, EXP, u64::MAX)]), err::INVALID_REVOCATION);
    // Revoking every other leaf still leaves leaf 63 for a rotation.
    send(&mut svm, &payer, &[vault.revoke_leaves_ix(0, EXP, u64::MAX >> 1)]).unwrap();
    assert_eq!(read_state(&svm, &vault.state).spent, u64::MAX >> 1);
    let mut vault = vault;
    vault.rotate(&mut svm, &payer, 63, None).unwrap();
    assert_eq!(read_state(&svm, &vault.state).epoch, 1);
}

#[test]
fn rotation_needs_proof_of_possession_of_the_new_tree() {
    let (mut svm, payer) = setup();
    let mut vault = init_vault(&mut svm, &payer, 4);
    let dest = det_keypair(4).pubkey();
    let wallet_before = svm.get_balance(&vault.wallet).unwrap();

    // Confirm without a staged tree.
    let next = pq_wallet_tests::pq_xmss::signer::XmssKeypair::from_master_seed(
        &vault.master,
        1,
        PROGRAM_ID.as_array(),
    );
    assert_custom(send(&mut svm, &payer, &[vault.confirm_rotation_ix(&next, 0, 0)]), err::INVALID_PENDING_ROTATION);

    // A client bug stages a tree nobody can sign under (SR-11).
    let bogus = [0x42u8; pq_wallet_tests::pq_xmss::N];
    let stage = vault.stage_tree_ix(63, 0, &bogus, &next.pub_seed);
    let l = send(&mut svm, &payer, &[stage]).unwrap();
    println!("rotate_root (stage): {} CU, {} bytes", l.compute_units, l.tx_bytes);
    assert_eq!(read_state(&svm, &vault.state).epoch, 0, "staging installs nothing");
    // The real next tree cannot confirm the bogus root.
    assert_custom(send(&mut svm, &payer, &[vault.confirm_rotation_ix(&next, 0, 0)]), err::INVALID_SIGNATURE);
    // In v2 the wallet would now be frozen. In v3 the current tree still works...
    send(&mut svm, &payer, &[vault.transfer_sol_ix(1, EXP, &dest, SOL)]).unwrap();
    // ...and a spare leaf restages the right tree, overwriting the bogus one.
    let (restage, next) = vault.rotate_root_ix(62, 0);
    send(&mut svm, &payer, &[restage]).unwrap();
    // The old tree cannot confirm (wrong epoch and root).
    let by_old_tree = vault.auth_header_with(&vault.keys, TAG_CONFIRM_ROTATION, 2, 0, &[&vault.keys.root(), &vault.keys.pub_seed]);
    let mut wrong = vault.confirm_rotation_ix(&next, 2, 0);
    wrong.data = by_old_tree;
    assert_custom(send(&mut svm, &payer, &[wrong]), err::INVALID_SIGNATURE);
    // The reserved leaf of the new tree cannot confirm.
    assert_custom(send(&mut svm, &payer, &[vault.confirm_rotation_ix(&next, 63, 0)]), err::RESERVED_LEAF);
    let confirm = vault.confirm_rotation_ix(&next, 0, 0);
    let l = send(&mut svm, &payer, &[confirm.clone()]).unwrap();
    println!("confirm_rotation: {} CU, {} bytes", l.compute_units, l.tx_bytes);
    vault.keys = next;
    let st = read_state(&svm, &vault.state);
    assert_eq!((st.epoch, st.spent), (1, 1));
    assert_eq!(st.root, vault.keys.root());
    // Replaying the confirmation fails: the pending account is gone.
    assert_custom(send(&mut svm, &payer, &[confirm]), err::INVALID_PENDING_ROTATION);
    // The pending account's rent went back to the wallet.
    assert!(svm.get_account(&vault.pending).map_or(true, |a| a.lamports == 0));
    assert_eq!(svm.get_balance(&vault.wallet).unwrap(), wallet_before - SOL);
}

#[test]
fn staging_the_current_tree_or_a_zero_root_is_rejected() {
    let (mut svm, payer) = setup();
    let vault = init_vault(&mut svm, &payer, 5);
    let same = vault.stage_tree_ix(63, 0, &vault.keys.root(), &vault.keys.pub_seed);
    assert_custom(send(&mut svm, &payer, &[same]), err::INVALID_ROTATION);
    let zero = vault.stage_tree_ix(63, 0, &[0u8; pq_wallet_tests::pq_xmss::N], &vault.keys.pub_seed);
    assert_custom(send(&mut svm, &payer, &[zero]), err::INVALID_ROTATION);
}

#[test]
fn rotation_staging_needs_wallet_rent_and_survives_prefunded_pending() {
    let (mut svm, payer) = setup();
    let vault = Vault::new([6; 32]);
    send(&mut svm, &payer, &[vault.initialize_ix(&payer.pubkey())]).unwrap();
    // An empty wallet cannot fund the pending account.
    let (stage, _) = vault.rotate_root_ix(63, 0);
    assert!(send(&mut svm, &payer, &[stage.clone()]).is_err());
    assert_eq!(read_state(&svm, &vault.state).spent, 0);
    // A griefer pre-funds the pending address; staging still works.
    let min = svm.minimum_balance_for_rent_exemption(0);
    svm.airdrop(&vault.pending, min).unwrap();
    svm.airdrop(&vault.wallet, SOL).unwrap();
    send(&mut svm, &payer, &[stage]).unwrap();
    let pending = svm.get_account(&vault.pending).unwrap();
    assert_eq!((pending.owner, pending.data.len()), (PROGRAM_ID, PENDING_LEN));
}

#[test]
fn lost_guardian_escape_is_timelocked_and_cancellable() {
    let (mut svm, payer) = setup();
    let vault = init_vault(&mut svm, &payer, 7);
    let dest = det_keypair(7).pubkey();
    let guardian = det_keypair(8);
    let g = guardian.pubkey();
    send_with_signers(&mut svm, &payer, &[with_signer(vault.set_guardian_ix(0, EXP, g.as_array()), &g)], &[&guardian])
        .unwrap();
    assert_custom(send(&mut svm, &payer, &[vault.transfer_sol_ix(1, EXP, &dest, 1)]), err::GUARDIAN_SIGNATURE_MISSING);

    // The guardian is lost. PQ alone starts the escape.
    let start = slot(&svm);
    let l = send(&mut svm, &payer, &[vault.guardian_escape_ix(1, EXP, &g)]).unwrap();
    println!("guardian_escape: {} CU, {} bytes", l.compute_units, l.tx_bytes);
    assert_eq!(read_state(&svm, &vault.state).escape_after, start + ESCAPE_DELAY_SLOTS);
    // Too early: rejected before the signature is checked, no leaf burned.
    let early_exp = slot(&svm) + 1_000;
    assert_custom(send(&mut svm, &payer, &[vault.guardian_escape_ix(20, early_exp, &g)]), err::ESCAPE_NOT_READY);
    assert_eq!(read_state(&svm, &vault.state).spent, 0b11);

    // A guardian co-signed action cancels the timer (guardian still alive).
    send_with_signers(&mut svm, &payer, &[with_signer(vault.transfer_sol_ix(2, EXP, &dest, SMALL), &g)], &[&guardian])
        .unwrap();
    assert_eq!(read_state(&svm, &vault.state).escape_after, 0);

    // Start again, wait out the delay, complete.
    send(&mut svm, &payer, &[vault.guardian_escape_ix(3, EXP, &g)]).unwrap();
    svm.warp_to_slot(slot(&svm) + ESCAPE_DELAY_SLOTS);
    let exp = slot(&svm) + 1_000;
    send(&mut svm, &payer, &[vault.guardian_escape_ix(4, exp, &g)]).unwrap();
    let st = read_state(&svm, &vault.state);
    assert_eq!((st.guardian, st.escape_after), ([0u8; 32], 0));
    // PQ alone controls the wallet again.
    send(&mut svm, &payer, &[vault.transfer_sol_ix(5, exp, &dest, SMALL)]).unwrap();
}

#[test]
fn escape_requires_a_guardian_and_the_pq_signature() {
    let (mut svm, payer) = setup();
    let vault = init_vault(&mut svm, &payer, 9);
    let g = det_keypair(10).pubkey();
    assert_custom(send(&mut svm, &payer, &[vault.guardian_escape_ix(0, EXP, &g)]), err::NO_GUARDIAN);
    let guardian = det_keypair(10);
    send_with_signers(&mut svm, &payer, &[with_signer(vault.set_guardian_ix(0, EXP, g.as_array()), &g)], &[&guardian])
        .unwrap();
    // A forged PQ signature cannot start an escape.
    let mut forged = vault.guardian_escape_ix(1, EXP, &g);
    forged.data[40] ^= 1;
    assert_custom(send(&mut svm, &payer, &[forged]), err::INVALID_SIGNATURE);
    // A signature over another guardian does not apply.
    let wrong = vault.guardian_escape_ix(1, EXP, &det_keypair(11).pubkey());
    assert_custom(send(&mut svm, &payer, &[wrong]), err::INVALID_SIGNATURE);
}

#[test]
fn v2_state_is_read_and_relabeled_v3() {
    let (mut svm, payer) = setup();
    let vault = init_vault(&mut svm, &payer, 12);
    let dest = det_keypair(12).pubkey();
    // Rewrite the version byte to 2: the byte-identical v2 layout on Devnet.
    let mut acc = svm.get_account(&vault.state).unwrap();
    acc.data[1] = 2;
    svm.set_account(vault.state, acc.clone()).unwrap();
    assert_eq!(read_state(&svm, &vault.state).version, 2);
    send(&mut svm, &payer, &[vault.transfer_sol_ix(0, EXP, &dest, SOL)]).unwrap();
    assert_eq!(read_state(&svm, &vault.state).version, 3, "lazy migration on first action");

    // Protocol v1 state (incompatible tree hashing) and unknown future
    // versions are refused with a specific error, not misread.
    for v in [1u8, 4, 0xff] {
        let mut a = acc.clone();
        a.data[1] = v;
        svm.set_account(vault.state, a).unwrap();
        assert_custom(
            send(&mut svm, &payer, &[vault.transfer_sol_ix(1, EXP, &dest, 1)]),
            err::UNSUPPORTED_STATE_VERSION,
        );
    }
}

#[test]
fn key_management_transitions_emit_events() {
    let (mut svm, payer) = setup();
    let vault = init_vault(&mut svm, &payer, 13);
    let (stage, _) = vault.rotate_root_ix(63, 0);
    let (_, meta) = send_meta(&mut svm, &payer, &[stage], &[]).unwrap();
    assert!(meta.logs.iter().any(|l| l.starts_with("Program data: ")), "sol_log_data event: {:#?}", meta.logs);
    let (_, meta) = send_meta(&mut svm, &payer, &[vault.revoke_leaves_ix(0, EXP, 1 << 9)], &[]).unwrap();
    assert!(meta.logs.iter().any(|l| l.starts_with("Program data: ")));
}

#[test]
fn execute_accepts_sixteen_accounts_and_rejects_seventeen() {
    use solana_instruction::{AccountMeta, Instruction};
    let (mut svm, payer) = setup();
    let vault = init_vault(&mut svm, &payer, 14);
    // A System transfer ignores trailing accounts, so it can carry up to 16.
    let dest = det_keypair(99).pubkey();
    let mut data = 2u32.to_le_bytes().to_vec();
    data.extend_from_slice(&SMALL.to_le_bytes());
    let mut accounts: Vec<AccountMeta> = vec![AccountMeta::new(vault.wallet, true), AccountMeta::new(dest, false)];
    accounts.extend((0..14).map(|i| AccountMeta::new_readonly(det_keypair(100 + i).pubkey(), false)));
    let inner = Instruction { program_id: SYSTEM_PROGRAM, accounts: accounts.clone(), data: data.clone() };
    // 16 inner accounts exceed a legacy packet, so this runs as a v1 transaction.
    let (l, _) = send_v1(&mut svm, &payer, &[vault.execute_ix(0, EXP, &inner)], &[]).unwrap();
    println!("execute with 16 accounts (v1): {} CU, {} bytes", l.compute_units, l.tx_bytes);
    assert_eq!(svm.get_balance(&dest).unwrap(), SMALL);
    accounts.push(AccountMeta::new_readonly(det_keypair(200).pubkey(), false));
    let inner = Instruction { program_id: SYSTEM_PROGRAM, accounts, data };
    assert_custom_v1(send_v1(&mut svm, &payer, &[vault.execute_ix(1, EXP, &inner)], &[]), err::TOO_MANY_ACCOUNTS);
}

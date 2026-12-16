//! Regression tests for every protocol v3 change (v0.4.0): mandatory and
//! bounded expiry (SR-10), on-chain leaf revocation (gap 9), two-phase
//! rotation with proof of possession (SR-11), the timelocked guardian escape
//! (gap 10), version dispatch for v2 state (SR-26) and key-management events
//! (SR-47); and for the protocol v4 changes (v0.5.0): a leaf-63 stage keeps
//! expiry 0 but can no longer replace a pending rotation, a stage on any other
//! leaf needs an expiry, the guardian escape is opt-in with a per-wallet delay
//! counted in cluster seconds, and a v3 escape timer does not survive the
//! upgrade.
//! Each test fails if its fix is reverted.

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
    // Revocation (and confirmation) may still use expiry 0.
    send(&mut svm, &payer, &[vault.revoke_leaves_ix(1, 0, 1 << 2)]).unwrap();
    assert_eq!(read_state(&svm, &vault.state).spent, 0b111);
    // Protocol v4: a stage on a spare leaf needs an expiry; leaf 63 does not.
    let (stage, _) = vault.rotate_root_ix(62, 0);
    assert_custom(send(&mut svm, &payer, &[stage]), err::EXPIRY_REQUIRED);
    let (stage, _) = vault.rotate_root_ix(63, 0);
    send(&mut svm, &payer, &[stage]).unwrap();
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
    let stage = vault.stage_tree_ix(63, EXP, &bogus, &next.pub_seed);
    let l = send(&mut svm, &payer, &[stage]).unwrap();
    println!("rotate_root (stage): {} CU, {} bytes", l.compute_units, l.tx_bytes);
    assert_eq!(read_state(&svm, &vault.state).epoch, 0, "staging installs nothing");
    // The real next tree cannot confirm the bogus root.
    assert_custom(send(&mut svm, &payer, &[vault.confirm_rotation_ix(&next, 0, 0)]), err::INVALID_SIGNATURE);
    // In v2 the wallet would now be frozen. In v3 the current tree still works...
    send(&mut svm, &payer, &[vault.transfer_sol_ix(1, EXP, &dest, SOL)]).unwrap();
    // ...and a spare leaf restages the right tree, overwriting the bogus one.
    let (restage, next) = vault.rotate_root_ix(62, EXP);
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
    let same = vault.stage_tree_ix(63, EXP, &vault.keys.root(), &vault.keys.pub_seed);
    assert_custom(send(&mut svm, &payer, &[same]), err::INVALID_ROTATION);
    let zero = vault.stage_tree_ix(63, EXP, &[0u8; pq_wallet_tests::pq_xmss::N], &vault.keys.pub_seed);
    assert_custom(send(&mut svm, &payer, &[zero]), err::INVALID_ROTATION);
}

#[test]
fn rotation_staging_needs_wallet_rent_and_survives_prefunded_pending() {
    let (mut svm, payer) = setup();
    let vault = Vault::new([6; 32]);
    send(&mut svm, &payer, &[vault.initialize_ix(&payer.pubkey())]).unwrap();
    // An empty wallet cannot fund the pending account.
    let (stage, _) = vault.rotate_root_ix(63, EXP);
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

/// Hybrid wallet with `guardian` set (leaf 0) and, if `delay` is nonzero,
/// opted into the escape with that delay (leaf 1, co-signed by the guardian).
fn hybrid(svm: &mut litesvm::LiteSVM, payer: &Keypair, seed: u8, guardian: &Keypair, delay: u64) -> Vault {
    let vault = init_vault(svm, payer, seed);
    let g = guardian.pubkey();
    send_with_signers(svm, payer, &[with_signer(vault.set_guardian_ix(0, EXP, g.as_array()), &g)], &[guardian]).unwrap();
    if delay != 0 {
        let ix = with_signer(vault.set_escape_delay_ix(1, EXP, delay), &g);
        send_with_signers(svm, payer, &[ix], &[guardian]).unwrap();
    }
    vault
}

#[test]
fn lost_guardian_escape_is_timelocked_and_cancellable() {
    let (mut svm, payer) = setup();
    let guardian = det_keypair(8);
    let g = guardian.pubkey();
    let delay = 3 * MIN_ESCAPE_DELAY_SECS;
    let vault = hybrid(&mut svm, &payer, 7, &guardian, delay);
    let dest = det_keypair(7).pubkey();
    assert_custom(send(&mut svm, &payer, &[vault.transfer_sol_ix(2, EXP, &dest, 1)]), err::GUARDIAN_SIGNATURE_MISSING);

    // The guardian is lost. PQ alone starts the escape: ready `delay` seconds
    // later on the cluster clock.
    let start = unix_time(&svm);
    let l = send(&mut svm, &payer, &[vault.guardian_escape_ix(2, EXP, &g)]).unwrap();
    println!("guardian_escape: {} CU, {} bytes", l.compute_units, l.tx_bytes);
    assert_eq!(read_state(&svm, &vault.state).escape_after, start as u64 + delay);
    // Slots alone do not complete it (v3 counted slots; v4 counts seconds).
    svm.warp_to_slot(slot(&svm) + 1_512_000);
    let e = exp_in(&svm, 1_000);
    assert_custom(send(&mut svm, &payer, &[vault.guardian_escape_ix(20, e, &g)]), err::ESCAPE_NOT_READY);
    // One second early: rejected before the signature is checked, no leaf burned.
    set_unix_time(&mut svm, start + delay as i64 - 1);
    let e = exp_in(&svm, 1_000);
    assert_custom(send(&mut svm, &payer, &[vault.guardian_escape_ix(20, e, &g)]), err::ESCAPE_NOT_READY);
    assert_eq!(read_state(&svm, &vault.state).spent, 0b111);

    // A guardian co-signed action cancels the timer (guardian still alive).
    let exp = exp_in(&svm, 1_000);
    send_with_signers(&mut svm, &payer, &[with_signer(vault.transfer_sol_ix(3, exp, &dest, SMALL), &g)], &[&guardian])
        .unwrap();
    assert_eq!(read_state(&svm, &vault.state).escape_after, 0);

    // Start again, wait out the delay, complete.
    send(&mut svm, &payer, &[vault.guardian_escape_ix(4, exp, &g)]).unwrap();
    let t = unix_time(&svm) + delay as i64;
    set_unix_time(&mut svm, t);
    send(&mut svm, &payer, &[vault.guardian_escape_ix(5, exp, &g)]).unwrap();
    let st = read_state(&svm, &vault.state);
    assert_eq!((st.guardian, st.escape_after), ([0u8; 32], 0));
    // PQ alone controls the wallet again.
    send(&mut svm, &payer, &[vault.transfer_sol_ix(6, exp, &dest, SMALL)]).unwrap();
}

#[test]
fn escape_is_off_unless_owner_and_guardian_opt_in() {
    let (mut svm, payer) = setup();
    let guardian = det_keypair(30);
    let g = guardian.pubkey();
    let vault = hybrid(&mut svm, &payer, 30, &guardian, 0);
    // v3 let the PQ key alone start an escape on every hybrid wallet. v4: off.
    assert_custom(send(&mut svm, &payer, &[vault.guardian_escape_ix(1, EXP, &g)]), err::ESCAPE_DISABLED);
    assert_eq!(read_state(&svm, &vault.state).spent, 0b1, "a refused escape burns no leaf");
    // The PQ key alone cannot opt in: the guardian must co-sign.
    assert_custom(
        send(&mut svm, &payer, &[vault.set_escape_delay_ix(1, EXP, MIN_ESCAPE_DELAY_SECS)]),
        err::GUARDIAN_SIGNATURE_MISSING,
    );
    // Delays outside [1 day, 365 days] are refused.
    for bad in [1, MIN_ESCAPE_DELAY_SECS - 1, MAX_ESCAPE_DELAY_SECS + 1] {
        let ix = with_signer(vault.set_escape_delay_ix(1, EXP, bad), &g);
        assert_custom(send_with_signers(&mut svm, &payer, &[ix], &[&guardian]), err::INVALID_ESCAPE_DELAY);
    }
    // Opt in; the policy account is paid by the wallet and records the guardian.
    let wallet_before = svm.get_balance(&vault.wallet).unwrap();
    let ix = with_signer(vault.set_escape_delay_ix(1, EXP, MIN_ESCAPE_DELAY_SECS), &g);
    let l = send_with_signers(&mut svm, &payer, &[ix], &[&guardian]).unwrap();
    println!("set_escape_delay: {} CU, {} bytes", l.compute_units, l.tx_bytes);
    let policy = svm.get_account(&vault.escape).unwrap();
    assert_eq!((policy.owner, policy.data.len()), (PROGRAM_ID, ESCAPE_POLICY_LEN));
    assert_eq!(u64::from_le_bytes(policy.data[8..16].try_into().unwrap()), MIN_ESCAPE_DELAY_SECS);
    assert_eq!(&policy.data[16..48], g.as_array());
    assert_eq!(svm.get_balance(&vault.wallet).unwrap(), wallet_before - policy.lamports);
    send(&mut svm, &payer, &[vault.guardian_escape_ix(2, EXP, &g)]).unwrap();
    // Turning it off (owner + guardian) cancels the timer and refunds the rent.
    let ix = with_signer(vault.set_escape_delay_ix(3, EXP, 0), &g);
    send_with_signers(&mut svm, &payer, &[ix], &[&guardian]).unwrap();
    assert!(svm.get_account(&vault.escape).map_or(true, |a| a.lamports == 0));
    assert_eq!(svm.get_balance(&vault.wallet).unwrap(), wallet_before);
    assert_eq!(read_state(&svm, &vault.state).escape_after, 0);
    set_unix_time(&mut svm, BASE_UNIX + 2 * MIN_ESCAPE_DELAY_SECS as i64);
    assert_custom(send(&mut svm, &payer, &[vault.guardian_escape_ix(4, EXP, &g)]), err::ESCAPE_DISABLED);
}

#[test]
fn escape_opt_in_is_bound_to_the_guardian_it_was_made_with() {
    let (mut svm, payer) = setup();
    let old = det_keypair(31);
    let new = det_keypair(32);
    let vault = hybrid(&mut svm, &payer, 31, &old, MIN_ESCAPE_DELAY_SECS);
    // Owner and old guardian move to a new guardian.
    let ix = with_signer(with_signer(vault.set_guardian_ix(2, EXP, new.pubkey().as_array()), &old.pubkey()), &new.pubkey());
    send_with_signers(&mut svm, &payer, &[ix], &[&old, &new]).unwrap();
    // The new guardian never opted in: the old policy does not apply to it.
    assert_custom(send(&mut svm, &payer, &[vault.guardian_escape_ix(3, EXP, &new.pubkey())]), err::ESCAPE_DISABLED);
    // Another wallet's policy account is refused, not ignored.
    let other = hybrid(&mut svm, &payer, 33, &new, MIN_ESCAPE_DELAY_SECS);
    let mut ix = vault.guardian_escape_ix(3, EXP, &new.pubkey());
    ix.accounts[1].pubkey = other.escape;
    assert_custom(send(&mut svm, &payer, &[ix]), err::INVALID_ESCAPE_POLICY);
    // Once the new guardian opts in, the escape works for it.
    let ix = with_signer(vault.set_escape_delay_ix(3, EXP, MIN_ESCAPE_DELAY_SECS), &new.pubkey());
    send_with_signers(&mut svm, &payer, &[ix], &[&new]).unwrap();
    send(&mut svm, &payer, &[vault.guardian_escape_ix(4, EXP, &new.pubkey())]).unwrap();
}

#[test]
fn a_v3_escape_timer_does_not_survive_the_upgrade() {
    let (mut svm, payer) = setup();
    let guardian = det_keypair(34);
    let g = guardian.pubkey();
    let vault = hybrid(&mut svm, &payer, 34, &guardian, MIN_ESCAPE_DELAY_SECS);
    // A v3 program left a running timer measured in slots (here: long past,
    // which as a unix timestamp would mean "ready").
    let mut acc = svm.get_account(&vault.state).unwrap();
    acc.data[1] = 3;
    acc.data[120..128].copy_from_slice(&BASE_SLOT.to_le_bytes());
    svm.set_account(vault.state, acc).unwrap();
    // v4 ignores it: the call starts a fresh timer instead of completing.
    send(&mut svm, &payer, &[vault.guardian_escape_ix(2, EXP, &g)]).unwrap();
    let st = read_state(&svm, &vault.state);
    assert_eq!(st.guardian, *g.as_array(), "the guardian was not removed");
    assert_eq!((st.version, st.escape_after), (STATE_VERSION, BASE_UNIX as u64 + MIN_ESCAPE_DELAY_SECS));
}

#[test]
fn escape_requires_a_guardian_and_the_pq_signature() {
    let (mut svm, payer) = setup();
    let vault = init_vault(&mut svm, &payer, 9);
    let g = det_keypair(10).pubkey();
    assert_custom(send(&mut svm, &payer, &[vault.guardian_escape_ix(0, EXP, &g)]), err::NO_GUARDIAN);
    assert_custom(send(&mut svm, &payer, &[vault.set_escape_delay_ix(0, EXP, MIN_ESCAPE_DELAY_SECS)]), err::NO_GUARDIAN);
    let guardian = det_keypair(10);
    send_with_signers(&mut svm, &payer, &[with_signer(vault.set_guardian_ix(0, EXP, g.as_array()), &g)], &[&guardian])
        .unwrap();
    let ix = with_signer(vault.set_escape_delay_ix(2, EXP, MIN_ESCAPE_DELAY_SECS), &g);
    send_with_signers(&mut svm, &payer, &[ix], &[&guardian]).unwrap();
    // A forged PQ signature cannot start an escape.
    let mut forged = vault.guardian_escape_ix(1, EXP, &g);
    forged.data[40] ^= 1;
    assert_custom(send(&mut svm, &payer, &[forged]), err::INVALID_SIGNATURE);
    // A signature over another guardian does not apply.
    let wrong = vault.guardian_escape_ix(1, EXP, &det_keypair(11).pubkey());
    assert_custom(send(&mut svm, &payer, &[wrong]), err::INVALID_SIGNATURE);
}

#[test]
fn v2_state_is_read_and_relabeled_v4() {
    let (mut svm, payer) = setup();
    let vault = init_vault(&mut svm, &payer, 12);
    let dest = det_keypair(12).pubkey();
    // Rewrite the version byte to 2: the byte-identical v2 layout on Devnet.
    let mut acc = svm.get_account(&vault.state).unwrap();
    acc.data[1] = 2;
    svm.set_account(vault.state, acc.clone()).unwrap();
    assert_eq!(read_state(&svm, &vault.state).version, 2);
    send(&mut svm, &payer, &[vault.transfer_sol_ix(0, EXP, &dest, SOL)]).unwrap();
    assert_eq!(read_state(&svm, &vault.state).version, STATE_VERSION, "lazy migration on first action");

    // Protocol v1 state (incompatible tree hashing) and unknown future
    // versions are refused with a specific error, not misread.
    for v in [1u8, 5, 0xff] {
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
    let (stage, _) = vault.rotate_root_ix(63, EXP);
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

/// Item 8 of the second review: what a third party can do with a rotation
/// signature that was published but never landed.
///
/// Protocol v3: the last stage to land replaced the pending one, and a stage
/// on leaf 63 (which cannot be revoked) had no expiry, so a leaked leaf-63
/// stage could replace the owner's staged rotation at any time in the epoch.
/// Protocol v4: a leaf-63 stage keeps expiry 0 (identical bytes on every
/// device) but never replaces a pending rotation unless 63 is the last leaf;
/// a stage on any other leaf needs an expiry and can be revoked. Staging
/// never installs anything: only a confirmation signed by the staged tree
/// does, and a published confirmation completes only the rotation it signs.
#[test]
fn a_leaked_leaf_63_stage_cannot_replace_a_pending_rotation() {
    let (mut svm, payer) = setup();
    let mut vault = init_vault(&mut svm, &payer, 40);
    let next = pq_wallet_tests::pq_xmss::signer::XmssKeypair::from_master_seed(&vault.master, 1, PROGRAM_ID.as_array());
    // A buggy client signs a leaf-63 stage of a wrong tree; it never lands,
    // but its bytes are public and carry no expiry.
    let bogus = [0x42u8; pq_wallet_tests::pq_xmss::N];
    let leaked = vault.stage_tree_ix(63, 0, &bogus, &next.pub_seed);
    // The owner stages the right tree from a spare leaf.
    let (good, next) = vault.rotate_root_ix(62, EXP);
    send(&mut svm, &payer, &[good.clone()]).unwrap();
    // v3 let anyone replace it with the leaked stage; v4 refuses.
    assert_custom(send(&mut svm, &payer, &[leaked.clone()]), err::ROTATION_ALREADY_PENDING);
    let confirm = vault.confirm_rotation_ix(&next, 0, 0);
    send(&mut svm, &payer, &[confirm.clone()]).unwrap();
    vault.keys = next;
    assert_eq!(read_state(&svm, &vault.state).epoch, 1);
    // After the rotation every stage and confirmation of epoch 0 is dead.
    assert_custom(send(&mut svm, &payer, &[leaked]), err::INVALID_SIGNATURE);
    assert_custom(send(&mut svm, &payer, &[confirm]), err::INVALID_PENDING_ROTATION);
    assert_custom(send(&mut svm, &payer, &[good]), err::INVALID_SIGNATURE);
}

/// Item 8: what remains. With nothing staged, a leaked leaf-63 stage can still
/// stage the tree it names (once: it burns leaf 63). If that tree is wrong,
/// the owner's confirmation fails and the owner restages from a spare leaf; a
/// leaked spare-leaf stage replaces a pending rotation only until its expiry.
#[test]
fn what_a_leaked_stage_can_still_do_is_bounded() {
    let (mut svm, payer) = setup();
    let mut vault = init_vault(&mut svm, &payer, 41);
    let next = pq_wallet_tests::pq_xmss::signer::XmssKeypair::from_master_seed(&vault.master, 1, PROGRAM_ID.as_array());
    let bogus = [0x42u8; pq_wallet_tests::pq_xmss::N];
    // Nothing staged: the leaked leaf-63 stage lands and stages its tree.
    send(&mut svm, &payer, &[vault.stage_tree_ix(63, 0, &bogus, &next.pub_seed)]).unwrap();
    assert_custom(send(&mut svm, &payer, &[vault.confirm_rotation_ix(&next, 0, 0)]), err::INVALID_SIGNATURE);
    assert_eq!(read_state(&svm, &vault.state).epoch, 0, "nothing was installed");
    // A leaked spare-leaf stage (leaf 60) is landable only until its expiry.
    let leaked = vault.stage_tree_ix(60, exp_in(&svm, 150), &bogus, &next.pub_seed);
    // The owner restages the right tree from a spare leaf (replaces the bogus one).
    let (again, next) = vault.rotate_root_ix(62, EXP);
    send(&mut svm, &payer, &[again]).unwrap();
    svm.warp_to_slot(slot(&svm) + 151);
    assert_custom(send(&mut svm, &payer, &[leaked]), err::SIGNATURE_EXPIRED);
    send(&mut svm, &payer, &[vault.confirm_rotation_ix(&next, 0, 0)]).unwrap();
    vault.keys = next;
    assert_eq!(read_state(&svm, &vault.state).epoch, 1);
}

/// Invariant I3 under I7: when every other leaf is spent, leaf 63 may replace
/// a wrong pending rotation, so a tree is never left without a successor.
#[test]
fn leaf_63_replaces_a_wrong_pending_rotation_when_it_is_the_last_leaf() {
    let (mut svm, payer) = setup();
    let mut vault = init_vault(&mut svm, &payer, 42);
    let next = pq_wallet_tests::pq_xmss::signer::XmssKeypair::from_master_seed(&vault.master, 1, PROGRAM_ID.as_array());
    let bogus = [0x42u8; pq_wallet_tests::pq_xmss::N];
    send(&mut svm, &payer, &[vault.stage_tree_ix(62, EXP, &bogus, &next.pub_seed)]).unwrap();
    // Burn leaves 0..=61 (62 is spent by the stage).
    send(&mut svm, &payer, &[vault.revoke_leaves_ix(0, EXP, (1u64 << 62) - 1)]).unwrap();
    assert_eq!(read_state(&svm, &vault.state).spent, u64::MAX >> 1);
    let (stage, next) = vault.rotate_root_ix(63, 0);
    send(&mut svm, &payer, &[stage]).unwrap();
    send(&mut svm, &payer, &[vault.confirm_rotation_ix(&next, 0, 0)]).unwrap();
    vault.keys = next;
    assert_eq!(read_state(&svm, &vault.state).epoch, 1);
}

/// Item 8: a stage on any leaf but 63 without an expiry is refused (v3
/// accepted it, and it stayed landable for the whole epoch).
#[test]
fn a_spare_leaf_stage_without_expiry_is_refused() {
    let (mut svm, payer) = setup();
    let vault = init_vault(&mut svm, &payer, 43);
    for leaf in [62u32, 61, 0] {
        let (stage, _) = vault.rotate_root_ix(leaf, 0);
        assert_custom(send(&mut svm, &payer, &[stage]), err::EXPIRY_REQUIRED);
    }
    assert_eq!(read_state(&svm, &vault.state).spent, 0);
}

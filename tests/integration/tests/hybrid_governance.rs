//! Hybrid (Ed25519 guardian + XMSS) authorization, post-quantum program
//! upgrade-authority governance through loader-v3, and on-chain domain
//! separation of the v2 tweakable hash.

use pq_wallet_tests::{loader_v3, *};
use pq_xmss::{signer::XmssKeypair, vault_id};
use solana_address::Address;
use solana_instruction::{AccountMeta, Instruction};
use solana_keypair::Keypair;
use solana_signer::Signer;

const SOL: u64 = 1_000_000_000;

fn init_vault(svm: &mut litesvm::LiteSVM, payer: &Keypair, seed: u8) -> Vault {
    let vault = Vault::new([seed; 32]);
    send(svm, payer, &[vault.initialize_ix(&payer.pubkey())]).unwrap();
    svm.airdrop(&vault.wallet, 10 * SOL).unwrap();
    vault
}

fn funded(svm: &mut litesvm::LiteSVM) -> Keypair {
    let k = Keypair::new();
    svm.airdrop(&k.pubkey(), 10 * SOL).unwrap();
    k
}

#[test]
fn hybrid_mode_requires_both_signature_families() {
    let (mut svm, payer) = setup();
    let vault = init_vault(&mut svm, &payer, 101);
    let guardian = Keypair::new();
    let g = guardian.pubkey();
    let dest = Keypair::new().pubkey();
    svm.airdrop(&dest, SOL).unwrap();

    // Enabling needs the PQ signature and the new guardian's own signature.
    let enable = vault.set_guardian_ix(0, EXP, g.as_array());
    assert_custom(send(&mut svm, &payer, &[enable.clone()]), err::GUARDIAN_SIGNATURE_MISSING);
    let landed = send_with_signers(&mut svm, &payer, &[with_signer(enable, &g)], &[&guardian]).unwrap();
    println!("set_guardian: {} CU, {} bytes", landed.compute_units, landed.tx_bytes);
    assert_eq!(read_state(&svm, &vault.state).guardian, *g.as_array());

    // PQ signature alone is no longer enough.
    assert_custom(
        send(&mut svm, &payer, &[vault.transfer_sol_ix(1, EXP, &dest, SOL)]),
        err::GUARDIAN_SIGNATURE_MISSING,
    );
    // Guardian signature with a forged PQ signature is not enough either.
    let mut forged = with_signer(vault.transfer_sol_ix(1, EXP, &dest, SOL), &g);
    forged.data[200] ^= 1;
    assert_custom(send_with_signers(&mut svm, &payer, &[forged], &[&guardian]), err::INVALID_SIGNATURE);
    // A guardian listed but not signing does not count.
    let mut unsigned = vault.transfer_sol_ix(1, EXP, &dest, SOL);
    unsigned.accounts.push(AccountMeta::new_readonly(g, false));
    assert_custom(send(&mut svm, &payer, &[unsigned]), err::GUARDIAN_SIGNATURE_MISSING);
    // No leaf was burned by any rejected attempt.
    assert_eq!(read_state(&svm, &vault.state).spent, 0b1);

    // Both together: accepted. Guardian as a separate signer (+32 B key, +64 B sig).
    let l = send_with_signers(&mut svm, &payer, &[with_signer(vault.transfer_sol_ix(1, EXP, &dest, SOL), &g)], &[&guardian])
        .unwrap();
    println!("hybrid transfer_sol (guardian != fee payer): {} CU, {} bytes", l.compute_units, l.tx_bytes);
    assert!(l.tx_bytes <= 1232);

    // Every PQ instruction is covered, including rotation.
    let (rot, next) = vault.rotate_root_ix(63, EXP);
    assert_custom(send(&mut svm, &payer, &[rot]), err::GUARDIAN_SIGNATURE_MISSING);
    let confirm = vault.confirm_rotation_ix(&next, 0, 0);
    assert_custom(send(&mut svm, &payer, &[confirm]), err::INVALID_PENDING_ROTATION);

    // Disabling needs the current guardian too.
    let disable = vault.set_guardian_ix(2, EXP, &[0u8; 32]);
    assert_custom(send(&mut svm, &payer, &[disable.clone()]), err::GUARDIAN_SIGNATURE_MISSING);
    send_with_signers(&mut svm, &payer, &[with_signer(disable, &g)], &[&guardian]).unwrap();
    assert_eq!(read_state(&svm, &vault.state).guardian, [0u8; 32]);
    send(&mut svm, &payer, &[vault.transfer_sol_ix(3, EXP, &dest, SOL)]).unwrap();
    assert_eq!(svm.get_balance(&dest).unwrap(), 3 * SOL);
}

/// The cheapest hybrid configuration: the institution's Ed25519 key is both
/// fee payer and guardian, so co-signing costs one account-index byte.
#[test]
fn guardian_as_fee_payer_costs_one_byte() {
    let (mut svm, payer) = setup();
    let vault = init_vault(&mut svm, &payer, 102);
    let dest = Keypair::new().pubkey();
    svm.airdrop(&dest, SOL).unwrap();
    let plain = send(&mut svm, &payer, &[vault.transfer_sol_ix(0, EXP, &dest, 1)]).unwrap();
    send(&mut svm, &payer, &[with_signer(vault.set_guardian_ix(1, EXP, payer.pubkey().as_array()), &payer.pubkey())]).unwrap();
    let hybrid = send(&mut svm, &payer, &[with_signer(vault.transfer_sol_ix(2, EXP, &dest, 1), &payer.pubkey())]).unwrap();
    println!(
        "transfer_sol: PQ-only {} B / {} CU, hybrid (guardian = fee payer) {} B / {} CU",
        plain.tx_bytes, plain.compute_units, hybrid.tx_bytes, hybrid.compute_units
    );
    assert_eq!(hybrid.tx_bytes, plain.tx_bytes + 1);
}

#[test]
fn guardian_cannot_be_an_account_that_never_signs() {
    let (mut svm, payer) = setup();
    let vault = init_vault(&mut svm, &payer, 103);
    for (leaf, bad) in [(0u32, vault.wallet), (1, vault.state), (2, PROGRAM_ID)] {
        let ix = with_signer(vault.set_guardian_ix(leaf, EXP, bad.as_array()), &bad);
        // The runtime would refuse an outer signature for a PDA; the program
        // must refuse even if the account is only listed.
        let mut ix = ix;
        ix.accounts.last_mut().unwrap().is_signer = false;
        assert_custom(send(&mut svm, &payer, &[ix]), err::INVALID_GUARDIAN);
    }
    assert_eq!(read_state(&svm, &vault.state).guardian, [0u8; 32]);
}

/// The v2 tweak seed binds every hash to the program id: a tree generated
/// for another deployment (same master seed, same root bytes on chain) can
/// never authorize anything here.
#[test]
fn trees_are_bound_to_the_program_deployment() {
    let (mut svm, payer) = setup();
    let master = [104u8; 32];
    let foreign = XmssKeypair::from_master_seed(&master, 0, &[0x11; 32]);
    let id = vault_id(&foreign.root(), &foreign.pub_seed);
    let vault = Vault { master, keys: foreign, vault_id: id, state: state_pda(&id), wallet: wallet_pda(&id), pending: pending_pda(&id), escape: escape_pda(&id), program_id: PROGRAM_ID };
    send(&mut svm, &payer, &[vault.initialize_ix(&payer.pubkey())]).unwrap();
    svm.airdrop(&vault.wallet, SOL).unwrap();
    let dest = Keypair::new().pubkey();
    assert_custom(
        send(&mut svm, &payer, &[vault.transfer_sol_ix(0, EXP, &dest, 1_000_000)]),
        err::INVALID_SIGNATURE,
    );
}

/// A PQ wallet as `BPFLoaderUpgradeable` upgrade authority: the program can
/// only be upgraded, or have its authority moved, by a Merkle-Winternitz
/// signature, and the former Ed25519 authority is powerless.
#[test]
fn pq_wallet_governs_a_program_upgrade_authority() {
    let (mut svm, payer) = setup();
    let vault = init_vault(&mut svm, &payer, 105);
    let deployer = funded(&mut svm);
    let program = Keypair::new();
    let programdata = loader_v3::deploy(&mut svm, &payer, &program, &deployer, &loader_v3::governed_so("v1"));

    let call = Instruction { program_id: program.pubkey(), accounts: vec![], data: vec![] };
    let (_, meta) = send_meta(&mut svm, &payer, &[call.clone()], &[]).unwrap();
    assert!(meta.logs.iter().any(|l| l.contains("governed-demo v1")), "{:#?}", meta.logs);

    // 1. Hand the upgrade authority from the Ed25519 deployer to the PQ wallet.
    let handoff = loader_v3::set_authority_ix(&programdata, &deployer.pubkey(), Some(&vault.wallet));
    send_with_signers(&mut svm, &payer, &[handoff], &[&deployer]).unwrap();
    assert_eq!(loader_v3::programdata_authority(&svm, &programdata), Some(vault.wallet));

    // 2. Stage v2 in a buffer whose authority is also the PQ wallet.
    let buffer = loader_v3::write_buffer(&mut svm, &payer, &deployer, &loader_v3::governed_so("v2"));
    let to_pq = loader_v3::set_authority_ix(&buffer, &deployer.pubkey(), Some(&vault.wallet));
    send_with_signers(&mut svm, &payer, &[to_pq], &[&deployer]).unwrap();
    assert_eq!(loader_v3::buffer_authority(&svm, &buffer), Some(vault.wallet));

    // 3. The old Ed25519 key can no longer upgrade.
    let rogue = loader_v3::upgrade_ix(&program.pubkey(), &buffer, &deployer.pubkey(), &deployer.pubkey());
    assert!(send_with_signers(&mut svm, &payer, &[rogue], &[&deployer]).is_err());

    // 4. A relayer cannot redirect the spill (buffer rent refund) of a signed upgrade.
    let upgrade = loader_v3::upgrade_ix(&program.pubkey(), &buffer, &payer.pubkey(), &vault.wallet);
    let mut tampered = vault.execute_ix(0, EXP, &upgrade);
    tampered.accounts[3 + 3].pubkey = deployer.pubkey();
    assert_custom(send(&mut svm, &payer, &[tampered]), err::INVALID_SIGNATURE);

    // 5. PQ-signed upgrade, wrapped by Execute, fits in one packet.
    let ix = vault.execute_ix(1, EXP, &upgrade);
    let landed = send(&mut svm, &payer, &[ix]).unwrap();
    println!("execute(loader-v3 Upgrade): {} CU, {} bytes", landed.compute_units, landed.tx_bytes);
    assert!(landed.tx_bytes <= 1232);
    let slot = svm.get_sysvar::<solana_clock::Clock>().slot;
    svm.warp_to_slot(slot + 1);
    let (_, meta) = send_meta(&mut svm, &payer, &[call], &[]).unwrap();
    assert!(meta.logs.iter().any(|l| l.contains("governed-demo v2")), "{:#?}", meta.logs);

    // 6. PQ-signed authority transfer to a second PQ wallet (PQ -> PQ handoff).
    let successor = init_vault(&mut svm, &payer, 106);
    let set = loader_v3::set_authority_ix(&programdata, &vault.wallet, Some(&successor.wallet));
    let landed = send(&mut svm, &payer, &[vault.execute_ix(2, EXP, &set)]).unwrap();
    println!("execute(loader-v3 SetAuthority): {} CU, {} bytes", landed.compute_units, landed.tx_bytes);
    assert_eq!(loader_v3::programdata_authority(&svm, &programdata), Some(successor.wallet));

    // 7. The previous PQ wallet has no authority left.
    let back = loader_v3::set_authority_ix(&programdata, &vault.wallet, Some(&vault.wallet));
    assert!(send(&mut svm, &payer, &[vault.execute_ix(3, EXP, &back)]).is_err());
}

/// Governance with hybrid mode on: the upgrade needs the PQ signature and
/// the guardian, and still fits in one packet when the guardian pays fees.
#[test]
fn hybrid_upgrade_fits_when_guardian_pays_fees() {
    let (mut svm, payer) = setup();
    let vault = init_vault(&mut svm, &payer, 107);
    let deployer = funded(&mut svm);
    let program = Keypair::new();
    let programdata = loader_v3::deploy(&mut svm, &payer, &program, &deployer, &loader_v3::governed_so("v1"));
    send_with_signers(
        &mut svm,
        &payer,
        &[loader_v3::set_authority_ix(&programdata, &deployer.pubkey(), Some(&vault.wallet))],
        &[&deployer],
    )
    .unwrap();
    let buffer = loader_v3::write_buffer(&mut svm, &payer, &deployer, &loader_v3::governed_so("v2"));
    send_with_signers(
        &mut svm,
        &payer,
        &[loader_v3::set_authority_ix(&buffer, &deployer.pubkey(), Some(&vault.wallet))],
        &[&deployer],
    )
    .unwrap();
    let g: Address = payer.pubkey();
    send(&mut svm, &payer, &[with_signer(vault.set_guardian_ix(0, EXP, g.as_array()), &g)]).unwrap();

    // Spill to a non-signing treasury: if the guardian's key appeared in the
    // account list anyway (e.g. as spill), its transaction signature would
    // count, which is the intended semantics.
    let treasury = Keypair::new().pubkey();
    let upgrade = loader_v3::upgrade_ix(&program.pubkey(), &buffer, &treasury, &vault.wallet);
    assert_custom(send(&mut svm, &payer, &[vault.execute_ix(1, EXP, &upgrade)]), err::GUARDIAN_SIGNATURE_MISSING);
    let landed = send(&mut svm, &payer, &[with_signer(vault.execute_ix(1, EXP, &upgrade), &g)]).unwrap();
    println!("hybrid execute(loader-v3 Upgrade): {} CU, {} bytes", landed.compute_units, landed.tx_bytes);
    assert!(landed.tx_bytes <= 1232);
}

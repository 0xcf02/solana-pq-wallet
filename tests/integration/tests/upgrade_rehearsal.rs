//! Mandatory upgrade rehearsal (second review, item 13).
//!
//! The program governs itself: its upgrade authority is a PQ + Guardian wallet
//! of the program. An upgrade to a build whose `Execute` (or any part of the
//! authorization path) is broken would lose that authority for good and leave
//! the program, and every wallet, frozen at the broken build. Before any
//! upgrade is proposed, this test therefore replays it on a copy:
//!
//! 1. deploy the ELF that Devnet serves today (`target/fixtures/live`, fetched
//!    by `node scripts/fetch-live-elf.mjs` and checked against
//!    `docs/deployment.json`) with the live ProgramData capacity;
//! 2. hand its upgrade authority to a PQ + Guardian wallet of the copy;
//! 3. extend the ProgramData (permissionless) if the candidate is larger;
//! 4. upgrade the copy to the candidate with a PQ + guardian `Execute` signed
//!    under the live code;
//! 5. the candidate upgrades itself again, signed under the candidate's code
//!    (the step that proves the authority survives the upgrade);
//! 6. the candidate still authorizes PQ actions for the governance wallet and
//!    a new wallet, and can hand the authority back (emergency path).
//!
//! It writes `docs/assurance/upgrade-rehearsal.json`; the Devnet `upgrade`
//! command refuses a candidate hash without a matching rehearsal record.
#![cfg(not(feature = "n24"))]

use pq_wallet_tests::{loader_v3, *};
use solana_address::Address;
use solana_instruction::{AccountMeta, Instruction};
use solana_keypair::Keypair;
use solana_signer::Signer;
use std::path::PathBuf;

const SOL: u64 = 1_000_000_000;
/// Smallest ExtendProgram the loader accepts (measured: "ExtendProgram requires a minimum of
/// 10240 additional bytes or to extend to maximum size").
const MIN_EXTEND_BYTES: u32 = 10_240;

fn live_fixture() -> (Vec<u8>, usize) {
    let dir = std::env::var("PQ_WALLET_LIVE_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/fixtures/live"));
    let elf = std::fs::read(dir.join("pq_wallet.so"))
        .expect("live ELF missing: run `node scripts/fetch-live-elf.mjs` (the rehearsal is mandatory)");
    let fetch: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(dir.join("fetch.json")).unwrap()).unwrap();
    (elf, fetch["programDataBytes"].as_u64().unwrap() as usize)
}

fn sha(b: &[u8]) -> String {
    pq_wallet_tests::pq_xmss::sha256v(&[b]).iter().map(|x| format!("{x:02x}")).collect()
}

fn programdata_elf_sha(svm: &litesvm::LiteSVM, program: &Address, len: usize) -> String {
    let d = svm.get_account(&loader_v3::programdata_address(program)).unwrap().data;
    sha(&d[loader_v3::PROGRAMDATA_META..loader_v3::PROGRAMDATA_META + len])
}

/// Deploy `elf` at `program` with exactly `capacity` bytes of ProgramData.
fn deploy_with_capacity(svm: &mut litesvm::LiteSVM, payer: &Keypair, program: &Keypair, authority: &Keypair, elf: &[u8], capacity: usize) {
    let buffer = loader_v3::write_buffer(svm, payer, authority, elf);
    let mut data = 0u32.to_le_bytes().to_vec();
    data.extend_from_slice(&svm.minimum_balance_for_rent_exemption(loader_v3::PROGRAM_LEN).to_le_bytes());
    data.extend_from_slice(&(loader_v3::PROGRAM_LEN as u64).to_le_bytes());
    data.extend_from_slice(loader_v3::ID.as_ref());
    let create = Instruction {
        program_id: SYSTEM_PROGRAM,
        accounts: vec![AccountMeta::new(payer.pubkey(), true), AccountMeta::new(program.pubkey(), true)],
        data,
    };
    let mut d = 2u32.to_le_bytes().to_vec();
    d.extend_from_slice(&(capacity as u64).to_le_bytes());
    let deploy = Instruction {
        program_id: loader_v3::ID,
        accounts: vec![
            AccountMeta::new(payer.pubkey(), true),
            AccountMeta::new(loader_v3::programdata_address(&program.pubkey()), false),
            AccountMeta::new(program.pubkey(), false),
            AccountMeta::new(buffer, false),
            AccountMeta::new_readonly(loader_v3::SYSVAR_RENT, false),
            AccountMeta::new_readonly(loader_v3::SYSVAR_CLOCK, false),
            AccountMeta::new_readonly(SYSTEM_PROGRAM, false),
            AccountMeta::new_readonly(authority.pubkey(), true),
        ],
        data: d,
    };
    send_with_signers(svm, payer, &[create, deploy], &[program, authority]).expect("deploy the live copy");
    next_slot(svm);
}

/// loader-v3 `ExtendProgram` (no authority: anyone may pay to extend).
fn extend_ix(program: &Address, payer: &Address, bytes: u32) -> Instruction {
    let mut data = 6u32.to_le_bytes().to_vec();
    data.extend_from_slice(&bytes.to_le_bytes());
    Instruction {
        program_id: loader_v3::ID,
        accounts: vec![
            AccountMeta::new(loader_v3::programdata_address(program), false),
            AccountMeta::new(*program, false),
            AccountMeta::new_readonly(SYSTEM_PROGRAM, false),
            AccountMeta::new(*payer, true),
        ],
        data,
    }
}

fn next_slot(svm: &mut litesvm::LiteSVM) {
    let s = slot(svm);
    svm.warp_to_slot(s + 1);
}

#[test]
fn candidate_upgrades_a_copy_of_the_live_program_and_then_itself() {
    let (live, capacity) = live_fixture();
    let candidate = std::fs::read(program_so_path()).expect("candidate ELF");
    let (mut svm, payer) = setup();
    let deployer = det_keypair(201);
    let guardian = det_keypair(202);
    svm.airdrop(&deployer.pubkey(), 100 * SOL).unwrap();
    let copy = det_keypair(200);
    let program = copy.pubkey();
    let mut steps: Vec<(String, u64, usize)> = Vec::new();

    // 1. The live ELF, with the live ProgramData capacity.
    deploy_with_capacity(&mut svm, &payer, &copy, &deployer, &live, capacity);
    assert_eq!(programdata_elf_sha(&svm, &program, live.len()), sha(&live));

    // 2. Governance wallet of the copy, hybrid, holding the authority.
    let gov = Vault::new_for([210; 32], program);
    send(&mut svm, &payer, &[gov.initialize_ix(&payer.pubkey())]).unwrap();
    svm.airdrop(&gov.wallet, 10 * SOL).unwrap();
    let g = guardian.pubkey();
    send_with_signers(&mut svm, &payer, &[with_signer(gov.set_guardian_ix(0, EXP, g.as_array()), &g)], &[&guardian]).unwrap();
    let programdata = loader_v3::programdata_address(&program);
    send_with_signers(&mut svm, &payer, &[loader_v3::set_authority_ix(&programdata, &deployer.pubkey(), Some(&gov.wallet))], &[&deployer]).unwrap();
    assert_eq!(loader_v3::programdata_authority(&svm, &programdata), Some(gov.wallet));

    // 3. Room for the candidate.
    if candidate.len() > capacity {
        // The loader refuses extensions below 10,240 bytes (unless to the maximum size).
        let extra = ((candidate.len() - capacity) as u32).max(MIN_EXTEND_BYTES);
        let l = send(&mut svm, &payer, &[extend_ix(&program, &payer.pubkey(), extra)]).expect("ExtendProgram");
        steps.push((format!("ExtendProgram +{extra} B (permissionless)"), l.compute_units, l.tx_bytes));
        next_slot(&mut svm);
    }

    let upgrade_to_candidate = |svm: &mut litesvm::LiteSVM, leaf: u32, label: &str, steps: &mut Vec<(String, u64, usize)>| {
        let buffer = loader_v3::write_buffer(svm, &payer, &deployer, &candidate);
        send_with_signers(svm, &payer, &[loader_v3::set_authority_ix(&buffer, &deployer.pubkey(), Some(&gov.wallet))], &[&deployer]).unwrap();
        let inner = loader_v3::upgrade_ix(&program, &buffer, &gov.wallet, &gov.wallet);
        let ix = with_signer(gov.execute_ix(leaf, EXP, &inner), &g);
        let (l, _) = send_v1(svm, &payer, &[ix], &[&guardian]).unwrap_or_else(|e| panic!("{label}: {:?}\n{:#?}", e.err, e.meta.logs));
        steps.push((label.to_string(), l.compute_units, l.tx_bytes));
        next_slot(svm);
        assert_eq!(programdata_elf_sha(svm, &program, candidate.len()), sha(&candidate), "{label}");
    };

    // Without the guardian the live code refuses (the authority is really hybrid).
    let buffer = loader_v3::write_buffer(&mut svm, &payer, &deployer, &candidate);
    send_with_signers(&mut svm, &payer, &[loader_v3::set_authority_ix(&buffer, &deployer.pubkey(), Some(&gov.wallet))], &[&deployer]).unwrap();
    let no_guardian = gov.execute_ix(9, EXP, &loader_v3::upgrade_ix(&program, &buffer, &gov.wallet, &gov.wallet));
    assert!(send_v1(&mut svm, &payer, &[no_guardian], &[]).is_err());

    // 4. Live code authorizes the upgrade to the candidate.
    upgrade_to_candidate(&mut svm, 1, "PQ + guardian Execute -> Upgrade (signed under the live ELF)", &mut steps);
    // 5. The candidate authorizes its own upgrade.
    upgrade_to_candidate(&mut svm, 2, "PQ + guardian Execute -> Upgrade (signed under the candidate)", &mut steps);

    // 6. The candidate still authorizes ordinary PQ actions, for the old wallet
    // (state written by the live build) and for a new one.
    let dest = det_keypair(203).pubkey();
    let ix = with_signer(gov.transfer_sol_ix(3, EXP, &dest, SOL), &g);
    let l = send_with_signers(&mut svm, &payer, &[ix], &[&guardian]).expect("PQ transfer under the candidate");
    steps.push(("PQ + guardian TransferSol under the candidate".into(), l.compute_units, l.tx_bytes));
    assert_eq!(read_state_of(&svm, &gov.state, &program).version, STATE_VERSION);
    let fresh = Vault::new_for([211; 32], program);
    send(&mut svm, &payer, &[fresh.initialize_ix(&payer.pubkey())]).unwrap();
    svm.airdrop(&fresh.wallet, SOL).unwrap();
    send(&mut svm, &payer, &[fresh.transfer_sol_ix(0, EXP, &dest, 1_000_000)]).expect("new wallet under the candidate");
    // Emergency path: PQ + guardian hand the authority back to an Ed25519 key.
    let back = gov.execute_ix(4, EXP, &loader_v3::set_authority_ix(&programdata, &gov.wallet, Some(&deployer.pubkey())));
    send_with_signers(&mut svm, &payer, &[with_signer(back, &g)], &[&guardian]).expect("authority back");
    assert_eq!(loader_v3::programdata_authority(&svm, &programdata), Some(deployer.pubkey()));

    let mut json = String::from("{\n  \"generator\": \"tests/integration/tests/upgrade_rehearsal.rs\",\n");
    json += "  \"runtime\": \"LiteSVM 0.18.4 (Agave 4.3 SVM)\",\n";
    json += &format!("  \"fromElfSha256\": \"{}\",\n  \"fromElfBytes\": {},\n", sha(&live), live.len());
    json += &format!("  \"fromProgramDataCapacity\": {capacity},\n");
    json += &format!("  \"candidateElfSha256\": \"{}\",\n  \"candidateElfBytes\": {},\n", sha(&candidate), candidate.len());
    let needed = candidate.len().saturating_sub(capacity);
    let extend = if needed == 0 { 0 } else { needed.max(MIN_EXTEND_BYTES as usize) };
    json += &format!("  \"extendBytesNeeded\": {needed},\n  \"extendBytesRequested\": {extend},\n");
    json += "  \"passed\": true,\n  \"steps\": [\n";
    json += &steps
        .iter()
        .map(|(s, cu, b)| format!("    {{\"step\": \"{s}\", \"cu\": {cu}, \"txBytes\": {b}}}"))
        .collect::<Vec<_>>()
        .join(",\n");
    json += "\n  ]\n}\n";
    std::fs::write(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs/assurance/upgrade-rehearsal.json"), &json).unwrap();
    println!("{json}");
}

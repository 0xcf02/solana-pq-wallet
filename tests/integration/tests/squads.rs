//! Squads v4 composition (gaps 2, 4 and 10), against the real, immutable
//! mainnet Squads v4 program (fetched by `node scripts/fetch-squads-fixture.mjs`
//! into `target/fixtures/squads/`; never committed, Squads v4 is AGPL-3.0).
//!
//! 1. PQ wallet PDAs as Squads members: three PQ wallets form a 2-of-3 Squads
//!    multisig with a one-hour time lock, whose vault is a program's loader-v3
//!    upgrade authority. Every Squads action (create, propose, approve,
//!    execute) is a PQ-signed `Execute` CPI. This is the M-of-N threshold of
//!    PQ roots and the timelocked PQ governance of an upgrade authority.
//! 2. A Squads vault as hybrid guardian: a 2-of-2 Ed25519 Squads multisig
//!    co-signs a PQ wallet's actions through `vault_transaction_execute`.
//! 3. The exposure of item 10 of the second review: with a Squads vault as
//!    guardian, the PQ signature sits in the stored Squads transaction, public
//!    before execution, and must land before its expiry.
#![cfg(not(feature = "n24"))]

use pq_wallet_tests::{loader_v3, *};
use solana_address::Address;
use solana_instruction::{AccountMeta, Instruction};
use solana_signer::Signer;
use std::path::PathBuf;

const SQUADS: Address = Address::from_str_const("SQDS4ep65T869zMMBKyuUq6aD6EgTu8psMjkvj52pCf");
const SOL: u64 = 1_000_000_000;
const PERMISSIONS_ALL: u8 = 0b111; // Initiate | Vote | Execute

fn fixtures() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/fixtures/squads")
}

fn disc(name: &str) -> [u8; 8] {
    pq_xmss::sha256v(&[b"global:", name.as_bytes()])[..8].try_into().unwrap()
}

fn pda(seeds: &[&[u8]]) -> Address {
    Address::find_program_address(seeds, &SQUADS).0
}

fn multisig_pda(create_key: &Address) -> Address {
    pda(&[b"multisig", b"multisig", create_key.as_ref()])
}

fn vault_pda(multisig: &Address, index: u8) -> Address {
    pda(&[b"multisig", multisig.as_ref(), b"vault", &[index]])
}

fn transaction_pda(multisig: &Address, index: u64) -> Address {
    pda(&[b"multisig", multisig.as_ref(), b"transaction", &index.to_le_bytes()])
}

fn proposal_pda(multisig: &Address, index: u64) -> Address {
    pda(&[b"multisig", multisig.as_ref(), b"transaction", &index.to_le_bytes(), b"proposal"])
}

/// Load the Squads program and its ProgramConfig; return the treasury.
fn load_squads(svm: &mut litesvm::LiteSVM) -> Address {
    let dir = fixtures();
    svm.add_program_from_file(SQUADS, dir.join("squads_multisig_program.so"))
        .expect("run `node scripts/fetch-squads-fixture.mjs` first");
    let cfg: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(dir.join("program_config.json")).unwrap()).unwrap();
    let data = base64_decode(cfg["data"].as_str().unwrap());
    let treasury = Address::new_from_array(data[48..80].try_into().unwrap());
    svm.set_account(
        Address::from_str_const("BSTq9w3kZwNwpBXJEvTZz2G9ZTNyKBvoSeXMvwb4cNZr"),
        solana_account::Account {
            lamports: cfg["lamports"].as_u64().unwrap(),
            data,
            owner: SQUADS,
            executable: false,
            rent_epoch: 0,
        },
    )
    .unwrap();
    svm.airdrop(&treasury, SOL).unwrap();
    treasury
}

fn base64_decode(s: &str) -> Vec<u8> {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Vec::new();
    let (mut buf, mut bits) = (0u32, 0);
    for c in s.bytes().filter(|&c| c != b'=') {
        buf = (buf << 6) | T.iter().position(|&t| t == c).unwrap() as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
        }
    }
    out
}

fn multisig_create_ix(treasury: &Address, create_key: &Address, creator: &Address, members: &[Address], threshold: u16, time_lock: u32) -> Instruction {
    let mut data = disc("multisig_create_v2").to_vec();
    data.push(0); // config_authority: None (autonomous)
    data.extend_from_slice(&threshold.to_le_bytes());
    data.extend_from_slice(&(members.len() as u32).to_le_bytes());
    for m in members {
        data.extend_from_slice(m.as_ref());
        data.push(PERMISSIONS_ALL);
    }
    data.extend_from_slice(&time_lock.to_le_bytes());
    data.push(0); // rent_collector: None
    data.push(0); // memo: None
    Instruction {
        program_id: SQUADS,
        accounts: vec![
            AccountMeta::new_readonly(Address::from_str_const("BSTq9w3kZwNwpBXJEvTZz2G9ZTNyKBvoSeXMvwb4cNZr"), false),
            AccountMeta::new(*treasury, false),
            AccountMeta::new(multisig_pda(create_key), false),
            AccountMeta::new_readonly(*create_key, true),
            AccountMeta::new(*creator, true),
            AccountMeta::new_readonly(SYSTEM_PROGRAM, false),
        ],
        data,
    }
}

/// Compile `ixs` (with the vault as the only signer) into a Squads
/// `TransactionMessage` and the remaining accounts `vault_transaction_execute`
/// expects.
fn vault_message(vault: &Address, ixs: &[Instruction]) -> (Vec<u8>, Vec<AccountMeta>) {
    let m = solana_message::legacy::Message::new(ixs, Some(vault));
    let h = m.header;
    let keys = &m.account_keys;
    let n = keys.len() as u8;
    let mut out = vec![
        h.num_required_signatures,
        h.num_required_signatures - h.num_readonly_signed_accounts,
        n - h.num_required_signatures - h.num_readonly_unsigned_accounts,
        n,
    ];
    for k in keys {
        out.extend_from_slice(k.as_ref());
    }
    out.push(m.instructions.len() as u8);
    for ix in &m.instructions {
        out.push(ix.program_id_index);
        out.push(ix.accounts.len() as u8);
        out.extend_from_slice(&ix.accounts);
        out.extend_from_slice(&(ix.data.len() as u16).to_le_bytes());
        out.extend_from_slice(&ix.data);
    }
    out.push(0); // no address lookup tables
    let metas = keys
        .iter()
        .enumerate()
        // The vault signs through Squads' invoke_signed, never in the outer tx.
        .map(|(i, k)| AccountMeta { pubkey: *k, is_signer: false, is_writable: m.is_maybe_writable_with_reserved_addresses(i, None::<&std::collections::HashSet<Address>>) })
        .collect();
    (out, metas)
}

fn vault_transaction_create_ix(multisig: &Address, index: u64, creator: &Address, rent_payer: &Address, message: &[u8]) -> Instruction {
    let mut data = disc("vault_transaction_create").to_vec();
    data.push(0); // vault_index
    data.push(0); // ephemeral_signers
    data.extend_from_slice(&(message.len() as u32).to_le_bytes());
    data.extend_from_slice(message);
    data.push(0); // memo: None
    Instruction {
        program_id: SQUADS,
        accounts: vec![
            AccountMeta::new(*multisig, false),
            AccountMeta::new(transaction_pda(multisig, index), false),
            AccountMeta::new_readonly(*creator, true),
            AccountMeta::new(*rent_payer, true),
            AccountMeta::new_readonly(SYSTEM_PROGRAM, false),
        ],
        data,
    }
}

fn proposal_create_ix(multisig: &Address, index: u64, creator: &Address, rent_payer: &Address) -> Instruction {
    let mut data = disc("proposal_create").to_vec();
    data.extend_from_slice(&index.to_le_bytes());
    data.push(0); // draft: false
    Instruction {
        program_id: SQUADS,
        accounts: vec![
            AccountMeta::new_readonly(*multisig, false),
            AccountMeta::new(proposal_pda(multisig, index), false),
            AccountMeta::new_readonly(*creator, true),
            AccountMeta::new(*rent_payer, true),
            AccountMeta::new_readonly(SYSTEM_PROGRAM, false),
        ],
        data,
    }
}

fn proposal_approve_ix(multisig: &Address, index: u64, member: &Address) -> Instruction {
    let mut data = disc("proposal_approve").to_vec();
    data.push(0); // memo: None
    Instruction {
        program_id: SQUADS,
        accounts: vec![
            AccountMeta::new_readonly(*multisig, false),
            AccountMeta::new(*member, true),
            AccountMeta::new(proposal_pda(multisig, index), false),
        ],
        data,
    }
}

fn vault_transaction_execute_ix(multisig: &Address, index: u64, member: &Address, remaining: &[AccountMeta]) -> Instruction {
    let mut accounts = vec![
        AccountMeta::new_readonly(*multisig, false),
        AccountMeta::new(proposal_pda(multisig, index), false),
        AccountMeta::new_readonly(transaction_pda(multisig, index), false),
        AccountMeta::new_readonly(*member, true),
    ];
    accounts.extend_from_slice(remaining);
    Instruction { program_id: SQUADS, accounts, data: disc("vault_transaction_execute").to_vec() }
}

fn advance_clock(svm: &mut litesvm::LiteSVM, seconds: i64) {
    let mut clock = svm.get_sysvar::<solana_clock::Clock>();
    clock.unix_timestamp += seconds;
    svm.set_sysvar(&clock);
}

fn squads_error(res: Result<(Landed, litesvm::types::TransactionMetadata), litesvm::types::FailedTransactionMetadata>, name: &str) {
    let e = res.expect_err("must fail");
    assert!(e.meta.logs.iter().any(|l| l.contains(name)), "expected {name}: {:#?}", e.meta.logs);
}

/// One measured step: (label, CU, wire bytes, format).
type Rows = Vec<(&'static str, u64, usize, &'static str)>;

#[test]
fn squads_composition() {
    let mut rows: Rows = Vec::new();
    pq_wallets_as_squads_members_govern_an_upgrade_with_a_time_lock(&mut rows);
    squads_vault_as_hybrid_guardian(&mut rows);
    squads_guardian_pq_signature_is_public_before_execution();
    let fetch: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(fixtures().join("fetch.json")).unwrap()).unwrap();
    let mut json = String::from("{\n  \"generator\": \"tests/integration/tests/squads.rs\",\n");
    json += "  \"runtime\": \"LiteSVM 0.18.4 (Agave 4.3 SVM)\",\n";
    json += &format!("  \"pqWalletSha256\": \"{}\",\n", program_sha256());
    json += &format!("  \"squadsProgram\": \"{}\",\n", SQUADS);
    json += &format!("  \"squadsUpgradeAuthority\": {},\n", fetch["upgradeAuthority"]);
    json += &format!("  \"squadsElfSha256WithPadding\": {},\n", fetch["elfSha256WithPadding"]);
    json += &format!("  \"squadsProgramDataSlot\": {},\n", fetch["programDataSlot"]);
    json += "  \"results\": [\n";
    json += &rows
        .iter()
        .map(|(n, cu, b, f)| format!("    {{\"step\": \"{n}\", \"format\": \"{f}\", \"cu\": {cu}, \"txBytes\": {b}}}"))
        .collect::<Vec<_>>()
        .join(",\n");
    json += "\n  ]\n}\n";
    std::fs::write(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs/squads-benchmarks.json"), &json).unwrap();
    println!("{json}");
}

fn pq_wallets_as_squads_members_govern_an_upgrade_with_a_time_lock(rows: &mut Rows) {
    let (mut svm, payer) = setup();
    let treasury = load_squads(&mut svm);
    let wallets: Vec<Vault> = (31..34u8)
        .map(|s| {
            let v = Vault::new([s; 32]);
            send(&mut svm, &payer, &[v.initialize_ix(&payer.pubkey())]).unwrap();
            svm.airdrop(&v.wallet, SOL).unwrap();
            v
        })
        .collect();
    let (a, b) = (&wallets[0], &wallets[1]);

    // 2-of-3 Squads multisig of PQ wallet PDAs, one-hour time lock.
    let create_key = det_keypair(30);
    let multisig = multisig_pda(&create_key.pubkey());
    let members: Vec<Address> = wallets.iter().map(|w| w.wallet).collect();
    let (l, _) = send_v1(&mut svm, &payer, &[multisig_create_ix(&treasury, &create_key.pubkey(), &payer.pubkey(), &members, 2, 3600)], &[&create_key]).unwrap();
    rows.push(("squads multisig_create_v2 (3 PQ wallet members, 2-of-3, 1 h time lock)", l.compute_units, l.tx_bytes, "v1"));
    let vault = vault_pda(&multisig, 0);

    // A governed program whose upgrade authority is the Squads vault.
    let deployer = det_keypair(35);
    svm.airdrop(&deployer.pubkey(), 10 * SOL).unwrap();
    let program = det_keypair(36);
    let programdata = loader_v3::deploy(&mut svm, &payer, &program, &deployer, &loader_v3::governed_so("v1"));
    send_with_signers(&mut svm, &payer, &[loader_v3::set_authority_ix(&programdata, &deployer.pubkey(), Some(&vault))], &[&deployer]).unwrap();
    let buffer = loader_v3::write_buffer(&mut svm, &payer, &deployer, &loader_v3::governed_so("v2"));
    send_with_signers(&mut svm, &payer, &[loader_v3::set_authority_ix(&buffer, &deployer.pubkey(), Some(&vault))], &[&deployer]).unwrap();
    // The former Ed25519 authority is powerless.
    assert!(send_with_signers(&mut svm, &payer, &[loader_v3::upgrade_ix(&program.pubkey(), &buffer, &payer.pubkey(), &deployer.pubkey())], &[&deployer]).is_err());

    // Wallet A proposes the upgrade: every Squads call is a PQ-signed Execute.
    let upgrade = loader_v3::upgrade_ix(&program.pubkey(), &buffer, &payer.pubkey(), &vault);
    let (message, remaining) = vault_message(&vault, &[upgrade]);
    let create = a.execute_ix(0, EXP, &vault_transaction_create_ix(&multisig, 1, &a.wallet, &payer.pubkey(), &message));
    let (l, _) = send_v1(&mut svm, &payer, &[create], &[]).unwrap();
    rows.push(("PQ Execute -> squads vault_transaction_create (loader-v3 Upgrade)", l.compute_units, l.tx_bytes, "v1"));
    let (l, _) = send_v1(&mut svm, &payer, &[a.execute_ix(1, EXP, &proposal_create_ix(&multisig, 1, &a.wallet, &payer.pubkey()))], &[]).unwrap();
    rows.push(("PQ Execute -> squads proposal_create", l.compute_units, l.tx_bytes, "v1"));
    let (l, _) = send_v1(&mut svm, &payer, &[a.execute_ix(2, EXP, &proposal_approve_ix(&multisig, 1, &a.wallet))], &[]).unwrap();
    rows.push(("PQ Execute -> squads proposal_approve", l.compute_units, l.tx_bytes, "v1"));

    // One PQ approval of two: execution is refused.
    let exec = vault_transaction_execute_ix(&multisig, 1, &a.wallet, &remaining);
    squads_error(send_v1(&mut svm, &payer, &[a.execute_ix(3, EXP, &exec)], &[]), "InvalidProposalStatus");

    // Second PQ approval: approved, but the time lock holds.
    send_v1(&mut svm, &payer, &[b.execute_ix(0, EXP, &proposal_approve_ix(&multisig, 1, &b.wallet))], &[]).unwrap();
    squads_error(send_v1(&mut svm, &payer, &[a.execute_ix(4, EXP, &exec)], &[]), "TimeLockNotReleased");

    // After one hour, any PQ member executes the upgrade.
    advance_clock(&mut svm, 3600);
    let (l, _) = send_v1(&mut svm, &payer, &[a.execute_ix(5, EXP, &exec)], &[]).unwrap();
    rows.push(("PQ Execute -> squads vault_transaction_execute -> loader-v3 Upgrade", l.compute_units, l.tx_bytes, "v1"));
    let s = slot(&svm);
    svm.warp_to_slot(s + 1);
    let call = Instruction { program_id: program.pubkey(), accounts: vec![], data: vec![] };
    let (_, meta) = send_meta(&mut svm, &payer, &[call], &[]).unwrap();
    assert!(meta.logs.iter().any(|l| l.contains("governed-demo v2")), "{:#?}", meta.logs);
    assert_eq!(loader_v3::programdata_authority(&svm, &programdata), Some(vault));
    // Bitmasks: A landed leaves 0, 1, 2 and 5 (the refused executes on 3
    // and 4 rolled back); B landed leaf 0.
    assert_eq!(read_state(&svm, &a.state).spent, 0b100111);
    assert_eq!(read_state(&svm, &b.state).spent, 0b1);
}

fn squads_vault_as_hybrid_guardian(rows: &mut Rows) {
    let (mut svm, payer) = setup();
    let treasury = load_squads(&mut svm);
    // An institution's 2-of-2 Ed25519 Squads multisig.
    let (m1, m2) = (det_keypair(40), det_keypair(41));
    svm.airdrop(&m1.pubkey(), SOL).unwrap();
    svm.airdrop(&m2.pubkey(), SOL).unwrap();
    let create_key = det_keypair(42);
    let multisig = multisig_pda(&create_key.pubkey());
    send_v1(&mut svm, &payer, &[multisig_create_ix(&treasury, &create_key.pubkey(), &payer.pubkey(), &[m1.pubkey(), m2.pubkey()], 2, 0)], &[&create_key]).unwrap();
    let vault = vault_pda(&multisig, 0);

    let w = Vault::new([43; 32]);
    send(&mut svm, &payer, &[w.initialize_ix(&payer.pubkey())]).unwrap();
    svm.airdrop(&w.wallet, 10 * SOL).unwrap();
    let dest = det_keypair(44).pubkey();

    // Run `inner` (a PQ-wallet instruction carrying the vault as signer)
    // through a Squads proposal approved by both members.
    let mut index = 0u64;
    let mut via_squads = |svm: &mut litesvm::LiteSVM, inner: Instruction| -> Result<Landed, litesvm::types::FailedTransactionMetadata> {
        index += 1;
        let (message, remaining) = vault_message(&vault, &[inner]);
        send_v1(svm, &payer, &[vault_transaction_create_ix(&multisig, index, &m1.pubkey(), &payer.pubkey(), &message)], &[&m1]).unwrap();
        send_v1(svm, &payer, &[proposal_create_ix(&multisig, index, &m1.pubkey(), &payer.pubkey())], &[&m1]).unwrap();
        send_v1(svm, &payer, &[proposal_approve_ix(&multisig, index, &m1.pubkey())], &[&m1]).unwrap();
        send_v1(svm, &payer, &[proposal_approve_ix(&multisig, index, &m2.pubkey())], &[&m2]).unwrap();
        send_v1(svm, &payer, &[vault_transaction_execute_ix(&multisig, index, &m1.pubkey(), &remaining)], &[&m1]).map(|(l, _)| l)
    };

    // SetGuardian(vault): the new guardian must sign, so Squads executes it.
    let l = via_squads(&mut svm, with_signer(w.set_guardian_ix(0, EXP, vault.as_array()), &vault)).unwrap();
    rows.push(("squads vault_transaction_execute -> PQ SetGuardian(vault)", l.compute_units, l.tx_bytes, "v1"));
    assert_eq!(read_state(&svm, &w.state).guardian, *vault.as_array());

    // PQ signature alone: refused.
    assert_custom(send(&mut svm, &payer, &[w.transfer_sol_ix(1, EXP, &dest, SOL)]), err::GUARDIAN_SIGNATURE_MISSING);
    // Squads approval with a forged PQ signature: refused.
    let mut forged = with_signer(w.transfer_sol_ix(1, EXP, &dest, SOL), &vault);
    forged.data[100] ^= 1;
    let e = via_squads(&mut svm, forged).unwrap_err();
    assert!(format!("{:?}", e.err).contains("Custom"), "{:?}", e.err);
    // PQ signature + Squads approval: the transfer lands.
    let l = via_squads(&mut svm, with_signer(w.transfer_sol_ix(1, EXP, &dest, SOL), &vault)).unwrap();
    rows.push(("squads vault_transaction_execute -> PQ TransferSol (vault as guardian)", l.compute_units, l.tx_bytes, "v1"));
    assert_eq!(svm.get_balance(&dest).unwrap(), SOL);
}

/// Item 10: with a Squads vault as guardian, the PQ-signed instruction is
/// stored in the Squads transaction account when it is proposed, so its WOTS+
/// signature is public from then on, through approvals and the time lock.
/// - It cannot land outside Squads: the vault must co-sign.
/// - If the time lock (plus voting) outlasts the signed expiry, execution
///   fails with `SignatureExpired`; the leaf is not spent on chain but its
///   signature is public, so it must never sign again. The owner burns it
///   with `RevokeLeaves`, which needs the guardian too, i.e. another Squads
///   proposal; after that the stored transaction can never execute.
fn squads_guardian_pq_signature_is_public_before_execution() {
    let (mut svm, payer) = setup();
    let treasury = load_squads(&mut svm);
    let (m1, m2) = (det_keypair(50), det_keypair(51));
    svm.airdrop(&m1.pubkey(), SOL).unwrap();
    svm.airdrop(&m2.pubkey(), SOL).unwrap();
    let create_key = det_keypair(52);
    let multisig = multisig_pda(&create_key.pubkey());
    // 2-of-2 with a one-hour time lock.
    send_v1(&mut svm, &payer, &[multisig_create_ix(&treasury, &create_key.pubkey(), &payer.pubkey(), &[m1.pubkey(), m2.pubkey()], 2, 3600)], &[&create_key]).unwrap();
    let vault = vault_pda(&multisig, 0);
    let w = Vault::new([53; 32]);
    send(&mut svm, &payer, &[w.initialize_ix(&payer.pubkey())]).unwrap();
    svm.airdrop(&w.wallet, 10 * SOL).unwrap();
    let dest = det_keypair(54).pubkey();

    let mut index = 0u64;
    let mut propose = |svm: &mut litesvm::LiteSVM, inner: Instruction| -> (u64, Vec<AccountMeta>) {
        index += 1;
        let (message, remaining) = vault_message(&vault, &[inner]);
        send_v1(svm, &payer, &[vault_transaction_create_ix(&multisig, index, &m1.pubkey(), &payer.pubkey(), &message)], &[&m1]).unwrap();
        send_v1(svm, &payer, &[proposal_create_ix(&multisig, index, &m1.pubkey(), &payer.pubkey())], &[&m1]).unwrap();
        send_v1(svm, &payer, &[proposal_approve_ix(&multisig, index, &m1.pubkey())], &[&m1]).unwrap();
        send_v1(svm, &payer, &[proposal_approve_ix(&multisig, index, &m2.pubkey())], &[&m2]).unwrap();
        (index, remaining)
    };
    let execute = |svm: &mut litesvm::LiteSVM, i: u64, remaining: &[AccountMeta]| {
        send_v1(svm, &payer, &[vault_transaction_execute_ix(&multisig, i, &m1.pubkey(), remaining)], &[&m1])
    };

    // Vault becomes the guardian (time lock waited out).
    let (i, r) = propose(&mut svm, with_signer(w.set_guardian_ix(0, EXP, vault.as_array()), &vault));
    advance_clock(&mut svm, 3600);
    execute(&mut svm, i, &r).unwrap();

    // A transfer signed with a 150-slot (about one minute) expiry, proposed.
    let expiry = slot(&svm) + 150;
    let pq = with_signer(w.transfer_sol_ix(1, expiry, &dest, SOL), &vault);
    let (i, r) = propose(&mut svm, pq.clone());
    // The WOTS+ signature is now readable by anyone in the Squads transaction account.
    let stored = svm.get_account(&transaction_pda(&multisig, i)).unwrap().data;
    let sig = &pq.data[1 + 4 + 8 + pq_wallet_tests::pq_xmss::N..][..64];
    assert!(stored.windows(sig.len()).any(|x| x == sig), "the PQ signature is public before execution");
    // It cannot land outside Squads (the vault must co-sign).
    let mut direct = pq.clone();
    direct.accounts.pop();
    assert_custom(send(&mut svm, &payer, &[direct]), err::GUARDIAN_SIGNATURE_MISSING);
    // The time lock outlasts the expiry: execution fails, nothing moved.
    advance_clock(&mut svm, 3600);
    svm.warp_to_slot(expiry + 1);
    let e = execute(&mut svm, i, &r).unwrap_err();
    assert!(e.meta.logs.iter().any(|l| l.ends_with("custom program error: 0x4")), "SignatureExpired: {:#?}", e.meta.logs);
    assert_eq!(svm.get_balance(&dest).unwrap_or(0), 0);
    assert_eq!(read_state(&svm, &w.state).spent & 0b10, 0, "leaf 1 is not spent on chain, yet its signature is public");
    // The owner burns leaf 1 through another Squads proposal (guardian co-sign).
    let (j, r2) = propose(&mut svm, with_signer(w.revoke_leaves_ix(2, 0, 1 << 1), &vault));
    advance_clock(&mut svm, 3600);
    execute(&mut svm, j, &r2).unwrap();
    assert_eq!(read_state(&svm, &w.state).spent & 0b110, 0b110);
}

/// Cross-language vectors for `packages/sdk/src/squads.ts` (no Squads binary
/// needed): the instruction bytes and account lists the LiteSVM tests above
/// execute, for fixed inputs.
#[test]
fn squads_vectors() {
    let metas = |ix: &Instruction| -> String {
        ix.accounts
            .iter()
            .map(|m| format!("{{\"pubkey\": \"{}\", \"isSigner\": {}, \"isWritable\": {}}}", m.pubkey, m.is_signer, m.is_writable))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    let ixj = |name: &str, ix: &Instruction| format!("    \"{name}\": {{\"dataHex\": \"{}\", \"keys\": [{}]}}", hex(&ix.data), metas(ix));
    let (treasury, create_key, creator) = (det_keypair(201).pubkey(), det_keypair(202).pubkey(), det_keypair(203).pubkey());
    let members: Vec<Address> = (204..207u8).map(|t| det_keypair(t).pubkey()).collect();
    let multisig = multisig_pda(&create_key);
    let vault = vault_pda(&multisig, 0);
    let upgrade = loader_v3::upgrade_ix(&det_keypair(207).pubkey(), &det_keypair(208).pubkey(), &creator, &vault);
    let (message, remaining) = vault_message(&vault, &[upgrade]);
    let rem = Instruction { program_id: SQUADS, accounts: remaining.clone(), data: vec![] };
    let out = format!(
        "{{\n  \"generator\": \"tests/integration/tests/squads.rs (squads_vectors)\",\n  \"inputs\": {{\"treasury\": \"{treasury}\", \"createKey\": \"{create_key}\", \"creator\": \"{creator}\", \"members\": [{}], \"threshold\": 2, \"timeLock\": 3600, \"program\": \"{}\", \"buffer\": \"{}\"}},\n  \"multisig\": \"{multisig}\",\n  \"vault\": \"{vault}\",\n  \"vaultMessageHex\": \"{}\",\n  \"remaining\": [{}],\n{},\n{},\n{},\n{},\n{}\n}}\n",
        members.iter().map(|m| format!("\"{m}\"")).collect::<Vec<_>>().join(", "),
        det_keypair(207).pubkey(),
        det_keypair(208).pubkey(),
        hex(&message),
        metas(&rem),
        ixj("multisigCreateV2", &multisig_create_ix(&treasury, &create_key, &creator, &members, 2, 3600)),
        ixj("vaultTransactionCreate", &vault_transaction_create_ix(&multisig, 1, &members[0], &creator, &message)),
        ixj("proposalCreate", &proposal_create_ix(&multisig, 1, &members[0], &creator)),
        ixj("proposalApprove", &proposal_approve_ix(&multisig, 1, &members[1])),
        ixj("vaultTransactionExecute", &vault_transaction_execute_ix(&multisig, 1, &members[0], &remaining)),
    );
    std::fs::write(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../packages/sdk/test/squads-vectors.json"), out).unwrap();
}

/// Second review, item 11: a member that does not depend on this program.
/// A Blueshift Vector account controlled by a Falcon-512 key (lattice-based,
/// verified by Vector's Falcon-512 verifier program) joins two PQ wallet PDAs
/// (hash-based, verified by this program) in a 2-of-3 Squads v4 multisig. One
/// approval from each family executes a vault transaction, so neither a break
/// of SHA-256-based WOTS+ nor of Falcon alone reaches the threshold, and a
/// defect in this program cannot stop the Vector member from voting.
///
/// Binaries: `node scripts/fetch-vector-fixture.mjs` (Vector and its
/// Falcon-512 verifier at Vector commit 4a6177e, SHA-256 pinned); the signer is
/// built as Vector's own tests build it at that commit (`tests/keys.rs`). Falcon
/// signatures are randomized, so compute units vary run to run; the result
/// goes to docs/vector-squads.json, which CI does not compare byte for byte.
#[test]
fn vector_falcon512_account_is_a_squads_member_beside_pq_wallets() {
    use pqcrypto_falcon::falcon512;
    use pqcrypto_traits::sign::{DetachedSignature, PublicKey as _};
    use solana_falcon512::{Falcon512Pubkey, FALCON_512_SIGNATURE_LEN};
    use vector_signer::{execute, signed, Options, VectorSigner};
    const FALCON512: Address = Address::from_str_const("Fa1con512JSkR6QYzxz7Sm3GVs6ETLwoSyexMSrMcHMb");

    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/fixtures/vector");
    let vector_so = std::fs::read(dir.join("vector.so")).expect("run `node scripts/fetch-vector-fixture.mjs`");
    let falcon_so = std::fs::read(dir.join("falcon512.so")).expect("run `node scripts/fetch-vector-fixture.mjs`");
    let (mut svm, payer) = setup();
    let treasury = load_squads(&mut svm);
    svm.add_program(vector_signer::ID, &vector_so).unwrap();
    svm.add_program(FALCON512, &falcon_so).unwrap();
    let mut rows: Vec<String> = Vec::new();

    // The Falcon-512 key and its Vector account.
    let (pk, sk) = falcon512::keypair();
    let wire: [u8; 897] = pk.as_bytes().try_into().unwrap();
    let identity = *Falcon512Pubkey::<false>::from_bytes(wire).try_prepare_pubkey().unwrap().as_bytes();
    // A signature is the compressed detached form over "vector:" || digest,
    // zero-padded to the 666 bytes the verifier reads.
    let mut signer = VectorSigner::new(FALCON512, &identity, move |digest| {
        let mut sig = falcon512::detached_sign(&signed(digest), &sk).as_bytes().to_vec();
        assert!(sig.len() <= FALCON_512_SIGNATURE_LEN);
        sig.resize(FALCON_512_SIGNATURE_LEN, 0);
        Ok(sig)
    });
    let vector_member = signer.address();
    for ix in signer.initialize(&payer.pubkey()) {
        let (l, _) = send_v1(&mut svm, &payer, &[ix], &[]).unwrap_or_else(|e| panic!("Vector Initialize: {:?}\n{:#?}", e.err, e.meta.logs));
        rows.push(format!("{{\"step\": \"Vector Initialize (Falcon-512 key)\", \"cu\": {}, \"txBytes\": {}}}", l.compute_units, l.tx_bytes));
    }
    let nonce: [u8; 32] = svm.get_account(&vector_member).unwrap().data[..32].try_into().unwrap();
    assert_ne!(nonce, [0u8; 32], "the Vector account is initialized");

    // Two PQ wallets of this program.
    let wallets: Vec<Vault> = (60..62u8)
        .map(|s| {
            let v = Vault::new([s; 32]);
            send(&mut svm, &payer, &[v.initialize_ix(&payer.pubkey())]).unwrap();
            svm.airdrop(&v.wallet, SOL).unwrap();
            v
        })
        .collect();
    let a = &wallets[0];

    // 2-of-3 Squads multisig: two hash-based members, one lattice-based member.
    let create_key = det_keypair(62);
    let multisig = multisig_pda(&create_key.pubkey());
    let members = [wallets[0].wallet, wallets[1].wallet, vector_member];
    send_v1(&mut svm, &payer, &[multisig_create_ix(&treasury, &create_key.pubkey(), &payer.pubkey(), &members, 2, 0)], &[&create_key]).unwrap();
    let vault = vault_pda(&multisig, 0);
    svm.airdrop(&vault, 2 * SOL).unwrap();
    let dest = det_keypair(63).pubkey();

    // Wallet A proposes a vault transfer and approves it (PQ Execute).
    let transfer = Instruction {
        program_id: SYSTEM_PROGRAM,
        accounts: vec![AccountMeta::new(vault, true), AccountMeta::new(dest, false)],
        data: [2u32.to_le_bytes().as_slice(), SOL.to_le_bytes().as_slice()].concat(),
    };
    let (message, remaining) = vault_message(&vault, &[transfer]);
    send_v1(&mut svm, &payer, &[a.execute_ix(0, EXP, &vault_transaction_create_ix(&multisig, 1, &a.wallet, &payer.pubkey(), &message))], &[]).unwrap();
    send_v1(&mut svm, &payer, &[a.execute_ix(1, EXP, &proposal_create_ix(&multisig, 1, &a.wallet, &payer.pubkey()))], &[]).unwrap();
    send_v1(&mut svm, &payer, &[a.execute_ix(2, EXP, &proposal_approve_ix(&multisig, 1, &a.wallet))], &[]).unwrap();
    let exec = vault_transaction_execute_ix(&multisig, 1, &a.wallet, &remaining);
    squads_error(send_v1(&mut svm, &payer, &[a.execute_ix(3, EXP, &exec)], &[]), "InvalidProposalStatus");

    // The Vector member approves: Verify (Falcon-512) + Advance + Passthrough.
    let approve = proposal_approve_ix(&multisig, 1, &vector_member);
    let options = Options { valid_until: Some(slot(&svm) + 150), ..Options::default() };
    let signed = execute(&mut [signer.at(nonce)], &payer.pubkey(), &[approve], &options).unwrap();
    let (l, _) = send_v1(&mut svm, &payer, &signed.instructions, &[])
        .unwrap_or_else(|e| panic!("Vector approve: {:?}\n{:#?}", e.err, e.meta.logs));
    rows.push(format!("{{\"step\": \"Vector (Falcon-512) Verify + Advance + Passthrough -> squads proposal_approve\", \"cu\": {}, \"txBytes\": {}}}", l.compute_units, l.tx_bytes));
    // Replaying the Vector approval fails: its nonce moved.
    assert!(send_v1(&mut svm, &payer, &signed.instructions, &[]).is_err());

    // Hash-based + lattice-based approvals: the vault transfer executes.
    let (l, _) = send_v1(&mut svm, &payer, &[a.execute_ix(4, EXP, &exec)], &[]).unwrap();
    rows.push(format!("{{\"step\": \"PQ Execute -> squads vault_transaction_execute (approved by 1 PQ wallet + 1 Vector Falcon-512 account)\", \"cu\": {}, \"txBytes\": {}}}", l.compute_units, l.tx_bytes));
    assert_eq!(svm.get_balance(&dest).unwrap(), SOL);

    let fetch: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(dir.join("fetch.json")).unwrap()).unwrap();
    let json = format!(
        "{{\n  \"generator\": \"tests/integration/tests/squads.rs (vector_falcon512_account_is_a_squads_member_beside_pq_wallets)\",\n  \"runtime\": \"LiteSVM 0.18.4 (Agave 4.3 SVM)\",\n  \"deterministic\": false,\n  \"note\": \"Falcon-512 signatures are randomized: compute units vary run to run; sizes do not\",\n  \"pqWalletSha256\": \"{}\",\n  \"vectorCommit\": {},\n  \"vectorFiles\": {},\n  \"threshold\": \"2-of-3 (2 PQ wallets, 1 Vector Falcon-512 account)\",\n  \"results\": [\n    {}\n  ]\n}}\n",
        program_sha256(),
        fetch["commit"],
        fetch["files"],
        rows.join(",\n    ")
    );
    std::fs::write(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs/vector-squads.json"), &json).unwrap();
    println!("{json}");
}

//! Compute-unit and byte-size benchmarks (protocol v4). Writes
//! `docs/benchmarks.json` (n = 16) or, with `--features n24`,
//! `docs/benchmarks-n24.json` (n = 24, v1 transactions only).
//!
//! WOTS+ verification cost depends on the signed digest (each chain is
//! advanced `15 - d_i` steps), so every action is measured over many leaves
//! and reported as min / mean / median / max. Every key, mint and destination
//! is derived from a fixed seed and the clock is pinned (`BASE_SLOT`), so two
//! runs against the same ELF produce byte-identical output; the ELF's SHA-256
//! is recorded with the results.

use pq_wallet_tests::{loader_v3, token2022, *};
use solana_instruction::{AccountMeta, Instruction};
use solana_keypair::Keypair;
use solana_signer::Signer;
use std::fmt::Write as _;

#[derive(Clone, Copy, PartialEq)]
enum Fmt {
    Legacy,
    V1,
}

impl Fmt {
    fn name(self) -> &'static str {
        match self {
            Fmt::Legacy => "legacy",
            Fmt::V1 => "v1",
        }
    }
}

/// n = 24 transactions exceed the legacy limit: always v1.
const DEFAULT_FMT: Fmt = if cfg!(feature = "n24") { Fmt::V1 } else { Fmt::Legacy };

fn send_fmt(svm: &mut litesvm::LiteSVM, payer: &Keypair, ixs: &[Instruction], extra: &[&Keypair], fmt: Fmt) -> Landed {
    match fmt {
        Fmt::Legacy => send_with_signers(svm, payer, ixs, extra).unwrap(),
        Fmt::V1 => send_v1(svm, payer, ixs, extra).unwrap().0,
    }
}

struct Series {
    name: &'static str,
    fmt: Fmt,
    cu: Vec<u64>,
    tx_bytes: Vec<usize>,
    ix_data_bytes: usize,
}

impl Series {
    fn new(name: &'static str, fmt: Fmt) -> Self {
        Self { name, fmt, cu: Vec::new(), tx_bytes: Vec::new(), ix_data_bytes: 0 }
    }
    /// Record one landed transaction; `pq_ixs` are its PQ-wallet instructions.
    fn push(&mut self, l: Landed, pq_ixs: &[&Instruction]) {
        self.cu.push(l.compute_units);
        self.tx_bytes.push(l.tx_bytes);
        self.ix_data_bytes = pq_ixs.iter().map(|ix| ix.data.len()).sum();
    }
    fn json(&self) -> String {
        let mut s = self.cu.clone();
        s.sort_unstable();
        let n = s.len();
        let median = if n % 2 == 1 { s[n / 2] } else { (s[n / 2 - 1] + s[n / 2]) / 2 };
        let mean = s.iter().sum::<u64>() / n as u64;
        format!(
            "    {{\"action\": \"{}\", \"format\": \"{}\", \"samples\": {n}, \"cuMin\": {}, \"cuMean\": {mean}, \"cuMedian\": {median}, \"cuMax\": {}, \"ixDataBytes\": {}, \"txBytes\": {}}}",
            self.name,
            self.fmt.name(),
            s[0],
            s[n - 1],
            self.ix_data_bytes,
            self.tx_bytes.iter().max().unwrap()
        )
    }
}

fn system_transfer(from: &solana_address::Address, to: &solana_address::Address, lamports: u64) -> Instruction {
    let mut data = 2u32.to_le_bytes().to_vec();
    data.extend_from_slice(&lamports.to_le_bytes());
    Instruction { program_id: SYSTEM_PROGRAM, accounts: vec![AccountMeta::new(*from, true), AccountMeta::new(*to, false)], data }
}

/// Deterministic SPL Token mint (fixed keypair) owned by `payer`.
fn create_mint(svm: &mut litesvm::LiteSVM, payer: &Keypair, mint: &Keypair) {
    let lamports = svm.minimum_balance_for_rent_exemption(82);
    let mut create = 0u32.to_le_bytes().to_vec();
    create.extend_from_slice(&lamports.to_le_bytes());
    create.extend_from_slice(&82u64.to_le_bytes());
    create.extend_from_slice(TOKEN_PROGRAM.as_ref());
    let create = Instruction {
        program_id: SYSTEM_PROGRAM,
        accounts: vec![AccountMeta::new(payer.pubkey(), true), AccountMeta::new(mint.pubkey(), true)],
        data: create,
    };
    let mut init = vec![20u8, 6]; // InitializeMint2, 6 decimals
    init.extend_from_slice(payer.pubkey().as_ref());
    init.push(0);
    let init = Instruction { program_id: TOKEN_PROGRAM, accounts: vec![AccountMeta::new(mint.pubkey(), false)], data: init };
    send_with_signers(svm, payer, &[create, init], &[mint]).expect("mint");
}

#[test]
fn benchmarks() {
    let (mut svm, payer) = setup();
    let fmt = DEFAULT_FMT;
    let mut out: Vec<Series> = Vec::new();

    // Initialize (no PQ signature; legacy at both n).
    let mut init = Series::new("initialize", Fmt::Legacy);
    for seed in 100..110u8 {
        let v = Vault::new([seed; 32]);
        let ix = v.initialize_ix(&payer.pubkey());
        init.push(send(&mut svm, &payer, &[ix.clone()]).unwrap(), &[&ix]);
    }
    out.push(init);

    // TransferSol over 62 leaves of one tree.
    let mut vault = Vault::new([42; 32]);
    send(&mut svm, &payer, &[vault.initialize_ix(&payer.pubkey())]).unwrap();
    svm.airdrop(&vault.wallet, 1_000_000_000_000).unwrap();
    let dest = det_keypair(1).pubkey();
    svm.airdrop(&dest, 1_000_000_000).unwrap();
    let mut sol = Series::new("transfer_sol", fmt);
    for leaf in 0..62u32 {
        let ix = vault.transfer_sol_ix(leaf, EXP, &dest, 1_000 + leaf as u64);
        sol.push(send_fmt(&mut svm, &payer, &[ix.clone()], &[], fmt), &[&ix]);
    }

    // Two-phase rotation: stage with leaf 63, confirm with leaf 0 of the new tree.
    let mut stage = Series::new("rotate_root_stage", fmt);
    let mut confirm = Series::new("confirm_rotation", fmt);
    let rotate = |vault: &mut Vault, svm: &mut litesvm::LiteSVM, stage: &mut Series, confirm: &mut Series| {
        let (s, next) = vault.rotate_root_ix(63, EXP);
        stage.push(send_fmt(svm, &payer, &[s.clone()], &[], fmt), &[&s]);
        let c = vault.confirm_rotation_ix(&next, 0, 0);
        confirm.push(send_fmt(svm, &payer, &[c.clone()], &[], fmt), &[&c]);
        vault.keys = next;
    };
    rotate(&mut vault, &mut svm, &mut stage, &mut confirm);

    // TransferToken over 30 leaves of the second tree.
    let mint = det_keypair(2);
    create_mint(&mut svm, &payer, &mint);
    let mint = mint.pubkey();
    let source = litesvm_token::CreateAssociatedTokenAccount::new(&mut svm, &payer, &mint).owner(&vault.wallet).send().unwrap();
    let recipient = det_keypair(3).pubkey();
    let destination = litesvm_token::CreateAssociatedTokenAccount::new(&mut svm, &payer, &mint).owner(&recipient).send().unwrap();
    litesvm_token::MintTo::new(&mut svm, &payer, &mint, &source, 1_000_000_000).send().unwrap();
    let mut tok = Series::new("transfer_token", fmt);
    for leaf in 1..31u32 {
        let ix = vault.transfer_token_ix(leaf, EXP, &source, &mint, &destination, 1 + leaf as u64, 6, &TOKEN_PROGRAM);
        tok.push(send_fmt(&mut svm, &payer, &[ix.clone()], &[], fmt), &[&ix]);
    }

    // Execute: system transfer CPI over 30 leaves.
    let mut exe = Series::new("execute_system_transfer", fmt);
    for leaf in 31..61u32 {
        let ix = vault.execute_ix(leaf, EXP, &system_transfer(&vault.wallet, &dest, 10_000 + leaf as u64));
        exe.push(send_fmt(&mut svm, &payer, &[ix.clone()], &[], fmt), &[&ix]);
    }

    // Nine more rotations, each tree also revoking one leaf.
    let mut revoke = Series::new("revoke_leaves", fmt);
    for _ in 0..9 {
        let ix = vault.revoke_leaves_ix(61, EXP, 1 << 62);
        revoke.push(send_fmt(&mut svm, &payer, &[ix.clone()], &[], fmt), &[&ix]);
        rotate(&mut vault, &mut svm, &mut stage, &mut confirm);
    }
    out.extend([sol, stage, confirm, tok, exe, revoke]);

    // Hybrid mode: guardian = fee payer (one account-index byte), then a
    // separate guardian key (+1 key, +1 signature).
    let hv = Vault::new([43; 32]);
    send(&mut svm, &payer, &[hv.initialize_ix(&payer.pubkey())]).unwrap();
    svm.airdrop(&hv.wallet, 1_000_000_000_000).unwrap();
    let g = payer.pubkey();
    let mut sg = Series::new("set_guardian", fmt);
    let ix = with_signer(hv.set_guardian_ix(0, EXP, g.as_array()), &g);
    sg.push(send_fmt(&mut svm, &payer, &[ix.clone()], &[], fmt), &[&ix]);
    let mut hyb = Series::new("transfer_sol_hybrid_guardian_is_fee_payer", fmt);
    for leaf in 1..31u32 {
        let ix = with_signer(hv.transfer_sol_ix(leaf, EXP, &dest, 2_000 + leaf as u64), &g);
        hyb.push(send_fmt(&mut svm, &payer, &[ix.clone()], &[], fmt), &[&ix]);
    }
    let guardian = det_keypair(4);
    let gk = guardian.pubkey();
    let ix = with_signer(with_signer(hv.set_guardian_ix(31, EXP, gk.as_array()), &g), &gk);
    sg.push(send_fmt(&mut svm, &payer, &[ix.clone()], &[&guardian], fmt), &[&ix]);
    let mut hyb2 = Series::new("transfer_sol_hybrid_separate_guardian", fmt);
    for leaf in 32..62u32 {
        let ix = with_signer(hv.transfer_sol_ix(leaf, EXP, &dest, 3_000 + leaf as u64), &gk);
        hyb2.push(send_fmt(&mut svm, &payer, &[ix.clone()], &[&guardian], fmt), &[&ix]);
    }
    out.extend([hyb, hyb2, sg]);

    // Guardian escape (opt-in since v4): on 10 wallets, owner and guardian opt
    // in with a 1-day delay, PQ alone starts the escape, the clock moves one
    // day, PQ alone completes it.
    let mut esc_opt = Series::new("set_escape_delay", fmt);
    let mut esc_start = Series::new("guardian_escape_start", fmt);
    let mut esc_done = Series::new("guardian_escape_complete", fmt);
    let esc: Vec<Vault> = (150..160u8)
        .map(|seed| {
            let v = Vault::new([seed; 32]);
            send(&mut svm, &payer, &[v.initialize_ix(&payer.pubkey())]).unwrap();
            svm.airdrop(&v.wallet, 1_000_000_000).unwrap();
            let ix = with_signer(v.set_guardian_ix(0, EXP, gk.as_array()), &gk);
            send_fmt(&mut svm, &payer, &[ix], &[&guardian], fmt);
            let ix = with_signer(v.set_escape_delay_ix(3, EXP, MIN_ESCAPE_DELAY_SECS), &gk);
            esc_opt.push(send_fmt(&mut svm, &payer, &[ix.clone()], &[&guardian], fmt), &[&ix]);
            let ix = v.guardian_escape_ix(1, EXP, &gk);
            esc_start.push(send_fmt(&mut svm, &payer, &[ix.clone()], &[], fmt), &[&ix]);
            v
        })
        .collect();
    set_unix_time(&mut svm, BASE_UNIX + MIN_ESCAPE_DELAY_SECS as i64);
    for v in &esc {
        let ix = v.guardian_escape_ix(2, EXP, &gk);
        esc_done.push(send_fmt(&mut svm, &payer, &[ix.clone()], &[], fmt), &[&ix]);
    }
    set_unix_time(&mut svm, BASE_UNIX);
    out.extend([esc_opt, esc_start, esc_done]);

    // Governance: PQ wallet as loader-v3 upgrade authority.
    let gov = Vault::new([44; 32]);
    send(&mut svm, &payer, &[gov.initialize_ix(&payer.pubkey())]).unwrap();
    let deployer = det_keypair(5);
    svm.airdrop(&deployer.pubkey(), 10_000_000_000).unwrap();
    let program = det_keypair(6);
    let programdata = loader_v3::deploy(&mut svm, &payer, &program, &deployer, &loader_v3::governed_so("v1"));
    send_with_signers(&mut svm, &payer, &[loader_v3::set_authority_ix(&programdata, &deployer.pubkey(), Some(&gov.wallet))], &[&deployer])
        .unwrap();
    let mut upg = Series::new("execute_loader_v3_upgrade", fmt);
    for i in 0..10u32 {
        let release = if i % 2 == 0 { "v2" } else { "v1" };
        let buffer = loader_v3::write_buffer(&mut svm, &payer, &deployer, &loader_v3::governed_so(release));
        send_with_signers(&mut svm, &payer, &[loader_v3::set_authority_ix(&buffer, &deployer.pubkey(), Some(&gov.wallet))], &[&deployer])
            .unwrap();
        let inner = loader_v3::upgrade_ix(&program.pubkey(), &buffer, &payer.pubkey(), &gov.wallet);
        let ix = gov.execute_ix(i, EXP, &inner);
        upg.push(send_fmt(&mut svm, &payer, &[ix.clone()], &[], fmt), &[&ix]);
        let s = slot(&svm);
        svm.warp_to_slot(s + 1);
    }
    let mut auth = Series::new("execute_loader_v3_set_authority", fmt);
    let ix = gov.execute_ix(20, EXP, &loader_v3::set_authority_ix(&programdata, &gov.wallet, Some(&deployer.pubkey())));
    auth.push(send_fmt(&mut svm, &payer, &[ix.clone()], &[], fmt), &[&ix]);
    out.extend([upg, auth]);

    // v1-only shapes: the whole rotation in one atomic transaction, and (n = 16)
    // the same transfer in v1 format for a format-to-format comparison.
    let mut v1v = Vault::new([46; 32]);
    send(&mut svm, &payer, &[v1v.initialize_ix(&payer.pubkey())]).unwrap();
    svm.airdrop(&v1v.wallet, 1_000_000_000_000).unwrap();
    if fmt == Fmt::Legacy {
        let mut s = Series::new("transfer_sol", Fmt::V1);
        for leaf in 0..30u32 {
            let ix = v1v.transfer_sol_ix(leaf, EXP, &dest, 5_000 + leaf as u64);
            s.push(send_fmt(&mut svm, &payer, &[ix.clone()], &[], Fmt::V1), &[&ix]);
        }
        out.push(s);
    }
    let mut atomic = Series::new("rotation_stage_and_confirm_one_tx", Fmt::V1);
    for _ in 0..10 {
        let (s, next) = v1v.rotate_root_ix(63, EXP);
        let c = v1v.confirm_rotation_ix(&next, 0, 0);
        atomic.push(send_fmt(&mut svm, &payer, &[s.clone(), c.clone()], &[], Fmt::V1), &[&s, &c]);
        v1v.keys = next;
    }
    out.push(atomic);

    // Token-2022 transfer hook (n = 16 only: the fixture signs legacy-sized).
    if fmt == Fmt::Legacy {
        let h = token2022::setup_hooked(&mut svm, &payer, 61);
        let mut hk = Series::new("transfer_token_with_transfer_hook", fmt);
        for leaf in 0..10u32 {
            let ix = h.vault.transfer_token_hooked_ix(
                leaf, EXP, &h.source, &h.mint, &h.destination, 1 + leaf as u64, 6, &token2022::TOKEN_2022, &h.hooks,
            );
            hk.push(send_fmt(&mut svm, &payer, &[ix.clone()], &[], fmt), &[&ix]);
        }
        out.push(hk);
    }

    let samples: usize = out.iter().map(|s| s.cu.len()).sum();
    let mut json = String::from("{\n");
    let _ = writeln!(json, "  \"generator\": \"tests/integration/tests/benchmarks.rs\",");
    let _ = writeln!(json, "  \"runtime\": \"LiteSVM 0.18.4 (Agave 4.3 SVM)\",");
    let _ = writeln!(json, "  \"protocol\": \"v4\",");
    let _ = writeln!(json, "  \"paramSet\": \"{}\",", pq_wallet_tests::pq_xmss::PARAM_SET);
    let _ = writeln!(json, "  \"programElf\": \"target/deploy/{PROGRAM_SO}\",");
    let _ = writeln!(json, "  \"programSha256\": \"{}\",", program_sha256());
    let _ = writeln!(json, "  \"programBytes\": {},", std::fs::read(program_so_path()).unwrap().len());
    let _ = writeln!(json, "  \"deterministic\": true,");
    let _ = writeln!(json, "  \"baseSlot\": {BASE_SLOT},");
    let _ = writeln!(json, "  \"baseUnixTimestamp\": {BASE_UNIX},");
    let _ = writeln!(json, "  \"packetLimitBytes\": {{\"legacy\": 1232, \"v1\": {V1_PACKET_LIMIT}}},");
    let _ = writeln!(json, "  \"v1Config\": {{\"computeUnitLimit\": {V1_COMPUTE_UNIT_LIMIT}, \"loadedAccountsDataSizeLimit\": {V1_LOADED_ACCOUNTS_LIMIT}}},");
    let _ = writeln!(json, "  \"signatureBytes\": {},", pq_wallet_tests::pq_xmss::SIG_BYTES);
    let _ = writeln!(json, "  \"authPathBytes\": {},", pq_wallet_tests::pq_xmss::AUTH_PATH_BYTES);
    let _ = writeln!(json, "  \"authHeaderBytes\": {},", auth_header_bytes());
    let _ = writeln!(json, "  \"hookCapacity\": {},", hook_capacity(&payer));
    let _ = writeln!(json, "  \"totalSamples\": {samples},");
    json.push_str("  \"results\": [\n");
    json.push_str(&out.iter().map(Series::json).collect::<Vec<_>>().join(",\n"));
    json.push_str("\n  ]\n}\n");
    let file = if cfg!(feature = "n24") { "benchmarks-n24.json" } else { "benchmarks.json" };
    let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs").join(file);
    std::fs::write(&path, &json).unwrap();
    println!("{json}");
}

/// Bytes of the PQ authorization header: leaf + expiry + R + signature + path
/// (`AUTH_HEADER_LEN` in the program).
fn auth_header_bytes() -> usize {
    use pq_wallet_tests::pq_xmss::{AUTH_PATH_BYTES, N, SIG_BYTES};
    4 + 8 + N + SIG_BYTES + AUTH_PATH_BYTES
}

/// Measured transfer-hook capacity of `TransferToken` per transaction format:
/// the largest number of hook accounts (up to the program's cap of 8) whose
/// signed transaction fits the format's size limit, with the per-account cost.
/// Sizes come from serializing the real instruction; a hook list of 3 also
/// lands on chain in `transfer_hook.rs`.
fn hook_capacity(payer: &Keypair) -> String {
    const PROGRAM_CAP: usize = 8;
    let vault = Vault::new([47; 32]);
    let (src, mint, dst) = (det_keypair(70).pubkey(), det_keypair(71).pubkey(), det_keypair(72).pubkey());
    let size = |k: usize, v1: bool| {
        let hooks: Vec<AccountMeta> =
            (0..k).map(|i| AccountMeta::new_readonly(det_keypair(80 + i as u8).pubkey(), false)).collect();
        let ix = vault.transfer_token_hooked_ix(0, EXP, &src, &mint, &dst, 1, 6, &token2022::TOKEN_2022, &hooks);
        if v1 {
            v1_size(&payer.pubkey(), &[ix])
        } else {
            let msg = solana_message::Message::new(&[ix], Some(&payer.pubkey()));
            let tx = solana_transaction::Transaction::new_unsigned(msg);
            tx_size(&tx)
        }
    };
    let max_fit = |v1: bool, limit: usize| (0..=PROGRAM_CAP).filter(|&k| size(k, v1) <= limit).max().unwrap_or(0);
    let legacy_max = max_fit(false, 1232);
    let v1_max = max_fit(true, V1_PACKET_LIMIT);
    let per_hook = size(2, false) - size(1, false);
    format!(
        "{{\"programMax\": {PROGRAM_CAP}, \"legacyMax\": {legacy_max}, \"legacyBytes\": [{}], \"v1Max\": {v1_max}, \"v1Bytes\": [{}], \"bytesPerHookAccount\": {per_hook}}}",
        (0..=PROGRAM_CAP).map(|k| size(k, false).to_string()).collect::<Vec<_>>().join(", "),
        (0..=PROGRAM_CAP).map(|k| size(k, true).to_string()).collect::<Vec<_>>().join(", "),
    )
}

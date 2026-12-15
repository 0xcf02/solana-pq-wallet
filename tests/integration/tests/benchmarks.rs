//! Compute-unit and byte-size benchmarks. Writes `docs/benchmarks.json`.
//!
//! WOTS+ verification cost depends on the signed digest (each chain is
//! advanced `15 - d_i` steps), so every action is measured over many
//! different leaves/digests and reported as min / mean / max.

use litesvm_token::{CreateAssociatedTokenAccount, CreateMint, MintTo};
use pq_wallet_tests::{loader_v3, *};
use solana_instruction::{AccountMeta, Instruction};
use solana_keypair::Keypair;
use solana_signer::Signer;
use std::fmt::Write as _;

#[derive(Default)]
struct Series {
    cu: Vec<u64>,
    tx_bytes: Vec<usize>,
    ix_data_bytes: usize,
}

impl Series {
    fn push(&mut self, l: Landed, ix: &Instruction) {
        self.cu.push(l.compute_units);
        self.tx_bytes.push(l.tx_bytes);
        self.ix_data_bytes = ix.data.len();
    }
    fn json(&self, name: &str) -> String {
        let min = self.cu.iter().min().unwrap();
        let max = self.cu.iter().max().unwrap();
        let mean = self.cu.iter().sum::<u64>() / self.cu.len() as u64;
        let tx = self.tx_bytes.iter().max().unwrap();
        format!(
            "    {{\"action\": \"{name}\", \"samples\": {}, \"cuMin\": {min}, \"cuMean\": {mean}, \"cuMax\": {max}, \"ixDataBytes\": {}, \"txBytes\": {tx}}}",
            self.cu.len(),
            self.ix_data_bytes
        )
    }
}

#[test]
fn benchmarks() {
    let (mut svm, payer) = setup();
    let mut out = Vec::new();

    // Initialize (no PQ signature).
    let mut init = Series::default();
    for seed in 100..110u8 {
        let v = Vault::new([seed; 32]);
        let ix = v.initialize_ix(&payer.pubkey());
        let l = send(&mut svm, &payer, &[ix.clone()]).unwrap();
        init.push(l, &ix);
    }
    out.push(init.json("initialize"));

    // TransferSol over 62 leaves of one tree.
    let mut vault = Vault::new([42; 32]);
    send(&mut svm, &payer, &[vault.initialize_ix(&payer.pubkey())]).unwrap();
    svm.airdrop(&vault.wallet, 1_000_000_000_000).unwrap();
    let dest = Keypair::new().pubkey();
    svm.airdrop(&dest, 1_000_000_000).unwrap();
    let mut sol = Series::default();
    for leaf in 0..62u32 {
        let ix = vault.transfer_sol_ix(leaf, 0, &dest, 1_000 + leaf as u64);
        sol.push(send(&mut svm, &payer, &[ix.clone()]).unwrap(), &ix);
    }
    out.push(sol.json("transfer_sol"));

    // Rotate with the reserved leaf.
    let mut rot = Series::default();
    let (ix, next) = vault.rotate_root_ix(63, 0);
    rot.push(send(&mut svm, &payer, &[ix.clone()]).unwrap(), &ix);
    vault.keys = next;

    // TransferToken over 30 leaves of the second tree.
    let mint = CreateMint::new(&mut svm, &payer).decimals(6).send().unwrap();
    let source = CreateAssociatedTokenAccount::new(&mut svm, &payer, &mint)
        .owner(&vault.wallet)
        .send()
        .unwrap();
    let recipient = Keypair::new().pubkey();
    let destination = CreateAssociatedTokenAccount::new(&mut svm, &payer, &mint)
        .owner(&recipient)
        .send()
        .unwrap();
    MintTo::new(&mut svm, &payer, &mint, &source, 1_000_000_000).send().unwrap();
    let mut tok = Series::default();
    for leaf in 0..30u32 {
        let ix = vault.transfer_token_ix(leaf, 0, &source, &mint, &destination, 1 + leaf as u64, 6, &TOKEN_PROGRAM);
        tok.push(send(&mut svm, &payer, &[ix.clone()]).unwrap(), &ix);
    }
    out.push(tok.json("transfer_token"));

    // Execute: system transfer CPI over 30 leaves.
    let mut exe = Series::default();
    for leaf in 30..60u32 {
        let mut data = 2u32.to_le_bytes().to_vec();
        data.extend_from_slice(&(10_000 + leaf as u64).to_le_bytes());
        let inner = Instruction {
            program_id: SYSTEM_PROGRAM,
            accounts: vec![AccountMeta::new(vault.wallet, true), AccountMeta::new(dest, false)],
            data,
        };
        let ix = vault.execute_ix(leaf, 0, &inner);
        exe.push(send(&mut svm, &payer, &[ix.clone()]).unwrap(), &ix);
    }
    out.push(exe.json("execute_system_transfer"));

    // More rotations to get several samples.
    for _ in 0..9 {
        let (ix, next) = vault.rotate_root_ix(63, 0);
        rot.push(send(&mut svm, &payer, &[ix.clone()]).unwrap(), &ix);
        vault.keys = next;
    }
    out.push(rot.json("rotate"));

    // Hybrid mode: guardian = fee payer (one account-index byte).
    let mut hv = Vault::new([43; 32]);
    send(&mut svm, &payer, &[hv.initialize_ix(&payer.pubkey())]).unwrap();
    svm.airdrop(&hv.wallet, 1_000_000_000_000).unwrap();
    let g = payer.pubkey();
    let mut sg = Series::default();
    let ix = with_signer(hv.set_guardian_ix(0, 0, g.as_array()), &g);
    sg.push(send(&mut svm, &payer, &[ix.clone()]).unwrap(), &ix);
    let mut hyb = Series::default();
    for leaf in 1..31u32 {
        let ix = with_signer(hv.transfer_sol_ix(leaf, 0, &dest, 2_000 + leaf as u64), &g);
        hyb.push(send(&mut svm, &payer, &[ix.clone()]).unwrap(), &ix);
    }
    out.push(hyb.json("transfer_sol_hybrid_guardian_is_fee_payer"));
    // Hybrid with a separate guardian key (+1 key, +1 signature).
    let guardian = Keypair::new();
    let gk = guardian.pubkey();
    let ix = with_signer(with_signer(hv.set_guardian_ix(31, 0, gk.as_array()), &g), &gk);
    sg.push(send_with_signers(&mut svm, &payer, &[ix.clone()], &[&guardian]).unwrap(), &ix);
    let mut hyb2 = Series::default();
    for leaf in 32..62u32 {
        let ix = with_signer(hv.transfer_sol_ix(leaf, 0, &dest, 3_000 + leaf as u64), &gk);
        hyb2.push(send_with_signers(&mut svm, &payer, &[ix.clone()], &[&guardian]).unwrap(), &ix);
    }
    out.push(hyb2.json("transfer_sol_hybrid_separate_guardian"));
    out.push(sg.json("set_guardian"));
    let (ix, next) = hv.rotate_root_ix(63, 0);
    send_with_signers(&mut svm, &payer, &[with_signer(ix, &gk)], &[&guardian]).unwrap();
    hv.keys = next;
    let _ = hv;

    // Governance: PQ wallet as loader-v3 upgrade authority.
    let gov = Vault::new([44; 32]);
    send(&mut svm, &payer, &[gov.initialize_ix(&payer.pubkey())]).unwrap();
    let deployer = Keypair::new();
    svm.airdrop(&deployer.pubkey(), 100_000_000_000).unwrap();
    let program = Keypair::new();
    let programdata = loader_v3::deploy(&mut svm, &payer, &program, &deployer, &loader_v3::governed_so("v1"));
    send_with_signers(
        &mut svm,
        &payer,
        &[loader_v3::set_authority_ix(&programdata, &deployer.pubkey(), Some(&gov.wallet))],
        &[&deployer],
    )
    .unwrap();
    let mut upg = Series::default();
    for (i, release) in ["v2", "v1", "v2", "v1", "v2", "v1", "v2", "v1", "v2", "v1"].iter().enumerate() {
        let buffer = loader_v3::write_buffer(&mut svm, &payer, &deployer, &loader_v3::governed_so(release));
        send_with_signers(
            &mut svm,
            &payer,
            &[loader_v3::set_authority_ix(&buffer, &deployer.pubkey(), Some(&gov.wallet))],
            &[&deployer],
        )
        .unwrap();
        let inner = loader_v3::upgrade_ix(&program.pubkey(), &buffer, &payer.pubkey(), &gov.wallet);
        let ix = gov.execute_ix(i as u32, 0, &inner);
        upg.push(send(&mut svm, &payer, &[ix.clone()]).unwrap(), &ix);
        let slot = svm.get_sysvar::<solana_clock::Clock>().slot;
        svm.warp_to_slot(slot + 1);
    }
    out.push(upg.json("execute_loader_v3_upgrade"));
    let mut seta = Series::default();
    let ix = gov.execute_ix(20, 0, &loader_v3::set_authority_ix(&programdata, &gov.wallet, Some(&deployer.pubkey())));
    seta.push(send(&mut svm, &payer, &[ix.clone()]).unwrap(), &ix);
    out.push(seta.json("execute_loader_v3_set_authority"));

    let mut json = String::new();
    writeln!(json, "{{").unwrap();
    writeln!(json, "  \"runtime\": \"LiteSVM 0.18.4 (Agave 4.3 SVM)\",").unwrap();
    writeln!(json, "  \"protocol\": \"v2 (domain-separated tweakable hash, randomized wallet-bound intents, hybrid guardian)\",").unwrap();
    writeln!(json, "  \"packetLimitBytes\": 1232,").unwrap();
    writeln!(json, "  \"signatureBytes\": {},", pq_xmss::SIG_BYTES).unwrap();
    writeln!(json, "  \"authPathBytes\": {},", pq_xmss::AUTH_PATH_BYTES).unwrap();
    writeln!(json, "  \"results\": [\n{}\n  ]", out.join(",\n")).unwrap();
    writeln!(json, "}}").unwrap();
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/benchmarks.json");
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, &json).unwrap();
    println!("{json}");
}

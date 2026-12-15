//! On-chain cost of HSS/LMS verification (HSM feasibility study, gap 8).
//! Writes `docs/lms-benchmarks.json`. Runs the RFC 8554 / RFC 9858 vectors
//! and seeded signatures from the reference signer through
//! `programs/lms-bench` in LiteSVM, as v1 transactions with the maximum
//! 1.4M compute-unit limit.
#![cfg(not(feature = "n24"))]

use lms_verify::signer::{HssKey, LmsKey};
use lms_verify::{LmsParams, OtsParams};
use pq_wallet_tests::*;
use solana_address::Address;
use solana_instruction::Instruction;
use solana_signer::Signer;
use std::fmt::Write as _;
use std::path::PathBuf;

const BENCH_ID: Address = Address::from_str_const("LmsBench11111111111111111111111111111111111");

fn ix(pk: &[u8], msg: &[u8], sig: &[u8]) -> Instruction {
    let mut data = (pk.len() as u16).to_le_bytes().to_vec();
    data.extend_from_slice(pk);
    data.extend_from_slice(&(msg.len() as u16).to_le_bytes());
    data.extend_from_slice(msg);
    data.extend_from_slice(sig);
    Instruction { program_id: BENCH_ID, accounts: vec![], data }
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

struct Row {
    name: String,
    params: String,
    cu: Vec<u64>,
    sig_bytes: usize,
    pk_bytes: usize,
    tx_bytes: usize,
}

impl Row {
    fn json(&self) -> String {
        if self.cu.is_empty() {
            return format!(
                "    {{\"case\": \"{}\", \"params\": \"{}\", \"samples\": 0, \"fitsV1\": false, \"signatureBytes\": {}, \"publicKeyBytes\": {}, \"txBytes\": {}}}",
                self.name, self.params, self.sig_bytes, self.pk_bytes, self.tx_bytes
            );
        }
        let mut s = self.cu.clone();
        s.sort_unstable();
        let n = s.len();
        let mean = s.iter().sum::<u64>() / n as u64;
        format!(
            "    {{\"case\": \"{}\", \"params\": \"{}\", \"samples\": {n}, \"cuMin\": {}, \"cuMean\": {mean}, \"cuMax\": {}, \"signatureBytes\": {}, \"publicKeyBytes\": {}, \"txBytes\": {}}}",
            self.name, self.params, s[0], s[n - 1], self.sig_bytes, self.pk_bytes, self.tx_bytes
        )
    }
}

fn key(lms: u32, ots: u32, tag: u8) -> LmsKey {
    let m = LmsParams::from_id(lms).unwrap().m;
    let seed: Vec<u8> = pq_xmss::sha256v(&[b"bench-seed", &[tag]])[..m].to_vec();
    let id: [u8; 16] = pq_xmss::sha256v(&[b"bench-I", &[tag]])[..16].try_into().unwrap();
    LmsKey::generate(lms, ots, id, &seed)
}

fn c_for(q: u32, n: usize, tag: u8) -> Vec<u8> {
    pq_xmss::sha256v(&[b"bench-C", &q.to_be_bytes(), &[tag]])[..n].to_vec()
}

#[test]
fn lms_verification_cost() {
    let (mut svm, payer) = setup();
    let so = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/deploy/lms_bench.so");
    svm.add_program_from_file(BENCH_ID, &so).expect("build lms-bench (scripts/build-program.sh)");
    let mut rows = Vec::new();
    let mut run = |svm: &mut litesvm::LiteSVM, pk: &[u8], msg: &[u8], sig: &[u8]| -> Landed {
        send_v1_cu(svm, &payer, &[ix(pk, msg, sig)], &[], 1_400_000).expect("verifies on chain").0
    };

    // RFC vectors.
    let doc: serde_json::Value =
        serde_json::from_str(include_str!("../../../crates/lms-verify/tests/vectors.json")).unwrap();
    for v in doc["vectors"].as_array().unwrap() {
        let (pk, msg, sig) = (hex(v["publicKey"].as_str().unwrap()), hex(v["message"].as_str().unwrap()), hex(v["signature"].as_str().unwrap()));
        let size = v1_size(&payer.pubkey(), &[ix(&pk, &msg, &sig)]);
        if size > V1_PACKET_LIMIT {
            rows.push(Row {
                name: v["name"].as_str().unwrap().into(),
                params: v["source"].as_str().unwrap().split('(').nth(1).unwrap_or("").trim_end_matches(')').into(),
                cu: vec![],
                sig_bytes: sig.len(),
                pk_bytes: pk.len(),
                tx_bytes: size,
            });
            continue;
        }
        let l = run(&mut svm, &pk, &msg, &sig);
        rows.push(Row {
            name: v["name"].as_str().unwrap().into(),
            params: v["source"].as_str().unwrap().split('(').nth(1).unwrap_or("").trim_end_matches(')').into(),
            cu: vec![l.compute_units],
            sig_bytes: sig.len(),
            pk_bytes: pk.len(),
            tx_bytes: l.tx_bytes,
        });
        // A bad signature must fail on chain too.
        let mut bad = sig.clone();
        let last = bad.len() - 1;
        bad[last] ^= 1;
        assert!(send_v1_cu(&mut svm, &payer, &[ix(&pk, &msg, &bad)], &[], 1_400_000).is_err());
    }

    // Seeded HSS L = 1 keys, 16 signatures each over 32-byte intent digests.
    for (lms, ots, label) in [
        (0x0b, 8, "LMS_SHA256_M24_H10 / LMOTS_SHA256_N24_W8"),
        (0x0b, 7, "LMS_SHA256_M24_H10 / LMOTS_SHA256_N24_W4"),
        (6, 4, "LMS_SHA256_M32_H10 / LMOTS_SHA256_N32_W8"),
        (6, 3, "LMS_SHA256_M32_H10 / LMOTS_SHA256_N32_W4"),
    ] {
        let tag = (lms * 16 + ots) as u8;
        let hss = HssKey { levels: vec![key(lms, ots, tag)] };
        let pk = hss.public_key();
        let n = OtsParams::from_id(ots).unwrap().n;
        let mut row = Row { name: format!("hss-l1-{lms:x}-{ots}"), params: format!("HSS L=1, {label}"), cu: vec![], sig_bytes: 0, pk_bytes: pk.len(), tx_bytes: 0 };
        for q in 0..16u32 {
            let msg = pq_xmss::sha256v(&[b"intent", &q.to_le_bytes()]);
            let sig = hss.sign(&[], q, &c_for(q, n, tag), &msg);
            let l = run(&mut svm, &pk, &msg, &sig);
            row.cu.push(l.compute_units);
            row.sig_bytes = sig.len();
            row.tx_bytes = row.tx_bytes.max(l.tx_bytes);
        }
        rows.push(row);
    }

    // HSS L = 2 at both levels (2^20 signatures per key): an offline root
    // tree certifying online signing trees, as in HSM deployments.
    for (ots, tag_top, tag_bottom, label) in [(8u32, 1u8, 2u8, "W8"), (7, 3, 4, "W4")] {
        let hss = HssKey { levels: vec![key(0x0b, ots, tag_top), key(0x0b, ots, tag_bottom)] };
        let pk = hss.public_key();
        let mut row = Row {
            name: format!("hss-l2-m24-h10-{}", label.to_lowercase()),
            params: format!("HSS L=2, LMS_SHA256_M24_H10 / LMOTS_SHA256_N24_{label} at both levels"),
            cu: vec![],
            sig_bytes: 0,
            pk_bytes: pk.len(),
            tx_bytes: 0,
        };
        for q in 0..4u32 {
            let msg = pq_xmss::sha256v(&[b"intent-l2", &q.to_le_bytes()]);
            let sig = hss.sign(&[(0, c_for(1000, 24, tag_top))], q, &c_for(q, 24, tag_bottom), &msg);
            let l = run(&mut svm, &pk, &msg, &sig);
            row.cu.push(l.compute_units);
            row.sig_bytes = sig.len();
            row.tx_bytes = row.tx_bytes.max(l.tx_bytes);
        }
        rows.push(row);
    }

    let mut json = String::from("{\n");
    let _ = writeln!(json, "  \"generator\": \"tests/integration/tests/lms_bench.rs\",");
    let _ = writeln!(json, "  \"runtime\": \"LiteSVM 0.18.4 (Agave 4.3 SVM)\",");
    let elf = std::fs::read(&so).unwrap();
    let sha: String = pq_xmss::sha256v(&[&elf]).iter().map(|b| format!("{b:02x}")).collect();
    let _ = writeln!(json, "  \"programElf\": \"target/deploy/lms_bench.so\",");
    let _ = writeln!(json, "  \"programSha256\": \"{sha}\",");
    let _ = writeln!(json, "  \"transaction\": \"v1, compute-unit limit 1,400,000; instruction data = u16 pk_len || public key || u16 msg_len || 32-byte message || signature\",");
    let _ = writeln!(json, "  \"deterministic\": true,");
    json.push_str("  \"results\": [\n");
    json.push_str(&rows.iter().map(Row::json).collect::<Vec<_>>().join(",\n"));
    json.push_str("\n  ]\n}\n");
    std::fs::write(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs/lms-benchmarks.json"), &json).unwrap();
    println!("{json}");
}

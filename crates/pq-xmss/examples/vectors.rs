//! Emit cross-language test vectors consumed by the TypeScript SDK tests.
//!
//! cargo run -p pq-xmss --features signer --example vectors > packages/sdk/test/vectors.json

use pq_xmss::{signer::XmssKeypair, *};

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn main() {
    let mut master = [0u8; 32];
    for (i, b) in master.iter_mut().enumerate() {
        *b = i as u8;
    }
    let program_id = [0xabu8; 32];
    let state = [0xcdu8; 32];
    let wallet = [0xefu8; 32];
    let mut cases = Vec::new();
    for (epoch, leaf, expiry, tag) in [(0u32, 0u32, 0u64, 1u8), (0, 5, 123_456, 2), (3, 63, u64::MAX, 4), (1, 17, 42, 5)] {
        let kp = XmssKeypair::from_master_seed(&master, epoch, &program_id);
        let body: [&[u8]; 2] = [&[0x42u8; 32], &1_000_000u64.to_le_bytes()];
        let flat_body = [&[0x42u8; 32][..], &1_000_000u64.to_le_bytes()].concat();
        let randomizer = kp.randomizer(leaf, &[&program_id, &state, &wallet, &expiry.to_le_bytes(), &[tag], &flat_body]);
        let digest = message_digest(&randomizer, &program_id, &state, &wallet, epoch, leaf, expiry, tag, &body).unwrap();
        let sig = kp.sign(leaf, &digest);
        let path = kp.auth_path(leaf);
        assert!(verify(&kp.root(), &kp.ctx, leaf, &digest, &sig, &path));
        let a = adrs(adrs_type::WOTS_HASH, 7, 9, 0, epoch, leaf, 0);
        cases.push(format!(
            "    {{\"epoch\": {epoch}, \"leaf\": {leaf}, \"expirySlot\": \"{expiry}\", \"tag\": {tag}, \
\"bodyHex\": \"{}\", \"randomizer\": \"{}\", \"pubSeed\": \"{}\", \"tweakSeed\": \"{}\", \"adrsChain7Step9\": \"{}\", \
\"root\": \"{}\", \"leafNode\": \"{}\", \"digest\": \"{}\", \
\"digits\": {:?}, \"signature\": \"{}\", \"authPath\": \"{}\"}}",
            hex(&flat_body),
            hex(&randomizer),
            hex(&kp.pub_seed),
            hex(&kp.ctx.seed),
            hex(&a),
            hex(&kp.root()),
            hex(&kp.leaf(leaf)),
            hex(&digest),
            base_w_with_checksum(&digest).to_vec(),
            hex(&sig),
            hex(&path),
        ));
    }
    println!("{{");
    println!("  \"version\": 2,");
    println!("  \"masterSeed\": \"{}\",", hex(&master));
    println!("  \"programId\": \"{}\",", hex(&program_id));
    println!("  \"state\": \"{}\",", hex(&state));
    println!("  \"wallet\": \"{}\",", hex(&wallet));
    println!("  \"cases\": [\n{}\n  ]", cases.join(",\n"));
    println!("}}");
}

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
    let mut cases = Vec::new();
    for (epoch, leaf, expiry, tag) in [(0u32, 0u32, 0u64, 1u8), (0, 5, 123_456, 2), (3, 63, u64::MAX, 4)] {
        let kp = XmssKeypair::from_master_seed(&master, epoch);
        let body: [&[u8]; 2] = [&[0x42u8; 32], &1_000_000u64.to_le_bytes()];
        let digest = message_digest(&program_id, &state, epoch, leaf, expiry, tag, &body).unwrap();
        let sig = kp.sign(leaf, &digest);
        let path = kp.auth_path(leaf);
        assert!(verify(&kp.root(), &kp.pub_seed, leaf, &digest, &sig, &path));
        cases.push(format!(
            "    {{\"epoch\": {epoch}, \"leaf\": {leaf}, \"expirySlot\": \"{expiry}\", \"tag\": {tag}, \
\"bodyHex\": \"{}\", \"pubSeed\": \"{}\", \"root\": \"{}\", \"leafNode\": \"{}\", \"digest\": \"{}\", \
\"digits\": {:?}, \"signature\": \"{}\", \"authPath\": \"{}\"}}",
            hex(&[&[0x42u8; 32][..], &1_000_000u64.to_le_bytes()].concat()),
            hex(&kp.pub_seed),
            hex(&kp.root()),
            hex(&kp.leaf(leaf)),
            hex(&digest),
            base_w_with_checksum(&digest).to_vec(),
            hex(&sig),
            hex(&path),
        ));
    }
    println!("{{");
    println!("  \"masterSeed\": \"{}\",", hex(&master));
    println!("  \"programId\": \"{}\",", hex(&program_id));
    println!("  \"state\": \"{}\",", hex(&state));
    println!("  \"cases\": [\n{}\n  ]", cases.join(",\n"));
    println!("}}");
}

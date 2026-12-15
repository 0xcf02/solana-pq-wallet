//! Cross-language v1 transaction vectors: Rust `solana-message` compiles the
//! messages, LiteSVM executes the first one, and the TypeScript encoder in
//! `packages/sdk/src/tx-format.ts` must reproduce every message byte for byte
//! (`packages/sdk/test/tx-format.test.ts`).
#![cfg(not(feature = "n24"))]

use pq_wallet_tests::*;
use solana_instruction::{AccountMeta, Instruction};
use solana_message::v1;
use solana_signer::Signer;

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn ix_json(ix: &Instruction) -> String {
    let keys: Vec<String> = ix
        .accounts
        .iter()
        .map(|m| format!("{{\"pubkey\": \"{}\", \"isSigner\": {}, \"isWritable\": {}}}", m.pubkey, m.is_signer, m.is_writable))
        .collect();
    format!("{{\"programId\": \"{}\", \"keys\": [{}], \"dataHex\": \"{}\"}}", ix.program_id, keys.join(", "), hex(&ix.data))
}

#[test]
fn v1_vectors() {
    let (mut svm, payer) = setup();
    let vault = Vault::new([90; 32]);
    send(&mut svm, &payer, &[vault.initialize_ix(&payer.pubkey())]).unwrap();
    svm.airdrop(&vault.wallet, 1_000_000_000).unwrap();
    let dest = det_keypair(91).pubkey();
    let guardian = det_keypair(92);
    let blockhash = svm.latest_blockhash();

    let a = vec![vault.transfer_sol_ix(0, EXP, &dest, 1_000_000)];
    let cfg_a = v1::TransactionConfig::empty().with_compute_unit_limit(400_000).with_loaded_accounts_data_size_limit(256 * 1024);
    let msg_a = v1::Message::try_compile_with_config(&payer.pubkey(), &a, blockhash, cfg_a).unwrap();

    let mut extra = with_signer(vault.transfer_sol_ix(1, EXP, &dest, 2_000_000), &guardian.pubkey());
    extra.accounts.push(AccountMeta::new_readonly(det_keypair(93).pubkey(), false));
    let memo = Instruction {
        program_id: solana_address::Address::from_str_const("MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr"),
        accounts: vec![AccountMeta::new_readonly(guardian.pubkey(), true)],
        data: b"pq".to_vec(),
    };
    let b = vec![extra, memo];
    let cfg_b = v1::TransactionConfig::empty()
        .with_priority_fee(12_345)
        .with_compute_unit_limit(600_000)
        .with_loaded_accounts_data_size_limit(1 << 20)
        .with_heap_size(64 * 1024);
    let msg_b = v1::Message::try_compile_with_config(&payer.pubkey(), &b, blockhash, cfg_b).unwrap();

    // The first vector is executable: LiteSVM accepts it as a v1 transaction.
    let tx = solana_transaction::versioned::VersionedTransaction::try_new(
        solana_message::VersionedMessage::V1(msg_a.clone()),
        &[&payer],
    )
    .unwrap();
    svm.send_transaction(tx).expect("LiteSVM executes the v1 vector");

    let case = |name: &str, ixs: &[Instruction], cfg: &str, msg: &v1::Message| {
        format!(
            "    {{\"name\": \"{name}\", \"feePayer\": \"{}\", \"recentBlockhash\": \"{blockhash}\", \"config\": {cfg}, \"instructions\": [{}], \"messageHex\": \"{}\"}}",
            payer.pubkey(),
            ixs.iter().map(ix_json).collect::<Vec<_>>().join(", "),
            hex(&msg.serialize())
        )
    };
    let json = format!(
        "{{\n  \"generator\": \"tests/integration/tests/tx_v1_vectors.rs (solana-message 4.6 v1::Message)\",\n  \"vectors\": [\n{},\n{}\n  ]\n}}\n",
        case("pq-transfer", &a, "{\"computeUnitLimit\": 400000, \"loadedAccountsDataSizeLimit\": 262144}", &msg_a),
        case("hybrid-transfer-and-memo", &b, "{\"priorityFeeLamports\": \"12345\", \"computeUnitLimit\": 600000, \"loadedAccountsDataSizeLimit\": 1048576, \"heapSize\": 65536}", &msg_b),
    );
    std::fs::write(std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../packages/sdk/test/tx-v1-vectors.json"), json).unwrap();
}

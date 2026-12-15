//! End-to-end tests of the PQ Wallet program running on LiteSVM.
//!
//! Run: `cargo build-sbf --manifest-path programs/pq-wallet/Cargo.toml --sbf-out-dir target/deploy`
//! then `cargo test -p pq-wallet-tests --release -- --nocapture`.

use litesvm_token::{
    get_spl_account, CreateAssociatedTokenAccount,
    CreateMint, MintTo,
};
use pq_wallet_tests::*;
use spl_token_interface::state::Account as TokenAccount;
use solana_address::Address;
use solana_instruction::{AccountMeta, Instruction};
use solana_keypair::Keypair;
use solana_signer::Signer;

const SOL: u64 = 1_000_000_000;

fn init_vault(svm: &mut litesvm::LiteSVM, payer: &Keypair, seed: u8) -> Vault {
    let vault = Vault::new([seed; 32]);
    send(svm, payer, &[vault.initialize_ix(&payer.pubkey())]).unwrap();
    // Fund the persistent wallet address with plain SOL transfers.
    svm.airdrop(&vault.wallet, 10 * SOL).unwrap();
    vault
}

fn system_transfer(from: &Address, to: &Address, lamports: u64) -> Instruction {
    let mut data = 2u32.to_le_bytes().to_vec();
    data.extend_from_slice(&lamports.to_le_bytes());
    Instruction {
        program_id: SYSTEM_PROGRAM,
        accounts: vec![AccountMeta::new(*from, true), AccountMeta::new(*to, false)],
        data,
    }
}

#[test]
fn initialize_creates_state_bound_to_first_root() {
    let (mut svm, payer) = setup();
    let vault = Vault::new([1; 32]);
    let landed = send(&mut svm, &payer, &[vault.initialize_ix(&payer.pubkey())]).unwrap();
    let st = read_state(&svm, &vault.state);
    assert_eq!(st.epoch, 0);
    assert_eq!(st.spent, 0);
    assert_eq!(st.actions, 0);
    assert_eq!(st.root, vault.keys.root());
    assert_eq!(st.pub_seed, vault.keys.pub_seed);
    assert_eq!(st.vault_id, vault.vault_id);
    assert_eq!(st.guardian, [0u8; 32], "hybrid mode is off after initialization");
    println!("initialize: {} CU, {} bytes", landed.compute_units, landed.tx_bytes);

    // A second initialization of the same vault id must fail.
    assert_custom(send(&mut svm, &payer, &[vault.initialize_ix(&payer.pubkey())]), err::ALREADY_INITIALIZED);
}

#[test]
fn initialize_survives_prefunded_state_griefing() {
    let (mut svm, payer) = setup();
    let vault = Vault::new([2; 32]);
    // An attacker funds the state PDA before initialization, which would make
    // a plain system `CreateAccount` fail with `AccountAlreadyInUse`.
    let griefing = svm.minimum_balance_for_rent_exemption(0);
    svm.airdrop(&vault.state, griefing).unwrap();
    send(&mut svm, &payer, &[vault.initialize_ix(&payer.pubkey())]).unwrap();
    assert_eq!(read_state(&svm, &vault.state).root, vault.keys.root());
    assert_eq!(svm.get_balance(&vault.state).unwrap(), svm.minimum_balance_for_rent_exemption(STATE_LEN));
}

#[test]
fn multiple_pq_spends_from_one_persistent_address() {
    let (mut svm, payer) = setup();
    let vault = init_vault(&mut svm, &payer, 3);
    let dest = Keypair::new().pubkey();
    let start = svm.get_balance(&vault.wallet).unwrap();
    for leaf in 0..8u32 {
        let landed =
            send(&mut svm, &payer, &[vault.transfer_sol_ix(leaf, EXP, &dest, SOL / 10)]).unwrap();
        assert!(landed.tx_bytes < 1232);
        let st = read_state(&svm, &vault.state);
        assert_eq!(st.spent, (1u64 << (leaf + 1)) - 1, "bitmask after leaf {leaf}");
        assert_eq!(st.actions, (leaf + 1) as u64);
    }
    assert_eq!(svm.get_balance(&dest).unwrap(), 8 * SOL / 10);
    assert_eq!(svm.get_balance(&vault.wallet).unwrap(), start - 8 * SOL / 10);
}

#[test]
fn out_of_order_leaves_are_accepted_once() {
    let (mut svm, payer) = setup();
    let vault = init_vault(&mut svm, &payer, 4);
    let dest = Keypair::new().pubkey();
    for leaf in [17u32, 3, 42] {
        send(&mut svm, &payer, &[vault.transfer_sol_ix(leaf, EXP, &dest, 1_000_000)]).unwrap();
    }
    assert_eq!(read_state(&svm, &vault.state).spent, (1 << 17) | (1 << 3) | (1 << 42));
}

#[test]
fn replaying_a_spent_leaf_is_rejected() {
    let (mut svm, payer) = setup();
    let vault = init_vault(&mut svm, &payer, 5);
    let dest = Keypair::new().pubkey();
    let ix = vault.transfer_sol_ix(0, EXP, &dest, SOL);
    send(&mut svm, &payer, &[ix.clone()]).unwrap();

    // 1. Byte-identical replay in a new transaction (new blockhash, other fee payer).
    let relayer = Keypair::new();
    svm.airdrop(&relayer.pubkey(), SOL).unwrap();
    assert_custom(send(&mut svm, &relayer, &[ix]), err::LEAF_ALREADY_SPENT);

    // 2. A fresh, validly signed message that reuses leaf 0.
    let ix2 = vault.transfer_sol_ix(0, EXP, &dest, 2 * SOL);
    assert_custom(send(&mut svm, &payer, &[ix2]), err::LEAF_ALREADY_SPENT);

    // (Two PQ-authorized instructions never fit in one 1,232-byte transaction,
    // so a same-transaction double use is impossible by construction.)
    assert_eq!(svm.get_balance(&dest).unwrap(), SOL);
    assert_eq!(read_state(&svm, &vault.state).spent, 0b1);
}

#[test]
fn tampered_intents_fail_signature_verification() {
    let (mut svm, payer) = setup();
    let vault = init_vault(&mut svm, &payer, 6);
    let dest = Keypair::new().pubkey();
    let thief = Keypair::new().pubkey();

    // Amount changed after signing.
    let mut ix = vault.transfer_sol_ix(0, EXP, &dest, SOL);
    let n = ix.data.len();
    ix.data[n - 8..].copy_from_slice(&(5 * SOL).to_le_bytes());
    assert_custom(send(&mut svm, &payer, &[ix]), err::INVALID_SIGNATURE);

    // Destination swapped by a malicious relayer.
    let mut ix = vault.transfer_sol_ix(0, EXP, &dest, SOL);
    ix.accounts[2].pubkey = thief;
    assert_custom(send(&mut svm, &payer, &[ix]), err::INVALID_SIGNATURE);

    // Leaf index changed (signature belongs to leaf 0).
    let mut ix = vault.transfer_sol_ix(0, EXP, &dest, SOL);
    ix.data[1..5].copy_from_slice(&1u32.to_le_bytes());
    assert_custom(send(&mut svm, &payer, &[ix]), err::INVALID_SIGNATURE);

    // One flipped bit in the WOTS+ signature.
    let mut ix = vault.transfer_sol_ix(0, EXP, &dest, SOL);
    ix.data[100] ^= 1;
    assert_custom(send(&mut svm, &payer, &[ix]), err::INVALID_SIGNATURE);

    // One flipped bit in the Merkle path.
    let mut ix = vault.transfer_sol_ix(0, EXP, &dest, SOL);
    ix.data[13 + 16 + 560 + 5] ^= 1;
    assert_custom(send(&mut svm, &payer, &[ix]), err::INVALID_SIGNATURE);

    // One flipped bit in the message randomizer R.
    let mut ix = vault.transfer_sol_ix(0, EXP, &dest, SOL);
    ix.data[13 + 3] ^= 1;
    assert_custom(send(&mut svm, &payer, &[ix]), err::INVALID_SIGNATURE);

    // A signature from another vault's tree.
    let other = Vault::new([66; 32]);
    let mut ix = other.transfer_sol_ix(0, EXP, &dest, SOL);
    ix.accounts[0].pubkey = vault.state;
    ix.accounts[1].pubkey = vault.wallet;
    assert_custom(send(&mut svm, &payer, &[ix]), err::INVALID_SIGNATURE);

    // Out-of-range leaf.
    let mut ix = vault.transfer_sol_ix(0, EXP, &dest, SOL);
    ix.data[1..5].copy_from_slice(&64u32.to_le_bytes());
    assert_custom(send(&mut svm, &payer, &[ix]), err::INVALID_LEAF_INDEX);

    // Nothing moved, no leaf burned.
    assert_eq!(svm.get_balance(&thief), None);
    assert_eq!(read_state(&svm, &vault.state).spent, 0);
    // The honest intent still works afterwards.
    send(&mut svm, &payer, &[vault.transfer_sol_ix(0, EXP, &dest, SOL)]).unwrap();
}

#[test]
fn wrong_wallet_or_state_accounts_are_rejected() {
    let (mut svm, payer) = setup();
    let vault = init_vault(&mut svm, &payer, 7);
    let other = init_vault(&mut svm, &payer, 8);
    let dest = Keypair::new().pubkey();

    // Valid signature for `vault`, but the wallet of `other` is passed.
    let mut ix = vault.transfer_sol_ix(0, EXP, &dest, SOL);
    ix.accounts[1].pubkey = other.wallet;
    assert_custom(send(&mut svm, &payer, &[ix]), err::INVALID_WALLET_ACCOUNT);

    // A fake state account not owned by the program.
    let mut ix = vault.transfer_sol_ix(0, EXP, &dest, SOL);
    ix.accounts[0].pubkey = payer.pubkey();
    assert_custom(send(&mut svm, &payer, &[ix]), err::INVALID_STATE_ACCOUNT);

    // A fake system program.
    let mut ix = vault.transfer_sol_ix(0, EXP, &dest, SOL);
    ix.accounts[3].pubkey = TOKEN_PROGRAM;
    assert_custom(send(&mut svm, &payer, &[ix]), err::INVALID_PROGRAM);
}

#[test]
fn expired_intents_are_rejected() {
    let (mut svm, payer) = setup();
    let vault = init_vault(&mut svm, &payer, 9);
    let dest = Keypair::new().pubkey();
    svm.airdrop(&dest, SOL).unwrap();
    svm.warp_to_slot(100);
    send(&mut svm, &payer, &[vault.transfer_sol_ix(0, 150, &dest, 1)]).unwrap();
    let late = vault.transfer_sol_ix(1, 150, &dest, 1);
    svm.warp_to_slot(151);
    assert_custom(send(&mut svm, &payer, &[late]), err::SIGNATURE_EXPIRED);
}

#[test]
fn spl_token_transfer_via_pq_signature() {
    let (mut svm, payer) = setup();
    let vault = init_vault(&mut svm, &payer, 10);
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

    let ix = vault.transfer_token_ix(0, EXP, &source, &mint, &destination, 250_000_000, 6, &TOKEN_PROGRAM);
    let landed = send(&mut svm, &payer, &[ix]).unwrap();
    println!("transfer_token: {} CU, {} bytes", landed.compute_units, landed.tx_bytes);

    let src: TokenAccount = get_spl_account(&svm, &source).unwrap();
    let dst: TokenAccount = get_spl_account(&svm, &destination).unwrap();
    assert_eq!(src.amount, 750_000_000);
    assert_eq!(dst.amount, 250_000_000);

    // Wrong decimals: the signature commits to 6, the relayer says 9.
    let mut ix = vault.transfer_token_ix(1, EXP, &source, &mint, &destination, 1, 6, &TOKEN_PROGRAM);
    let n = ix.data.len();
    ix.data[n - 1] = 9;
    assert_custom(send(&mut svm, &payer, &[ix]), err::INVALID_SIGNATURE);

    // Destination token account swapped.
    let thief = Keypair::new().pubkey();
    let thief_ata = CreateAssociatedTokenAccount::new(&mut svm, &payer, &mint)
        .owner(&thief)
        .send()
        .unwrap();
    let mut ix = vault.transfer_token_ix(1, EXP, &source, &mint, &destination, 1, 6, &TOKEN_PROGRAM);
    ix.accounts[4].pubkey = thief_ata;
    assert_custom(send(&mut svm, &payer, &[ix]), err::INVALID_SIGNATURE);

    // Replay of leaf 0.
    let ix = vault.transfer_token_ix(0, EXP, &source, &mint, &destination, 1, 6, &TOKEN_PROGRAM);
    assert_custom(send(&mut svm, &payer, &[ix]), err::LEAF_ALREADY_SPENT);
}

#[test]
fn execute_arbitrary_cpi_system_transfer() {
    let (mut svm, payer) = setup();
    let vault = init_vault(&mut svm, &payer, 11);
    let dest = Keypair::new().pubkey();
    let inner = system_transfer(&vault.wallet, &dest, 3 * SOL);
    let landed = send(&mut svm, &payer, &[vault.execute_ix(0, EXP, &inner)]).unwrap();
    println!("execute(system transfer): {} CU, {} bytes", landed.compute_units, landed.tx_bytes);
    assert_eq!(svm.get_balance(&dest).unwrap(), 3 * SOL);
}

#[test]
fn execute_arbitrary_cpi_token_approve_and_revoke() {
    let (mut svm, payer) = setup();
    let vault = init_vault(&mut svm, &payer, 12);
    let mint = CreateMint::new(&mut svm, &payer).decimals(0).send().unwrap();
    let source = CreateAssociatedTokenAccount::new(&mut svm, &payer, &mint)
        .owner(&vault.wallet)
        .send()
        .unwrap();
    MintTo::new(&mut svm, &payer, &mint, &source, 100).send().unwrap();
    let delegate = Keypair::new().pubkey();

    // SPL Token `Approve` (tag 4): [source w, delegate, owner s].
    let mut data = vec![4u8];
    data.extend_from_slice(&40u64.to_le_bytes());
    let approve = Instruction {
        program_id: TOKEN_PROGRAM,
        accounts: vec![
            AccountMeta::new(source, false),
            AccountMeta::new_readonly(delegate, false),
            AccountMeta::new_readonly(vault.wallet, true),
        ],
        data,
    };
    send(&mut svm, &payer, &[vault.execute_ix(0, EXP, &approve)]).unwrap();
    let acc: TokenAccount = get_spl_account(&svm, &source).unwrap();
    assert_eq!(acc.delegated_amount, 40);
    assert_eq!(Option::<Address>::from(acc.delegate), Some(delegate));

    // A relayer swaps the delegate: the signature covers every account.
    let mut tampered = vault.execute_ix(1, EXP, &approve);
    tampered.accounts[3 + 1].pubkey = Keypair::new().pubkey();
    assert_custom(send(&mut svm, &payer, &[tampered]), err::INVALID_SIGNATURE);

    // A relayer escalates a read-only account to writable: also covered.
    let mut tampered = vault.execute_ix(1, EXP, &approve);
    tampered.accounts[3 + 1].is_writable = true;
    // Layout: tag(1) leaf(4) expiry(8) R(16) sig(560) path(96) | n(1) | flags(n) ...
    let delegate_flag_at = 685 + 1 + 1;
    tampered.data[delegate_flag_at] = 0b01;
    assert_custom(send(&mut svm, &payer, &[tampered]), err::INVALID_SIGNATURE);

    // SPL Token `Revoke` (tag 5): [source w, owner s].
    let revoke = Instruction {
        program_id: TOKEN_PROGRAM,
        accounts: vec![AccountMeta::new(source, false), AccountMeta::new_readonly(vault.wallet, true)],
        data: vec![5],
    };
    send(&mut svm, &payer, &[vault.execute_ix(1, EXP, &revoke)]).unwrap();
    let acc: TokenAccount = get_spl_account(&svm, &source).unwrap();
    assert_eq!(acc.delegated_amount, 0);
}

#[test]
fn execute_rejects_self_cpi() {
    let (mut svm, payer) = setup();
    let vault = init_vault(&mut svm, &payer, 13);
    let inner = Instruction { program_id: PROGRAM_ID, accounts: vec![], data: vec![9] };
    assert_custom(send(&mut svm, &payer, &[vault.execute_ix(0, EXP, &inner)]), err::SELF_CPI_FORBIDDEN);
}

#[test]
fn reserved_leaf_rotation_keeps_the_address() {
    let (mut svm, payer) = setup();
    let mut vault = init_vault(&mut svm, &payer, 14);
    let dest = Keypair::new().pubkey();
    let wallet_before = vault.wallet;

    // Leaf 63 cannot be used for anything but Rotate.
    assert_custom(
        send(&mut svm, &payer, &[vault.transfer_sol_ix(63, EXP, &dest, 1)]),
        err::RESERVED_LEAF,
    );

    send(&mut svm, &payer, &[vault.transfer_sol_ix(0, EXP, &dest, SOL)]).unwrap();
    let old_ix = vault.transfer_sol_ix(1, EXP, &dest, SOL); // signed under epoch 0

    let (stage, confirm) = vault.rotate(&mut svm, &payer, 63, None).unwrap();
    println!("rotate: stage {} CU / {} B, confirm {} CU / {} B", stage.compute_units, stage.tx_bytes, confirm.compute_units, confirm.tx_bytes);

    let st = read_state(&svm, &vault.state);
    assert_eq!(st.epoch, 1);
    assert_eq!(st.spent, 1, "the confirming leaf 0 of the new tree is burned");
    assert_eq!(st.root, vault.keys.root());
    assert_eq!(st.vault_id, vault.vault_id, "vault id is stable across rotations");
    assert!(svm.get_account(&vault.pending).map_or(true, |a| a.lamports == 0), "pending account closed");

    // Signatures from the retired tree are dead, even for unspent leaves.
    assert_custom(send(&mut svm, &payer, &[old_ix]), err::INVALID_SIGNATURE);

    // The new tree spends from the same wallet address.
    send(&mut svm, &payer, &[vault.transfer_sol_ix(1, EXP, &dest, SOL)]).unwrap();
    assert_eq!(vault.wallet, wallet_before);
    assert_eq!(svm.get_balance(&dest).unwrap(), 2 * SOL);
}

#[test]
fn full_tree_lifecycle_63_spends_then_rotation() {
    let (mut svm, payer) = setup();
    let mut vault = init_vault(&mut svm, &payer, 15);
    let dest = Keypair::new().pubkey();
    for leaf in 0..63u32 {
        send(&mut svm, &payer, &[vault.transfer_sol_ix(leaf, EXP, &dest, 1_000_000)]).unwrap();
    }
    let st = read_state(&svm, &vault.state);
    assert_eq!(st.spent, u64::MAX >> 1);
    assert_eq!(st.actions, 63);
    // Every regular leaf is gone; only rotation remains possible.
    for leaf in [0u32, 31, 62] {
        assert_custom(
            send(&mut svm, &payer, &[vault.transfer_sol_ix(leaf, EXP, &dest, 1)]),
            err::LEAF_ALREADY_SPENT,
        );
    }
    vault.rotate(&mut svm, &payer, 63, None).unwrap();
    send(&mut svm, &payer, &[vault.transfer_sol_ix(5, EXP, &dest, 1_000_000)]).unwrap();
    let st = read_state(&svm, &vault.state);
    // 63 transfers + stage + confirm + 1 transfer; leaf 0 confirmed the new tree.
    assert_eq!((st.epoch, st.spent, st.actions), (1, 1 | 1 << 5, 66));
    assert_eq!(svm.get_balance(&dest).unwrap(), 64 * 1_000_000);
}

#[test]
fn instruction_data_must_be_exact() {
    let (mut svm, payer) = setup();
    let vault = init_vault(&mut svm, &payer, 16);
    let dest = Keypair::new().pubkey();
    let mut ix = vault.transfer_sol_ix(0, EXP, &dest, 1);
    ix.data.push(0);
    assert_custom(send(&mut svm, &payer, &[ix]), err::INVALID_INSTRUCTION);
    let mut ix = vault.transfer_sol_ix(0, EXP, &dest, 1);
    ix.data.truncate(300);
    assert_custom(send(&mut svm, &payer, &[ix]), err::INVALID_INSTRUCTION);
}

//! `TransferToken` with Token-2022 transfer hooks (protocol v3, gap 10).
//!
//! Builds a real Token-2022 mint with the `TransferHook` extension pointing
//! at `programs/test-transfer-hook`, whose `Execute` increments a counter in
//! a writable extra account. Before v3, `TransferToken` passed no hook
//! accounts, so a hooked mint always failed closed.

use pq_wallet_tests::*;
use solana_address::Address;
use solana_instruction::{AccountMeta, Instruction};
use solana_keypair::Keypair;
use solana_signer::Signer;
use std::path::PathBuf;

const TOKEN_2022: Address = Address::from_str_const("TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb");
const ATA_PROGRAM: Address = Address::from_str_const("ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL");
/// `sha256("spl-transfer-hook-interface:execute")[..8]`.
const EXECUTE_DISCRIMINATOR: [u8; 8] = [105, 37, 101, 197, 75, 251, 102, 26];
/// Base mint (82 B) padded to 165, + account type (1) + TLV header (4) +
/// `TransferHook` value (authority 32 + program id 32).
const MINT_WITH_HOOK_LEN: usize = 165 + 1 + 4 + 64;

fn hook_so() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/deploy/test_transfer_hook.so")
}

fn ata(owner: &Address, mint: &Address) -> Address {
    Address::find_program_address(&[owner.as_ref(), TOKEN_2022.as_ref(), mint.as_ref()], &ATA_PROGRAM).0
}

fn create_ata_ix(payer: &Address, owner: &Address, mint: &Address) -> Instruction {
    Instruction {
        program_id: ATA_PROGRAM,
        accounts: vec![
            AccountMeta::new(*payer, true),
            AccountMeta::new(ata(owner, mint), false),
            AccountMeta::new_readonly(*owner, false),
            AccountMeta::new_readonly(*mint, false),
            AccountMeta::new_readonly(SYSTEM_PROGRAM, false),
            AccountMeta::new_readonly(TOKEN_2022, false),
        ],
        data: vec![1], // CreateIdempotent
    }
}

/// `ExtraAccountMetaList` TLV with one fixed, writable extra account.
fn validation_data(extra: &Address) -> Vec<u8> {
    let mut meta = vec![0u8]; // discriminator 0: fixed address
    meta.extend_from_slice(extra.as_ref());
    meta.push(0); // is_signer
    meta.push(1); // is_writable
    let mut value = 1u32.to_le_bytes().to_vec(); // PodSlice count
    value.extend_from_slice(&meta);
    let mut tlv = EXECUTE_DISCRIMINATOR.to_vec();
    tlv.extend_from_slice(&(value.len() as u32).to_le_bytes());
    tlv.extend_from_slice(&value);
    tlv
}

struct Hooked {
    vault: Vault,
    mint: Address,
    source: Address,
    destination: Address,
    counter: Address,
    hooks: Vec<AccountMeta>,
}

fn setup_hooked(svm: &mut litesvm::LiteSVM, payer: &Keypair) -> Hooked {
    let hook_program = det_keypair(50).pubkey();
    svm.add_program_from_file(hook_program, hook_so()).expect("build test-transfer-hook (scripts/build-program.sh)");
    let vault = Vault::new([60; 32]);
    send(svm, payer, &[vault.initialize_ix(&payer.pubkey())]).unwrap();
    svm.airdrop(&vault.wallet, 1_000_000_000).unwrap();

    let mint_kp = det_keypair(51);
    let mint = mint_kp.pubkey();
    let lamports = svm.minimum_balance_for_rent_exemption(MINT_WITH_HOOK_LEN);
    let mut create = 0u32.to_le_bytes().to_vec();
    create.extend_from_slice(&lamports.to_le_bytes());
    create.extend_from_slice(&(MINT_WITH_HOOK_LEN as u64).to_le_bytes());
    create.extend_from_slice(TOKEN_2022.as_ref());
    let create = Instruction {
        program_id: SYSTEM_PROGRAM,
        accounts: vec![AccountMeta::new(payer.pubkey(), true), AccountMeta::new(mint, true)],
        data: create,
    };
    // TransferHookExtension (36) / Initialize (0): authority, program id.
    let mut init_hook = vec![36u8, 0];
    init_hook.extend_from_slice(payer.pubkey().as_ref());
    init_hook.extend_from_slice(hook_program.as_ref());
    let init_hook = Instruction { program_id: TOKEN_2022, accounts: vec![AccountMeta::new(mint, false)], data: init_hook };
    // InitializeMint2 (20): decimals, mint authority, no freeze authority.
    let mut init_mint = vec![20u8, 6];
    init_mint.extend_from_slice(payer.pubkey().as_ref());
    init_mint.push(0);
    let init_mint = Instruction { program_id: TOKEN_2022, accounts: vec![AccountMeta::new(mint, false)], data: init_mint };
    send_with_signers(svm, payer, &[create, init_hook, init_mint], &[&mint_kp]).expect("hooked mint");

    let recipient = det_keypair(53).pubkey();
    send(svm, payer, &[create_ata_ix(&payer.pubkey(), &vault.wallet, &mint), create_ata_ix(&payer.pubkey(), &recipient, &mint)])
        .expect("token accounts");
    let source = ata(&vault.wallet, &mint);
    let destination = ata(&recipient, &mint);
    let mut mint_to = vec![7u8];
    mint_to.extend_from_slice(&1_000_000u64.to_le_bytes());
    let mint_to = Instruction {
        program_id: TOKEN_2022,
        accounts: vec![AccountMeta::new(mint, false), AccountMeta::new(source, false), AccountMeta::new_readonly(payer.pubkey(), true)],
        data: mint_to,
    };
    send(svm, payer, &[mint_to]).expect("mint to");

    let counter = det_keypair(52).pubkey();
    svm.set_account(
        counter,
        solana_account::Account {
            lamports: svm.minimum_balance_for_rent_exemption(8),
            data: vec![0u8; 8],
            owner: hook_program,
            executable: false,
            rent_epoch: 0,
        },
    )
    .unwrap();
    let validation = Address::find_program_address(&[b"extra-account-metas", mint.as_ref()], &hook_program).0;
    let data = validation_data(&counter);
    svm.set_account(
        validation,
        solana_account::Account {
            lamports: svm.minimum_balance_for_rent_exemption(data.len()),
            data,
            owner: hook_program,
            executable: false,
            rent_epoch: 0,
        },
    )
    .unwrap();
    let hooks = vec![
        AccountMeta::new(counter, false),
        AccountMeta::new_readonly(hook_program, false),
        AccountMeta::new_readonly(validation, false),
    ];
    Hooked { vault, mint, source, destination, counter, hooks }
}

fn token_amount(svm: &litesvm::LiteSVM, account: &Address) -> u64 {
    let d = svm.get_account(account).unwrap().data;
    u64::from_le_bytes(d[64..72].try_into().unwrap())
}

#[test]
fn transfer_token_forwards_signed_hook_accounts() {
    let (mut svm, payer) = setup();
    let h = setup_hooked(&mut svm, &payer);
    let v = &h.vault;

    // v2 behavior: no hook accounts, the hooked mint fails closed.
    let plain = v.transfer_token_ix(0, EXP, &h.source, &h.mint, &h.destination, 10, 6, &TOKEN_2022);
    assert!(send(&mut svm, &payer, &[plain]).is_err());
    assert_eq!(read_state(&svm, &v.state).spent, 0);

    // v3: hook accounts are signed and forwarded; the hook runs.
    let ix = v.transfer_token_hooked_ix(0, EXP, &h.source, &h.mint, &h.destination, 10, 6, &TOKEN_2022, &h.hooks);
    let l = send(&mut svm, &payer, &[ix]).unwrap();
    println!("transfer_token with transfer hook: {} CU, {} bytes", l.compute_units, l.tx_bytes);
    assert_eq!(token_amount(&svm, &h.destination), 10);
    let count = svm.get_account(&h.counter).unwrap().data;
    assert_eq!(u64::from_le_bytes(count[..8].try_into().unwrap()), 1, "hook executed once");
}

#[test]
fn relayer_cannot_swap_or_downgrade_hook_accounts() {
    let (mut svm, payer) = setup();
    let h = setup_hooked(&mut svm, &payer);
    let v = &h.vault;
    // Swap the counter for another account: the signature covers it.
    let mut swapped = v.transfer_token_hooked_ix(0, EXP, &h.source, &h.mint, &h.destination, 10, 6, &TOKEN_2022, &h.hooks);
    swapped.accounts[6].pubkey = det_keypair(54).pubkey();
    assert_custom(send(&mut svm, &payer, &[swapped]), err::INVALID_SIGNATURE);
    // Mark the writable hook account read-only in the transaction: the signed
    // flag asks for writable, which the runtime refuses to escalate.
    let mut downgraded = v.transfer_token_hooked_ix(0, EXP, &h.source, &h.mint, &h.destination, 10, 6, &TOKEN_2022, &h.hooks);
    downgraded.accounts[6].is_writable = false;
    assert!(send(&mut svm, &payer, &[downgraded]).is_err());
    assert_eq!(read_state(&svm, &v.state).spent, 0, "no leaf burned by rejected attempts");
}

#[test]
fn hook_account_count_and_flags_are_bounded() {
    let (mut svm, payer) = setup();
    let h = setup_hooked(&mut svm, &payer);
    let v = &h.vault;
    let nine: Vec<AccountMeta> = (0..9).map(|i| AccountMeta::new_readonly(det_keypair(70 + i).pubkey(), false)).collect();
    let ix = v.transfer_token_hooked_ix(0, EXP, &h.source, &h.mint, &h.destination, 10, 6, &TOKEN_2022, &nine);
    assert_custom_v1(send_v1(&mut svm, &payer, &[ix], &[]), err::TOO_MANY_HOOK_ACCOUNTS);
    // A signer flag on a hook account is refused before verification.
    let mut ix = v.transfer_token_hooked_ix(0, EXP, &h.source, &h.mint, &h.destination, 10, 6, &TOKEN_2022, &h.hooks);
    let flags_at = ix.data.len() - h.hooks.len();
    ix.data[flags_at] |= 0b10;
    assert_custom(send(&mut svm, &payer, &[ix]), 13);
}

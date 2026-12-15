//! `TransferToken` with Token-2022 transfer hooks (protocol v3, gap 10).
//!
//! Builds a real Token-2022 mint with the `TransferHook` extension pointing
//! at `programs/test-transfer-hook`, whose `Execute` increments a counter in
//! a writable extra account. Before v3, `TransferToken` passed no hook
//! accounts, so a hooked mint always failed closed.

use pq_wallet_tests::{token2022::*, *};
use solana_instruction::AccountMeta;
use solana_signer::Signer;

#[test]
fn transfer_token_forwards_signed_hook_accounts() {
    let (mut svm, payer) = setup();
    let h = setup_hooked(&mut svm, &payer, 60);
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
    let h = setup_hooked(&mut svm, &payer, 60);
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
    let h = setup_hooked(&mut svm, &payer, 60);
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

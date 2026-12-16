//! The HSS/LMS build of the wallet (second review, item 15), in LiteSVM:
//! authorization by an HSS/LMS key with an on-chain monotone leaf index.
//! Writes `docs/lms-wallet-benchmarks.json` (deterministic: seeded keys and
//! randomizers, pinned clock).
#![cfg(not(feature = "n24"))]

use lms_verify::signer::{HssKey, LmsKey};
use pq_wallet_lms::tag;

// The client side of the protocol is written here from its specification
// (programs/pq-wallet-lms/src/lib.rs, module docs), not imported from the
// program: a test that signed with the program's own `message` would agree
// with any mutation of it (cargo-mutants showed exactly that).
const STATE_SEED: &[u8] = b"pq-lms-state";
const WALLET_SEED: &[u8] = b"pq-lms-wallet";

/// `SHA-256("SOLANA-PQ-WALLET-LMS/v1/id" || first key)`.
fn wallet_id(first_key: &[u8]) -> [u8; 32] {
    pq_wallet_tests::pq_xmss::sha256v(&[b"SOLANA-PQ-WALLET-LMS/v1/id", first_key])
}

/// `SHA-256("SOLANA-PQ-WALLET-LMS/v1/msg" || program || state || wallet ||
/// le32(key_epoch) || le64(expiry) || tag || body)`.
fn message(program: &Address, state: &Address, wallet: &Address, epoch: u32, expiry: u64, action: u8, body: &[&[u8]]) -> [u8; 32] {
    let mut bytes = b"SOLANA-PQ-WALLET-LMS/v1/msg".to_vec();
    bytes.extend_from_slice(program.as_ref());
    bytes.extend_from_slice(state.as_ref());
    bytes.extend_from_slice(wallet.as_ref());
    bytes.extend_from_slice(&epoch.to_le_bytes());
    bytes.extend_from_slice(&expiry.to_le_bytes());
    bytes.push(action);
    for part in body {
        bytes.extend_from_slice(part);
    }
    pq_wallet_tests::pq_xmss::sha256v(&[&bytes])
}
use pq_wallet_tests::*;
use solana_address::Address;
use solana_instruction::{AccountMeta, Instruction};
use solana_keypair::Keypair;
use solana_signer::Signer;
use std::path::PathBuf;

const LMS_WALLET_ID: Address = Address::from_str_const("PqLmsWa11et11111111111111111111111111111111");
const SOL: u64 = 1_000_000_000;

mod code {
    pub const INVALID_SIGNATURE: u32 = 2;
    pub const INDEX_REUSED: u32 = 3;
    pub const EXPIRY_REQUIRED: u32 = 4;
    pub const SIGNATURE_EXPIRED: u32 = 5;
    pub const INVALID_PUBLIC_KEY: u32 = 7;
}

fn so() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/deploy/pq_wallet_lms.so")
}

/// LMS_SHA256_M24_H10 (0x0B) with LMOTS_SHA256_N24_W4 (7), one level: the
/// set measured cheapest per signature in docs/lms-benchmarks.json.
fn h10(seed: u8) -> HssKey {
    HssKey { levels: vec![LmsKey::generate(0x0b, 7, [seed; 16], &[seed; 24])] }
}

/// Two levels of LMS_SHA256_M24_H5 with LMOTS_SHA256_N24_W4: small trees,
/// to cross a subtree boundary quickly.
fn two_level(seed: u8) -> HssKey {
    HssKey {
        levels: vec![
            LmsKey::generate(0x0a, 7, [seed; 16], &[seed; 24]),
            LmsKey::generate(0x0a, 7, [seed + 1; 16], &[seed + 1; 24]),
        ],
    }
}

struct LmsWallet {
    key: HssKey,
    pk: Vec<u8>,
    epoch: u32,
    state: Address,
    wallet: Address,
}

impl LmsWallet {
    fn new(key: HssKey) -> Self {
        let pk = key.public_key();
        let id = wallet_id(&pk);
        let state = Address::find_program_address(&[STATE_SEED, &id], &LMS_WALLET_ID).0;
        let wallet = Address::find_program_address(&[WALLET_SEED, &id], &LMS_WALLET_ID).0;
        Self { key, pk, epoch: 0, state, wallet }
    }

    fn initialize_ix(&self, payer: &Address) -> Instruction {
        let mut data = vec![tag::INITIALIZE, self.pk.len() as u8];
        data.extend_from_slice(&self.pk);
        Instruction {
            program_id: LMS_WALLET_ID,
            accounts: vec![AccountMeta::new(*payer, true), AccountMeta::new(self.state, false), AccountMeta::new_readonly(SYSTEM_PROGRAM, false)],
            data,
        }
    }

    /// HSS signature of `key` at bottom leaf `q` (`links` for upper levels).
    fn sign(key: &HssKey, links: &[(u32, Vec<u8>)], q: u32, msg: &[u8; 32]) -> Vec<u8> {
        // C has the one-time key's n bytes: 32 for the M32 types (5-9), else 24.
        let bottom = key.levels.last().unwrap().public_key();
        let n = if (5..=9).contains(&u32::from_be_bytes(bottom[0..4].try_into().unwrap())) { 32 } else { 24 };
        let mut c = vec![0u8; n];
        c[..4].copy_from_slice(&q.to_le_bytes());
        c[4..24].copy_from_slice(&msg[..20]);
        key.sign(links, q, &c, msg)
    }

    fn auth(sig: &[u8], expiry: u64) -> Vec<u8> {
        let mut d = expiry.to_le_bytes().to_vec();
        d.extend_from_slice(&(sig.len() as u16).to_le_bytes());
        d.extend_from_slice(sig);
        d
    }

    /// `Execute` of `inner`, signed at `(links, q)`.
    fn execute_ix(&self, links: &[(u32, Vec<u8>)], q: u32, expiry: u64, inner: &Instruction) -> Instruction {
        let n = [inner.accounts.len() as u8];
        let flags: Vec<u8> = inner.accounts.iter().map(|m| (m.is_writable as u8) | ((m.is_signer as u8) << 1)).collect();
        let len = (inner.data.len() as u16).to_le_bytes();
        let mut body: Vec<&[u8]> = vec![inner.program_id.as_array(), &n];
        for (m, f) in inner.accounts.iter().zip(flags.iter()) {
            body.push(m.pubkey.as_array());
            body.push(std::slice::from_ref(f));
        }
        body.push(&len);
        body.push(&inner.data);
        let msg = message(&LMS_WALLET_ID, &self.state, &self.wallet, self.epoch, expiry, tag::EXECUTE, &body);
        let mut data = vec![tag::EXECUTE];
        data.extend(Self::auth(&Self::sign(&self.key, links, q, &msg), expiry));
        data.extend_from_slice(&n);
        data.extend_from_slice(&flags);
        data.extend_from_slice(&len);
        data.extend_from_slice(&inner.data);
        let mut accounts = vec![
            AccountMeta::new(self.state, false),
            AccountMeta { pubkey: self.wallet, is_signer: false, is_writable: inner.accounts.iter().any(|m| m.pubkey == self.wallet && m.is_writable) },
            AccountMeta::new_readonly(inner.program_id, false),
        ];
        accounts.extend(inner.accounts.iter().map(|m| AccountMeta {
            pubkey: m.pubkey,
            is_signer: m.is_signer && m.pubkey != self.wallet,
            is_writable: m.is_writable,
        }));
        Instruction { program_id: LMS_WALLET_ID, accounts, data }
    }

    fn transfer_ix(&self, q: u32, expiry: u64, to: &Address, lamports: u64) -> Instruction {
        let mut d = 2u32.to_le_bytes().to_vec();
        d.extend_from_slice(&lamports.to_le_bytes());
        let inner = Instruction { program_id: SYSTEM_PROGRAM, accounts: vec![AccountMeta::new(self.wallet, true), AccountMeta::new(*to, false)], data: d };
        self.execute_ix(&[], q, expiry, &inner)
    }

    /// `ReplaceKey` to `new` (signed by the current key at `q`, proven by
    /// `new` at its leaf `proof_q`).
    fn replace_key_ix(&self, q: u32, expiry: u64, new: &HssKey, proof_q: u32) -> Instruction {
        let new_pk = new.public_key();
        let len_new = [new_pk.len() as u8];
        let msg = message(&LMS_WALLET_ID, &self.state, &self.wallet, self.epoch, expiry, tag::REPLACE_KEY, &[&len_new, &new_pk]);
        let len_cur = [self.pk.len() as u8];
        let proof_msg = message(&LMS_WALLET_ID, &self.state, &self.wallet, self.epoch + 1, expiry, tag::REPLACE_KEY, &[&len_cur, &self.pk]);
        let proof = Self::sign(new, &[], proof_q, &proof_msg);
        let mut data = vec![tag::REPLACE_KEY];
        data.extend(Self::auth(&Self::sign(&self.key, &[], q, &msg), expiry));
        data.push(new_pk.len() as u8);
        data.extend_from_slice(&new_pk);
        data.extend_from_slice(&(proof.len() as u16).to_le_bytes());
        data.extend_from_slice(&proof);
        Instruction {
            program_id: LMS_WALLET_ID,
            accounts: vec![AccountMeta::new(self.state, false), AccountMeta::new_readonly(self.wallet, false)],
            data,
        }
    }

    fn next_index(&self, svm: &litesvm::LiteSVM) -> u64 {
        u64::from_le_bytes(svm.get_account(&self.state).unwrap().data[8..16].try_into().unwrap())
    }
}

fn setup_lms() -> (litesvm::LiteSVM, Keypair) {
    let (mut svm, payer) = setup();
    svm.add_program_from_file(LMS_WALLET_ID, so()).expect("build programs/pq-wallet-lms first (scripts/build-program.sh)");
    (svm, payer)
}

fn funded(svm: &mut litesvm::LiteSVM, payer: &Keypair, key: HssKey) -> LmsWallet {
    let w = LmsWallet::new(key);
    send(svm, payer, &[w.initialize_ix(&payer.pubkey())]).unwrap();
    svm.airdrop(&w.wallet, 10 * SOL).unwrap();
    w
}

fn v1(svm: &mut litesvm::LiteSVM, payer: &Keypair, ix: Instruction) -> Result<Landed, litesvm::types::FailedTransactionMetadata> {
    send_v1(svm, payer, &[ix], &[]).map(|(l, _)| l)
}

fn code_of(res: Result<Landed, litesvm::types::FailedTransactionMetadata>) -> u32 {
    let e = res.expect_err("must fail");
    let text = format!("{:?}", e.err);
    let at = text.find("Custom(").unwrap_or_else(|| panic!("not a custom error: {text}"));
    text[at + 7..].split(')').next().unwrap().parse().unwrap()
}

#[test]
fn monotone_index_refuses_every_reused_or_older_leaf() {
    let (mut svm, payer) = setup_lms();
    let w = funded(&mut svm, &payer, h10(1));
    let dest = det_keypair(90).pubkey();
    // Leaves 0 and 1 land in order.
    v1(&mut svm, &payer, w.transfer_ix(0, EXP, &dest, 1_000_000)).unwrap();
    v1(&mut svm, &payer, w.transfer_ix(1, EXP, &dest, 1_000_000)).unwrap();
    assert_eq!(w.next_index(&svm), 2);
    // Replay of leaf 0 (same bytes) and a new message at leaf 1 (an HSM that
    // was cloned or rolled back): both refused.
    assert_eq!(code_of(v1(&mut svm, &payer, w.transfer_ix(0, EXP, &dest, 1_000_000))), code::INDEX_REUSED);
    assert_eq!(code_of(v1(&mut svm, &payer, w.transfer_ix(1, EXP, &dest, 7))), code::INDEX_REUSED);
    // Skipping ahead is allowed and burns every leaf below it: a signature
    // published at leaf 3 that never landed is dead once leaf 5 lands.
    let leaked = w.transfer_ix(3, EXP, &dest, 2 * SOL);
    v1(&mut svm, &payer, w.transfer_ix(5, EXP, &dest, 1_000_000)).unwrap();
    assert_eq!(code_of(v1(&mut svm, &payer, leaked)), code::INDEX_REUSED);
    assert_eq!(w.next_index(&svm), 6);
    assert_eq!(svm.get_balance(&dest).unwrap(), 3_000_000);
    // A forged signature, a missing expiry and an expired intent are refused.
    let mut forged = w.transfer_ix(6, EXP, &dest, 1);
    forged.data[40] ^= 1;
    assert_eq!(code_of(v1(&mut svm, &payer, forged)), code::INVALID_SIGNATURE);
    assert_eq!(code_of(v1(&mut svm, &payer, w.transfer_ix(6, 0, &dest, 1))), code::EXPIRY_REQUIRED);
    let past = slot(&svm) - 1;
    assert_eq!(code_of(v1(&mut svm, &payer, w.transfer_ix(6, past, &dest, 1))), code::SIGNATURE_EXPIRED);
    assert_eq!(w.next_index(&svm), 6, "refused intents burn nothing");
}

#[test]
fn key_replacement_needs_proof_of_possession_and_restarts_the_index() {
    let (mut svm, payer) = setup_lms();
    let mut w = funded(&mut svm, &payer, h10(2));
    let dest = det_keypair(91).pubkey();
    v1(&mut svm, &payer, w.transfer_ix(0, EXP, &dest, 1_000_000)).unwrap();
    let new = h10(3);
    // A proof made by another key is refused: a wrong key cannot lock the wallet.
    let other = h10(4);
    let len_new = [new.public_key().len() as u8];
    let msg = message(&LMS_WALLET_ID, &w.state, &w.wallet, w.epoch, EXP, tag::REPLACE_KEY, &[&len_new, &new.public_key()]);
    let len_cur = [w.pk.len() as u8];
    let proof_msg = message(&LMS_WALLET_ID, &w.state, &w.wallet, w.epoch + 1, EXP, tag::REPLACE_KEY, &[&len_cur, &w.pk]);
    let mut data = vec![tag::REPLACE_KEY];
    data.extend(LmsWallet::auth(&LmsWallet::sign(&w.key, &[], 1, &msg), EXP));
    data.push(new.public_key().len() as u8);
    data.extend_from_slice(&new.public_key());
    let forged_proof = LmsWallet::sign(&other, &[], 0, &proof_msg);
    data.extend_from_slice(&(forged_proof.len() as u16).to_le_bytes());
    data.extend_from_slice(&forged_proof);
    let bad = Instruction {
        program_id: LMS_WALLET_ID,
        accounts: vec![AccountMeta::new(w.state, false), AccountMeta::new_readonly(w.wallet, false)],
        data,
    };
    assert_eq!(code_of(v1(&mut svm, &payer, bad)), code::INVALID_SIGNATURE);
    // The real replacement: current key at leaf 1, new key proves at leaf 0.
    let l = v1(&mut svm, &payer, w.replace_key_ix(1, EXP, &new, 0)).unwrap();
    println!("replace_key: {} CU, {} B", l.compute_units, l.tx_bytes);
    w.key = new;
    w.pk = w.key.public_key();
    w.epoch = 1;
    assert_eq!(w.next_index(&svm), 1, "the new key's proof used its leaf 0");
    // The old key no longer authorizes; the new one does, from leaf 1.
    let old = LmsWallet { key: h10(2), pk: h10(2).public_key(), epoch: 1, state: w.state, wallet: w.wallet };
    assert_eq!(code_of(v1(&mut svm, &payer, old.transfer_ix(9, EXP, &dest, 1))), code::INVALID_SIGNATURE);
    assert_eq!(code_of(v1(&mut svm, &payer, w.transfer_ix(0, EXP, &dest, 1))), code::INDEX_REUSED);
    v1(&mut svm, &payer, w.transfer_ix(1, EXP, &dest, 1_000_000)).unwrap();
    // The wallet address never changed.
    assert_eq!(svm.get_balance(&dest).unwrap(), 2_000_000);
}

#[test]
fn two_level_hss_index_is_monotone_across_subtrees() {
    let (mut svm, payer) = setup_lms();
    let w = funded(&mut svm, &payer, two_level(10));
    let dest = det_keypair(92).pubkey();
    let link = |top: u32| vec![(top, vec![top as u8; 24])];
    // Bottom tree 0, leaves 30 and 31; then bottom tree 1, leaf 0.
    v1(&mut svm, &payer, w.execute_ix(&link(0), 30, EXP, &system_transfer(&w.wallet, &dest, 1_000_000))).unwrap();
    v1(&mut svm, &payer, w.execute_ix(&link(0), 31, EXP, &system_transfer(&w.wallet, &dest, 1_000_000))).unwrap();
    v1(&mut svm, &payer, w.execute_ix(&link(1), 0, EXP, &system_transfer(&w.wallet, &dest, 1_000_000))).unwrap();
    assert_eq!(w.next_index(&svm), (1 << 5) + 1);
    // Back to the first subtree: refused.
    assert_eq!(code_of(v1(&mut svm, &payer, w.execute_ix(&link(0), 31, EXP, &system_transfer(&w.wallet, &dest, 5)))), code::INDEX_REUSED);
}

#[test]
fn unsupported_public_keys_are_refused_at_initialize() {
    let (mut svm, payer) = setup_lms();
    let mut w = LmsWallet::new(h10(5));
    w.pk[4..8].copy_from_slice(&1u32.to_be_bytes()); // LMS type 1 is not defined
    let ix = w.initialize_ix(&payer.pubkey());
    let res = send(&mut svm, &payer, &[ix]);
    assert_custom(res, code::INVALID_PUBLIC_KEY);
}

#[test]
fn lms_wallet_benchmarks() {
    let (mut svm, payer) = setup_lms();
    let mut rows: Vec<String> = Vec::new();
    let mut push = |name: &str, cu: &[u64], bytes: usize, sig: usize| {
        let mean = cu.iter().sum::<u64>() / cu.len() as u64;
        rows.push(format!(
            "    {{\"action\": \"{name}\", \"format\": \"v1\", \"samples\": {}, \"cuMin\": {}, \"cuMean\": {mean}, \"cuMax\": {}, \"txBytes\": {bytes}, \"signatureBytes\": {sig}}}",
            cu.len(),
            cu.iter().min().unwrap(),
            cu.iter().max().unwrap()
        ));
    };
    let w = funded(&mut svm, &payer, h10(20));
    let dest = det_keypair(93).pubkey();
    svm.airdrop(&dest, SOL).unwrap();
    let (mut cu, mut bytes) = (Vec::new(), 0);
    for q in 0..20u32 {
        let l = v1(&mut svm, &payer, w.transfer_ix(q, EXP, &dest, 10_000 + q as u64)).unwrap();
        cu.push(l.compute_units);
        bytes = l.tx_bytes;
    }
    let sig = w.key.sign(&[], 0, &[0; 24], &[0; 32]).len();
    push("execute_system_transfer (HSS L=1, LMS_SHA256_M24_H10, LMOTS_SHA256_N24_W4)", &cu, bytes, sig);
    let new = h10(21);
    let l = v1(&mut svm, &payer, w.replace_key_ix(20, EXP, &new, 0)).unwrap();
    push("replace_key (two H10/W4 signatures)", &[l.compute_units], l.tx_bytes, 2 * sig);
    let w2 = funded(&mut svm, &payer, two_level(30));
    let (mut cu2, mut b2) = (Vec::new(), 0);
    for q in 0..10u32 {
        let l = v1(&mut svm, &payer, w2.execute_ix(&[(0, vec![1; 24])], q, EXP, &system_transfer(&w2.wallet, &dest, 1_000 + q as u64))).unwrap();
        cu2.push(l.compute_units);
        b2 = l.tx_bytes;
    }
    let sig2 = w2.key.sign(&[(0, vec![1; 24])], 0, &[0; 24], &[0; 32]).len();
    push("execute_system_transfer (HSS L=2, LMS_SHA256_M24_H5 x2, LMOTS_SHA256_N24_W4)", &cu2, b2, sig2);
    let elf = std::fs::read(so()).unwrap();
    let sha: String = pq_xmss::sha256v(&[&elf]).iter().map(|b| format!("{b:02x}")).collect();
    let json = format!(
        "{{\n  \"generator\": \"tests/integration/tests/lms_wallet.rs\",\n  \"runtime\": \"LiteSVM 0.18.4 (Agave 4.3 SVM)\",\n  \"deterministic\": true,\n  \"programElf\": \"target/deploy/pq_wallet_lms.so\",\n  \"programSha256\": \"{sha}\",\n  \"programBytes\": {},\n  \"results\": [\n{}\n  ]\n}}\n",
        elf.len(),
        rows.join(",\n")
    );
    std::fs::write(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs/lms-wallet-benchmarks.json"), &json).unwrap();
    println!("{json}");
}

fn system_transfer(from: &Address, to: &Address, lamports: u64) -> Instruction {
    let mut d = 2u32.to_le_bytes().to_vec();
    d.extend_from_slice(&lamports.to_le_bytes());
    Instruction { program_id: SYSTEM_PROGRAM, accounts: vec![AccountMeta::new(*from, true), AccountMeta::new(*to, false)], data: d }
}

// ------------------------------------------------------------------------
// Tests added after cargo-mutants (second review, item 14): each closes a
// group of surviving mutants of programs/pq-wallet-lms.

mod more_codes {
    pub const INVALID_INSTRUCTION: u32 = 0;
    pub const INVALID_STATE_ACCOUNT: u32 = 1;
    pub const TOO_MANY_ACCOUNTS: u32 = 12;
    pub const INVALID_ACCOUNT_FLAGS: u32 = 13;
}

/// Raw `Execute` data with a given header and argument bytes (no signing).
fn raw_execute(w: &LmsWallet, data_after_tag: Vec<u8>, extra: &[AccountMeta]) -> Instruction {
    let mut data = vec![tag::EXECUTE];
    data.extend(data_after_tag);
    let mut accounts = vec![
        AccountMeta::new(w.state, false),
        AccountMeta::new_readonly(w.wallet, false),
        AccountMeta::new_readonly(SYSTEM_PROGRAM, false),
    ];
    accounts.extend_from_slice(extra);
    Instruction { program_id: LMS_WALLET_ID, accounts, data }
}

/// The state account is checked for owner, writability, size, discriminator
/// and version: a forged one naming the victim's wallet id with the
/// attacker's key must not authorize anything.
#[test]
fn forged_state_accounts_are_refused() {
    let (mut svm, payer) = setup_lms();
    let victim = funded(&mut svm, &payer, h10(50));
    let dest = det_keypair(94).pubkey();
    v1(&mut svm, &payer, victim.transfer_ix(0, EXP, &dest, 1_000_000)).unwrap();
    v1(&mut svm, &payer, victim.transfer_ix(1, EXP, &dest, 1_000_000)).unwrap();
    v1(&mut svm, &payer, victim.transfer_ix(2, EXP, &dest, 1_000_000)).unwrap();
    let real = svm.get_account(&victim.state).unwrap();
    // Three, not two: a counter that read a constant 1 would also store 2.
    assert_eq!(u64::from_le_bytes(real.data[16..24].try_into().unwrap()), 3, "three actions counted");

    // The attacker writes the victim's id with its own key into a fake state.
    let attacker = h10(51);
    let apk = attacker.public_key();
    let mut forged = real.data.clone();
    forged[57..57 + 60].fill(0);
    forged[56] = apk.len() as u8;
    forged[57..57 + apk.len()].copy_from_slice(&apk);
    forged[8..16].copy_from_slice(&0u64.to_le_bytes());
    let fake = det_keypair(95).pubkey();
    let attempt = |svm: &mut litesvm::LiteSVM, owner: Address, data: Vec<u8>, writable: bool| {
        svm.set_account(fake, solana_account::Account { lamports: 10_000_000, data, owner, executable: false, rent_epoch: 0 }).unwrap();
        let w = LmsWallet { key: h10(51), pk: apk.clone(), epoch: 0, state: fake, wallet: victim.wallet };
        let mut ix = w.transfer_ix(0, EXP, &dest, 5 * SOL);
        ix.accounts[0].is_writable = writable;
        code_of(v1(svm, &payer, ix))
    };
    let bad = more_codes::INVALID_STATE_ACCOUNT;
    assert_eq!(attempt(&mut svm, SYSTEM_PROGRAM, forged.clone(), true), bad, "owned by another program");
    assert_eq!(attempt(&mut svm, LMS_WALLET_ID, forged.clone(), false), bad, "read-only");
    let mut short = forged.clone();
    short.pop();
    assert_eq!(attempt(&mut svm, LMS_WALLET_ID, short, true), bad, "127 bytes");
    let mut disc = forged.clone();
    disc[0] = 0x50;
    assert_eq!(attempt(&mut svm, LMS_WALLET_ID, disc, true), bad, "wrong discriminator");
    let mut ver = forged.clone();
    ver[1] = 2;
    assert_eq!(attempt(&mut svm, LMS_WALLET_ID, ver, true), bad, "wrong version");
    assert_eq!(svm.get_balance(&dest).unwrap(), 3_000_000, "nothing left the victim's wallet");
    let _ = attacker;
}

/// `Execute` honors each inner account's flags, takes up to 16 accounts, and
/// refuses malformed argument layouts with an error, never a panic.
#[test]
fn execute_flags_limits_and_malformed_data() {
    let (mut svm, payer) = setup_lms();
    let w = funded(&mut svm, &payer, h10(52));
    let dest = det_keypair(96).pubkey();
    let extra = |i: u8| det_keypair(110 + i).pubkey();
    // A read-only inner account stays read-only in the CPI.
    let mut inner = system_transfer(&w.wallet, &dest, 1_000_000);
    inner.accounts.push(AccountMeta::new_readonly(extra(0), false));
    v1(&mut svm, &payer, w.execute_ix(&[], 0, EXP, &inner)).unwrap();
    // Sixteen inner accounts (the maximum) are signed and forwarded.
    let mut inner16 = system_transfer(&w.wallet, &dest, 1_000_000);
    inner16.accounts.extend((0..14).map(|i| AccountMeta::new_readonly(extra(i), false)));
    v1(&mut svm, &payer, w.execute_ix(&[], 1, EXP, &inner16)).unwrap();
    assert_eq!(svm.get_balance(&dest).unwrap(), 2_000_000);
    // Inner instruction with no data: parsed, then refused by the System program, not by the parser.
    let empty = Instruction { program_id: SYSTEM_PROGRAM, accounts: vec![], data: vec![] };
    let err = v1(&mut svm, &payer, w.execute_ix(&[], 2, EXP, &empty)).unwrap_err();
    assert!(!format!("{:?}", err.err).contains("Custom(0)"), "an empty inner instruction parses: {:?}", err.err);

    let exp = EXP.to_le_bytes();
    let with_sig = |sig_len: u16, sig: &[u8], args: &[u8]| {
        let mut d = exp.to_vec();
        d.extend_from_slice(&sig_len.to_le_bytes());
        d.extend_from_slice(sig);
        d.extend_from_slice(args);
        d
    };
    let code = |svm: &mut litesvm::LiteSVM, d: Vec<u8>, extra_metas: &[AccountMeta]| code_of(v1(svm, &payer, raw_execute(&w, d, extra_metas)));
    let one = [AccountMeta::new(dest, false)];
    // Truncated headers.
    assert_eq!(code(&mut svm, vec![1, 2, 3], &one), more_codes::INVALID_INSTRUCTION, "3 bytes");
    assert_eq!(code(&mut svm, exp.to_vec(), &one), more_codes::INVALID_INSTRUCTION, "expiry only");
    assert_eq!(code(&mut svm, with_sig(5, &[0; 4], &[]), &one), more_codes::INVALID_INSTRUCTION, "signature shorter than its length");
    // Argument layouts.
    assert_eq!(code(&mut svm, with_sig(0, &[], &[17]), &one), more_codes::TOO_MANY_ACCOUNTS, "17 accounts");
    let mut flags17 = vec![17u8];
    flags17.extend([1u8; 17]);
    flags17.extend([0, 0]);
    assert_eq!(code(&mut svm, with_sig(0, &[], &flags17), &one), more_codes::TOO_MANY_ACCOUNTS, "17 accounts, complete layout");
    assert_eq!(code(&mut svm, with_sig(0, &[], &[1, 4, 0, 0]), &one), more_codes::INVALID_ACCOUNT_FLAGS, "unknown flag bit");
    assert_eq!(code(&mut svm, with_sig(0, &[], &[1, 1, 0]), &one), more_codes::INVALID_INSTRUCTION, "data length missing a byte");
    assert_eq!(code(&mut svm, with_sig(0, &[], &[1, 1, 2, 0, 9]), &one), more_codes::INVALID_INSTRUCTION, "data shorter than its length");
    assert_eq!(code(&mut svm, with_sig(0, &[], &[2, 1, 1, 0, 0]), &one), more_codes::INVALID_INSTRUCTION, "two inner accounts, one supplied");
}

/// `Initialize` on a state address someone pre-funded (anyone can send
/// lamports to any address) tops it up instead of failing.
#[test]
fn initialize_survives_a_prefunded_state_address() {
    let (mut svm, payer) = setup_lms();
    let rent = svm.minimum_balance_for_rent_exemption(128);
    for (seed, prefund) in [(53u8, rent / 2), (54, rent + 1)] {
        let w = LmsWallet::new(h10(seed));
        svm.airdrop(&w.state, prefund).unwrap();
        send(&mut svm, &payer, &[w.initialize_ix(&payer.pubkey())]).unwrap();
        let acc = svm.get_account(&w.state).unwrap();
        assert_eq!((acc.owner, acc.data.len()), (LMS_WALLET_ID, 128));
        assert!(acc.lamports >= rent);
        svm.airdrop(&w.wallet, SOL).unwrap();
        v1(&mut svm, &payer, w.transfer_ix(0, EXP, &det_keypair(97).pubkey(), 1_000_000)).unwrap();
    }
}

/// The largest supported key (LMS_SHA256_M32 / LMOTS_SHA256_N32, 60 bytes)
/// initializes and authorizes.
#[test]
fn an_m32_key_of_maximum_length_works() {
    let (mut svm, payer) = setup_lms();
    let key = HssKey { levels: vec![LmsKey::generate(5, 3, [55; 16], &[55; 32])] };
    assert_eq!(key.public_key().len(), 60);
    let w = funded(&mut svm, &payer, key);
    let acc = svm.get_account(&w.state).unwrap();
    assert_eq!(&acc.data[57..117], &w.pk[..]);
    let dest = det_keypair(98).pubkey();
    let inner = system_transfer(&w.wallet, &dest, 1_000_000);
    let ix = w.execute_ix(&[], 0, EXP, &inner);
    v1(&mut svm, &payer, ix).unwrap();
    assert_eq!(svm.get_balance(&dest).unwrap(), 1_000_000);
}

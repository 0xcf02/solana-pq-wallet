//! Test harness for the Solana PQ Wallet program: a Rust mirror of the
//! TypeScript SDK instruction builders, running against LiteSVM.

use litesvm::{types::FailedTransactionMetadata, LiteSVM};
use pq_xmss::{message_digest, signer::XmssKeypair, vault_id};
use solana_address::Address;
use solana_instruction::{AccountMeta, Instruction};
use solana_keypair::Keypair;
use solana_signer::Signer;
use solana_transaction::Transaction;
use std::path::PathBuf;

pub use pq_xmss;

pub const PROGRAM_ID: Address = Address::from_str_const("PqV5rUyp4YAwKAwkoezzbZJaM5N4kZ1AkKyB9pW9Hsp");
pub const SYSTEM_PROGRAM: Address = Address::from_str_const("11111111111111111111111111111111");
pub const TOKEN_PROGRAM: Address =
    Address::from_str_const("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA");

pub const TAG_INITIALIZE: u8 = 0;
pub const TAG_TRANSFER_SOL: u8 = 1;
pub const TAG_TRANSFER_TOKEN: u8 = 2;
pub const TAG_EXECUTE: u8 = 3;
pub const TAG_ROTATE_ROOT: u8 = 4;

/// Custom error codes (mirror of `programs/pq-wallet/src/error.rs`).
pub mod err {
    pub const INVALID_INSTRUCTION: u32 = 0;
    pub const INVALID_LEAF_INDEX: u32 = 1;
    pub const LEAF_ALREADY_SPENT: u32 = 2;
    pub const INVALID_SIGNATURE: u32 = 3;
    pub const SIGNATURE_EXPIRED: u32 = 4;
    pub const RESERVED_LEAF: u32 = 5;
    pub const INVALID_STATE_ACCOUNT: u32 = 6;
    pub const INVALID_WALLET_ACCOUNT: u32 = 7;
    pub const INVALID_PROGRAM: u32 = 8;
    pub const TOO_MANY_ACCOUNTS: u32 = 9;
    pub const SELF_CPI_FORBIDDEN: u32 = 10;
    pub const ALREADY_INITIALIZED: u32 = 11;
}

pub fn program_so_path() -> PathBuf {
    std::env::var("PQ_WALLET_SO").map(PathBuf::from).unwrap_or_else(|_| {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/deploy/pq_wallet.so")
    })
}

/// Fresh LiteSVM with the vault program loaded and a funded fee payer.
pub fn setup() -> (LiteSVM, Keypair) {
    let mut svm = LiteSVM::new();
    svm.add_program_from_file(PROGRAM_ID, program_so_path())
        .expect("build the program first: cargo build-sbf --sbf-out-dir target/deploy");
    let payer = Keypair::new();
    svm.airdrop(&payer.pubkey(), 100_000_000_000).unwrap();
    (svm, payer)
}

pub fn state_pda(id: &[u8; 32]) -> Address {
    Address::find_program_address(&[b"pq-state", id], &PROGRAM_ID).0
}

pub fn wallet_pda(id: &[u8; 32]) -> Address {
    Address::find_program_address(&[b"pq-wallet", id], &PROGRAM_ID).0
}

/// Client-side view of one vault: its master seed, current tree and PDAs.
pub struct Vault {
    pub master: [u8; 32],
    pub keys: XmssKeypair,
    pub vault_id: [u8; 32],
    pub state: Address,
    pub wallet: Address,
}

impl Vault {
    pub fn new(master: [u8; 32]) -> Self {
        let keys = XmssKeypair::from_master_seed(&master, 0);
        let id = vault_id(&keys.root(), &keys.pub_seed);
        Self { master, vault_id: id, state: state_pda(&id), wallet: wallet_pda(&id), keys }
    }

    pub fn initialize_ix(&self, payer: &Address) -> Instruction {
        let mut data = vec![TAG_INITIALIZE];
        data.extend_from_slice(&self.keys.root());
        data.extend_from_slice(&self.keys.pub_seed);
        Instruction {
            program_id: PROGRAM_ID,
            accounts: vec![
                AccountMeta::new(*payer, true),
                AccountMeta::new(self.state, false),
                AccountMeta::new_readonly(SYSTEM_PROGRAM, false),
            ],
            data,
        }
    }

    /// `tag || leaf || expiry || signature || auth_path`, signed over `body`.
    pub fn auth_header(&self, tag: u8, leaf: u32, expiry_slot: u64, body: &[&[u8]]) -> Vec<u8> {
        let digest = message_digest(
            PROGRAM_ID.as_array(),
            self.state.as_array(),
            self.keys.epoch,
            leaf,
            expiry_slot,
            tag,
            body,
        )
        .unwrap();
        let mut data = vec![tag];
        data.extend_from_slice(&leaf.to_le_bytes());
        data.extend_from_slice(&expiry_slot.to_le_bytes());
        data.extend_from_slice(&self.keys.sign(leaf, &digest));
        data.extend_from_slice(&self.keys.auth_path(leaf));
        data
    }

    pub fn transfer_sol_ix(&self, leaf: u32, expiry: u64, to: &Address, lamports: u64) -> Instruction {
        let args = lamports.to_le_bytes();
        let mut data = self.auth_header(TAG_TRANSFER_SOL, leaf, expiry, &[to.as_array(), &args]);
        data.extend_from_slice(&args);
        Instruction {
            program_id: PROGRAM_ID,
            accounts: vec![
                AccountMeta::new(self.state, false),
                AccountMeta::new(self.wallet, false),
                AccountMeta::new(*to, false),
                AccountMeta::new_readonly(SYSTEM_PROGRAM, false),
            ],
            data,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn transfer_token_ix(
        &self,
        leaf: u32,
        expiry: u64,
        source: &Address,
        mint: &Address,
        destination: &Address,
        amount: u64,
        decimals: u8,
        token_program: &Address,
    ) -> Instruction {
        let mut args = amount.to_le_bytes().to_vec();
        args.push(decimals);
        let body: [&[u8]; 5] = [
            token_program.as_array(),
            source.as_array(),
            mint.as_array(),
            destination.as_array(),
            &args,
        ];
        let mut data = self.auth_header(TAG_TRANSFER_TOKEN, leaf, expiry, &body);
        data.extend_from_slice(&args);
        Instruction {
            program_id: PROGRAM_ID,
            accounts: vec![
                AccountMeta::new(self.state, false),
                AccountMeta::new_readonly(self.wallet, false),
                AccountMeta::new(*source, false),
                AccountMeta::new_readonly(*mint, false),
                AccountMeta::new(*destination, false),
                AccountMeta::new_readonly(*token_program, false),
            ],
            data,
        }
    }

    /// Wrap an arbitrary instruction so it executes with the wallet PDA as signer.
    pub fn execute_ix(&self, leaf: u32, expiry: u64, inner: &Instruction) -> Instruction {
        let n = inner.accounts.len() as u8;
        let flags: Vec<u8> = inner
            .accounts
            .iter()
            .map(|m| (m.is_writable as u8) | ((m.is_signer as u8) << 1))
            .collect();
        let len = (inner.data.len() as u16).to_le_bytes();
        let n_b = [n];
        let mut body: Vec<&[u8]> = vec![inner.program_id.as_array(), &n_b];
        for (m, f) in inner.accounts.iter().zip(flags.iter()) {
            body.push(m.pubkey.as_array());
            body.push(std::slice::from_ref(f));
        }
        body.push(&len);
        body.push(&inner.data);
        let mut data = self.auth_header(TAG_EXECUTE, leaf, expiry, &body);
        data.push(n);
        data.extend_from_slice(&flags);
        data.extend_from_slice(&len);
        data.extend_from_slice(&inner.data);

        let wallet_writable = inner.accounts.iter().any(|m| m.pubkey == self.wallet && m.is_writable);
        let mut accounts = vec![
            AccountMeta::new(self.state, false),
            AccountMeta { pubkey: self.wallet, is_signer: false, is_writable: wallet_writable },
            AccountMeta::new_readonly(inner.program_id, false),
        ];
        for m in &inner.accounts {
            // The wallet PDA signs through `invoke_signed`, never in the outer tx.
            let is_signer = m.is_signer && m.pubkey != self.wallet;
            accounts.push(AccountMeta { pubkey: m.pubkey, is_signer, is_writable: m.is_writable });
        }
        Instruction { program_id: PROGRAM_ID, accounts, data }
    }

    /// Build a rotation to the next tree generation and return it with the new keys.
    pub fn rotate_root_ix(&self, leaf: u32, expiry: u64) -> (Instruction, XmssKeypair) {
        let next = XmssKeypair::from_master_seed(&self.master, self.keys.epoch + 1);
        let mut args = next.root().to_vec();
        args.extend_from_slice(&next.pub_seed);
        let mut data = self.auth_header(TAG_ROTATE_ROOT, leaf, expiry, &[&args]);
        data.extend_from_slice(&args);
        let ix = Instruction {
            program_id: PROGRAM_ID,
            accounts: vec![AccountMeta::new(self.state, false)],
            data,
        };
        (ix, next)
    }
}

/// Decoded vault state account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateView {
    pub epoch: u32,
    pub spent: u64,
    pub actions: u64,
    pub vault_id: [u8; 32],
    pub root: [u8; 16],
    pub pub_seed: [u8; 16],
}

pub fn read_state(svm: &LiteSVM, state: &Address) -> StateView {
    let acc = svm.get_account(state).expect("state account");
    assert_eq!(acc.owner, PROGRAM_ID);
    let d = &acc.data;
    assert_eq!(d.len(), 88);
    assert_eq!(d[0], 0x50);
    StateView {
        epoch: u32::from_le_bytes(d[4..8].try_into().unwrap()),
        spent: u64::from_le_bytes(d[8..16].try_into().unwrap()),
        actions: u64::from_le_bytes(d[16..24].try_into().unwrap()),
        vault_id: d[24..56].try_into().unwrap(),
        root: d[56..72].try_into().unwrap(),
        pub_seed: d[72..88].try_into().unwrap(),
    }
}

/// Serialized size of a legacy transaction on the wire.
pub fn tx_size(tx: &Transaction) -> usize {
    let msg = tx.message.serialize();
    short_vec_len(tx.signatures.len()) + 64 * tx.signatures.len() + msg.len()
}

fn short_vec_len(n: usize) -> usize {
    if n < 0x80 {
        1
    } else if n < 0x4000 {
        2
    } else {
        3
    }
}

/// Outcome of a landed transaction.
#[derive(Debug, Clone, Copy)]
pub struct Landed {
    pub compute_units: u64,
    pub tx_bytes: usize,
}

pub fn send(
    svm: &mut LiteSVM,
    payer: &Keypair,
    ixs: &[Instruction],
) -> Result<Landed, FailedTransactionMetadata> {
    send_with_signers(svm, payer, ixs, &[])
}

pub fn send_with_signers(
    svm: &mut LiteSVM,
    payer: &Keypair,
    ixs: &[Instruction],
    extra: &[&Keypair],
) -> Result<Landed, FailedTransactionMetadata> {
    let mut signers: Vec<&Keypair> = vec![payer];
    signers.extend_from_slice(extra);
    let tx = Transaction::new_signed_with_payer(ixs, Some(&payer.pubkey()), &signers, svm.latest_blockhash());
    let tx_bytes = tx_size(&tx);
    assert!(tx_bytes <= 1232, "transaction is {tx_bytes} bytes, above the 1232-byte packet limit");
    let meta = svm.send_transaction(tx)?;
    // Each test transaction gets a fresh blockhash so identical retries are
    // not deduplicated by the runtime: replay protection must come from the
    // program's bitmask, not from the signature cache.
    svm.expire_blockhash();
    Ok(Landed { compute_units: meta.compute_units_consumed, tx_bytes })
}

/// Assert a failed transaction carries `Custom(code)`.
pub fn assert_custom(res: Result<Landed, FailedTransactionMetadata>, code: u32) {
    match res {
        Ok(l) => panic!("expected custom error {code}, transaction landed: {l:?}"),
        Err(e) => {
            let s = format!("{:?}", e.err);
            assert!(s.contains(&format!("Custom({code})")), "expected Custom({code}), got {s}\nlogs: {:#?}", e.meta.logs);
        }
    }
}

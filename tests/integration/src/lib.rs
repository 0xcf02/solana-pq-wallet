//! Test harness for the Solana PQ Wallet program: a Rust mirror of the
//! TypeScript SDK instruction builders, running against LiteSVM.

use litesvm::{types::FailedTransactionMetadata, LiteSVM};
use pq_xmss::{message_digest, signer::XmssKeypair, vault_id, N, VAULT_ID_BYTES};
use litesvm::types::TransactionMetadata;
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
pub const TAG_SET_GUARDIAN: u8 = 5;
pub const TAG_REVOKE_LEAVES: u8 = 6;
pub const TAG_CONFIRM_ROTATION: u8 = 7;
pub const TAG_GUARDIAN_ESCAPE: u8 = 8;
pub const TAG_SET_ESCAPE_DELAY: u8 = 9;

/// Size of the state account (128 B at n = 16, the v2 layout; 160 B at n = 24).
pub const STATE_LEN: usize = 24 + 4 * N + 40;
/// Size of the pending-rotation account.
pub const PENDING_LEN: usize = 8 + 2 * N;
/// Size of the escape-policy account (protocol v4).
pub const ESCAPE_POLICY_LEN: usize = 48;
/// State version written by the program under test.
pub const STATE_VERSION: u8 = 4;
/// Unix time every test starts at (pinned like the slot, so escape timers
/// are deterministic): 2026-12-16T00:00:00Z.
pub const BASE_UNIX: i64 = 1_797_379_200;
/// Slot every test starts at (LiteSVM 0.18.4 starts at 479,520,000; pinning
/// it keeps expiry arithmetic and benchmarks deterministic).
pub const BASE_SLOT: u64 = 500_000_000;
/// Expiry slot used by tests that do not exercise expiry: nonzero (protocol
/// v3 requires one off rotation) and within the 7-day horizon of `BASE_SLOT`.
pub const EXP: u64 = BASE_SLOT + 1_000_000;
/// Protocol limits (mirror of `programs/pq-wallet/src/policy.rs`).
pub const MAX_EXPIRY_HORIZON_SLOTS: u64 = 1_512_000;
pub const MIN_ESCAPE_DELAY_SECS: u64 = 86_400;
pub const MAX_ESCAPE_DELAY_SECS: u64 = 31_536_000;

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
    pub const GUARDIAN_SIGNATURE_MISSING: u32 = 14;
    pub const INVALID_GUARDIAN: u32 = 15;
    pub const EXPIRY_REQUIRED: u32 = 16;
    pub const EXPIRY_TOO_FAR: u32 = 17;
    pub const INVALID_REVOCATION: u32 = 18;
    pub const INVALID_PENDING_ROTATION: u32 = 19;
    pub const INVALID_ROTATION: u32 = 20;
    pub const NO_GUARDIAN: u32 = 21;
    pub const ESCAPE_NOT_READY: u32 = 22;
    pub const UNSUPPORTED_STATE_VERSION: u32 = 23;
    pub const TOO_MANY_HOOK_ACCOUNTS: u32 = 24;
    pub const ESCAPE_DISABLED: u32 = 25;
    pub const INVALID_ESCAPE_DELAY: u32 = 26;
    pub const INVALID_ESCAPE_POLICY: u32 = 27;
    pub const ROTATION_ALREADY_PENDING: u32 = 28;
}

/// File name of the program build under test (`--features n24` selects the
/// category 3 build).
#[cfg(not(feature = "n24"))]
pub const PROGRAM_SO: &str = "pq_wallet.so";
#[cfg(feature = "n24")]
pub const PROGRAM_SO: &str = "pq_wallet_n24.so";

pub fn program_so_path() -> PathBuf {
    std::env::var("PQ_WALLET_SO").map(PathBuf::from).unwrap_or_else(|_| {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/deploy").join(PROGRAM_SO)
    })
}

/// SHA-256 of the program ELF under test (recorded in benchmark output).
pub fn program_sha256() -> String {
    let elf = std::fs::read(program_so_path()).expect("program ELF");
    pq_xmss::sha256v(&[&elf]).iter().map(|b| format!("{b:02x}")).collect()
}

/// Fresh LiteSVM with the vault program loaded and a funded fee payer.
pub fn setup() -> (LiteSVM, Keypair) {
    let mut svm = LiteSVM::new();
    svm.add_program_from_file(PROGRAM_ID, program_so_path())
        .expect("build the program first: cargo build-sbf --sbf-out-dir target/deploy");
    svm.warp_to_slot(BASE_SLOT);
    set_unix_time(&mut svm, BASE_UNIX);
    let payer = det_keypair(0xfe);
    svm.airdrop(&payer.pubkey(), 100_000_000_000).unwrap();
    (svm, payer)
}

/// A fresh deterministic keypair per call (a process-wide counter), for
/// helpers that need many distinct accounts, such as loader-v3 buffers.
pub fn next_det_keypair() -> Keypair {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(1);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let mut secret = [0xd7u8; 32];
    secret[..8].copy_from_slice(&n.to_le_bytes());
    Keypair::new_from_array(secret)
}

/// Deterministic keypair, so every signed digest (and therefore every CU
/// figure) is reproducible run to run.
pub fn det_keypair(tag: u8) -> Keypair {
    Keypair::new_from_array([tag; 32])
}

/// PDA of `prefix` and a vault id (two 24-byte seeds at n = 24).
pub fn vault_pda(prefix: &[u8], id: &[u8; VAULT_ID_BYTES]) -> Address {
    vault_pda_for(prefix, id, &PROGRAM_ID)
}

/// [`vault_pda`] under another deployment of the program (a copy).
pub fn vault_pda_for(prefix: &[u8], id: &[u8; VAULT_ID_BYTES], program: &Address) -> Address {
    if VAULT_ID_BYTES <= 32 {
        Address::find_program_address(&[prefix, id], program).0
    } else {
        Address::find_program_address(&[prefix, &id[..N], &id[N..]], program).0
    }
}

pub fn state_pda(id: &[u8; VAULT_ID_BYTES]) -> Address {
    vault_pda(b"pq-state", id)
}

pub fn wallet_pda(id: &[u8; VAULT_ID_BYTES]) -> Address {
    vault_pda(b"pq-wallet", id)
}

pub fn pending_pda(id: &[u8; VAULT_ID_BYTES]) -> Address {
    vault_pda(b"pq-pending", id)
}

pub fn escape_pda(id: &[u8; VAULT_ID_BYTES]) -> Address {
    vault_pda(b"pq-escape", id)
}

/// Set the cluster clock's unix timestamp (the slot is unchanged).
pub fn set_unix_time(svm: &mut LiteSVM, unix: i64) {
    let mut clock = svm.get_sysvar::<solana_clock::Clock>();
    clock.unix_timestamp = unix;
    svm.set_sysvar(&clock);
}

/// Current unix timestamp of the LiteSVM clock.
pub fn unix_time(svm: &LiteSVM) -> i64 {
    svm.get_sysvar::<solana_clock::Clock>().unix_timestamp
}

/// An expiry `ahead` slots after the current slot.
pub fn exp_in(svm: &LiteSVM, ahead: u64) -> u64 {
    slot(svm) + ahead
}

/// Client-side view of one vault: its master seed, current tree and PDAs.
pub struct Vault {
    pub master: [u8; 32],
    pub keys: XmssKeypair,
    pub vault_id: [u8; VAULT_ID_BYTES],
    pub state: Address,
    pub wallet: Address,
    pub pending: Address,
    pub escape: Address,
    /// The deployment this wallet belongs to (PDAs, digest and tweak bind it).
    pub program_id: Address,
}

impl Vault {
    pub fn new(master: [u8; 32]) -> Self {
        Self::new_for(master, PROGRAM_ID)
    }

    /// A wallet of another deployment of the program (a rehearsal copy).
    pub fn new_for(master: [u8; 32], program_id: Address) -> Self {
        let keys = XmssKeypair::from_master_seed(&master, 0, program_id.as_array());
        let id = vault_id(&keys.root(), &keys.pub_seed);
        Self {
            master,
            vault_id: id,
            state: vault_pda_for(b"pq-state", &id, &program_id),
            wallet: vault_pda_for(b"pq-wallet", &id, &program_id),
            pending: vault_pda_for(b"pq-pending", &id, &program_id),
            escape: vault_pda_for(b"pq-escape", &id, &program_id),
            program_id,
            keys,
        }
    }

    pub fn initialize_ix(&self, payer: &Address) -> Instruction {
        let mut data = vec![TAG_INITIALIZE];
        data.extend_from_slice(&self.keys.root());
        data.extend_from_slice(&self.keys.pub_seed);
        Instruction {
            program_id: self.program_id,
            accounts: vec![
                AccountMeta::new(*payer, true),
                AccountMeta::new(self.state, false),
                AccountMeta::new_readonly(SYSTEM_PROGRAM, false),
            ],
            data,
        }
    }

    /// `tag || leaf || expiry || R || signature || auth_path`, signed over `body`.
    pub fn auth_header(&self, tag: u8, leaf: u32, expiry_slot: u64, body: &[&[u8]]) -> Vec<u8> {
        self.auth_header_with(&self.keys, tag, leaf, expiry_slot, body)
    }

    /// [`Self::auth_header`] signed by an arbitrary tree of this wallet (the
    /// staged tree for `ConfirmRotation`).
    pub fn auth_header_with(&self, keys: &XmssKeypair, tag: u8, leaf: u32, expiry_slot: u64, body: &[&[u8]]) -> Vec<u8> {
        let flat: Vec<u8> = body.concat();
        let randomizer = keys.randomizer(
            leaf,
            &[self.program_id.as_array(), self.state.as_array(), self.wallet.as_array(), &expiry_slot.to_le_bytes(), &[tag], &flat],
        );
        let digest = message_digest(
            &randomizer,
            self.program_id.as_array(),
            self.state.as_array(),
            self.wallet.as_array(),
            keys.epoch,
            leaf,
            expiry_slot,
            tag,
            body,
        )
        .unwrap();
        let mut data = vec![tag];
        data.extend_from_slice(&leaf.to_le_bytes());
        data.extend_from_slice(&expiry_slot.to_le_bytes());
        data.extend_from_slice(&randomizer);
        data.extend_from_slice(&keys.sign(leaf, &digest));
        data.extend_from_slice(&keys.auth_path(leaf));
        data
    }

    pub fn transfer_sol_ix(&self, leaf: u32, expiry: u64, to: &Address, lamports: u64) -> Instruction {
        let args = lamports.to_le_bytes();
        let mut data = self.auth_header(TAG_TRANSFER_SOL, leaf, expiry, &[to.as_array(), &args]);
        data.extend_from_slice(&args);
        Instruction {
            program_id: self.program_id,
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
        self.transfer_token_hooked_ix(leaf, expiry, source, mint, destination, amount, decimals, token_program, &[])
    }

    /// `TransferToken` with Token-2022 transfer-hook accounts (in the order
    /// `TransferChecked` expects them); each account and its writability is
    /// signed.
    #[allow(clippy::too_many_arguments)]
    pub fn transfer_token_hooked_ix(
        &self,
        leaf: u32,
        expiry: u64,
        source: &Address,
        mint: &Address,
        destination: &Address,
        amount: u64,
        decimals: u8,
        token_program: &Address,
        hooks: &[AccountMeta],
    ) -> Instruction {
        let mut args = amount.to_le_bytes().to_vec();
        args.push(decimals);
        if !hooks.is_empty() {
            args.push(hooks.len() as u8);
            args.extend(hooks.iter().map(|m| m.is_writable as u8));
        }
        let mut body: Vec<&[u8]> =
            vec![token_program.as_array(), source.as_array(), mint.as_array(), destination.as_array(), &args];
        body.extend(hooks.iter().map(|m| m.pubkey.as_array().as_slice()));
        let mut data = self.auth_header(TAG_TRANSFER_TOKEN, leaf, expiry, &body);
        data.extend_from_slice(&args);
        let mut accounts = vec![
            AccountMeta::new(self.state, false),
            AccountMeta::new_readonly(self.wallet, false),
            AccountMeta::new(*source, false),
            AccountMeta::new_readonly(*mint, false),
            AccountMeta::new(*destination, false),
            AccountMeta::new_readonly(*token_program, false),
        ];
        accounts.extend(hooks.iter().map(|m| AccountMeta { is_signer: false, ..m.clone() }));
        Instruction { program_id: self.program_id, accounts, data }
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
        Instruction { program_id: self.program_id, accounts, data }
    }

    /// Stage a rotation to the next tree generation (`RotateRoot`, step 1)
    /// and return it with the new keys.
    pub fn rotate_root_ix(&self, leaf: u32, expiry: u64) -> (Instruction, XmssKeypair) {
        let next = XmssKeypair::from_master_seed(&self.master, self.keys.epoch + 1, self.program_id.as_array());
        (self.stage_tree_ix(leaf, expiry, &next.root(), &next.pub_seed), next)
    }

    /// `RotateRoot` staging an arbitrary tree (used to test bad roots).
    pub fn stage_tree_ix(&self, leaf: u32, expiry: u64, root: &[u8; N], pub_seed: &[u8; N]) -> Instruction {
        let mut args = root.to_vec();
        args.extend_from_slice(pub_seed);
        let mut data = self.auth_header(TAG_ROTATE_ROOT, leaf, expiry, &[&args]);
        data.extend_from_slice(&args);
        Instruction {
            program_id: self.program_id,
            accounts: vec![
                AccountMeta::new(self.state, false),
                AccountMeta::new(self.pending, false),
                AccountMeta::new(self.wallet, false),
                AccountMeta::new_readonly(SYSTEM_PROGRAM, false),
            ],
            data,
        }
    }

    /// `ConfirmRotation` (step 2): signed by `leaf` of the staged tree `next`,
    /// over the current tree's `root || pub_seed`.
    pub fn confirm_rotation_ix(&self, next: &XmssKeypair, leaf: u32, expiry: u64) -> Instruction {
        let root = self.keys.root();
        let data = self.auth_header_with(next, TAG_CONFIRM_ROTATION, leaf, expiry, &[&root, &self.keys.pub_seed]);
        Instruction {
            program_id: self.program_id,
            accounts: vec![
                AccountMeta::new(self.state, false),
                AccountMeta::new(self.pending, false),
                AccountMeta::new(self.wallet, false),
            ],
            data,
        }
    }

    /// Both rotation steps, sent as two transactions; installs the new keys.
    /// `guardian` co-signs both when hybrid mode is on. The stage carries an
    /// expiry 150 slots ahead (required since protocol v4).
    pub fn rotate(
        &mut self,
        svm: &mut LiteSVM,
        payer: &Keypair,
        leaf: u32,
        guardian: Option<&Keypair>,
    ) -> Result<(Landed, Landed), FailedTransactionMetadata> {
        let (stage, next) = self.rotate_root_ix(leaf, exp_in(svm, 150));
        let confirm = self.confirm_rotation_ix(&next, 0, 0);
        let (stage, confirm, extra): (Instruction, Instruction, Vec<&Keypair>) = match guardian {
            Some(g) => (with_signer(stage, &g.pubkey()), with_signer(confirm, &g.pubkey()), vec![g]),
            None => (stage, confirm, vec![]),
        };
        let extra: Vec<&Keypair> = extra.into_iter().filter(|k| k.pubkey() != payer.pubkey()).collect();
        let a = send_with_signers(svm, payer, &[stage], &extra)?;
        let b = send_with_signers(svm, payer, &[confirm], &extra)?;
        self.keys = next;
        Ok((a, b))
    }

    /// `RevokeLeaves`: burn every leaf in `mask`, signed by `leaf`.
    pub fn revoke_leaves_ix(&self, leaf: u32, expiry: u64, mask: u64) -> Instruction {
        let args = mask.to_le_bytes();
        let mut data = self.auth_header(TAG_REVOKE_LEAVES, leaf, expiry, &[&args]);
        data.extend_from_slice(&args);
        Instruction { program_id: self.program_id, accounts: vec![AccountMeta::new(self.state, false)], data }
    }

    /// `GuardianEscape`: PQ-only, signed over the current guardian.
    pub fn guardian_escape_ix(&self, leaf: u32, expiry: u64, guardian: &Address) -> Instruction {
        let data = self.auth_header(TAG_GUARDIAN_ESCAPE, leaf, expiry, &[guardian.as_array()]);
        Instruction {
            program_id: self.program_id,
            accounts: vec![AccountMeta::new(self.state, false), AccountMeta::new_readonly(self.escape, false)],
            data,
        }
    }

    /// `SetEscapeDelay` (protocol v4): opt into the escape with `delay_secs`,
    /// or turn it off with 0. The guardian must be appended with
    /// [`with_signer`].
    pub fn set_escape_delay_ix(&self, leaf: u32, expiry: u64, delay_secs: u64) -> Instruction {
        let args = delay_secs.to_le_bytes();
        let mut data = self.auth_header(TAG_SET_ESCAPE_DELAY, leaf, expiry, &[&args]);
        data.extend_from_slice(&args);
        Instruction {
            program_id: self.program_id,
            accounts: vec![
                AccountMeta::new(self.state, false),
                AccountMeta::new(self.escape, false),
                AccountMeta::new(self.wallet, false),
                AccountMeta::new_readonly(SYSTEM_PROGRAM, false),
            ],
            data,
        }
    }

    /// Enable, change or (with `[0; 32]`) disable hybrid mode. Signer
    /// accounts (current and new guardian) are appended with [`with_signer`].
    pub fn set_guardian_ix(&self, leaf: u32, expiry: u64, new_guardian: &[u8; 32]) -> Instruction {
        let mut data = self.auth_header(TAG_SET_GUARDIAN, leaf, expiry, &[new_guardian]);
        data.extend_from_slice(new_guardian);
        Instruction { program_id: self.program_id, accounts: vec![AccountMeta::new(self.state, false)], data }
    }
}

/// Append `signer` as a read-only signer account (the guardian of hybrid
/// mode). It adds no instruction data.
pub fn with_signer(mut ix: Instruction, signer: &Address) -> Instruction {
    ix.accounts.push(AccountMeta::new_readonly(*signer, true));
    ix
}

/// Decoded vault state account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateView {
    pub version: u8,
    pub epoch: u32,
    pub spent: u64,
    pub actions: u64,
    pub vault_id: [u8; VAULT_ID_BYTES],
    pub root: [u8; N],
    pub pub_seed: [u8; N],
    pub guardian: [u8; 32],
    pub escape_after: u64,
}

pub fn read_state(svm: &LiteSVM, state: &Address) -> StateView {
    read_state_of(svm, state, &PROGRAM_ID)
}

/// [`read_state`] of a wallet of another deployment (`program` owns the state).
pub fn read_state_of(svm: &LiteSVM, state: &Address, program: &Address) -> StateView {
    let acc = svm.get_account(state).expect("state account");
    assert_eq!(acc.owner, *program);
    let d = &acc.data;
    assert_eq!(d.len(), STATE_LEN);
    assert_eq!(d[0], 0x50);
    let root_at = 24 + VAULT_ID_BYTES;
    let guardian_at = root_at + 2 * N;
    StateView {
        version: d[1],
        epoch: u32::from_le_bytes(d[4..8].try_into().unwrap()),
        spent: u64::from_le_bytes(d[8..16].try_into().unwrap()),
        actions: u64::from_le_bytes(d[16..24].try_into().unwrap()),
        vault_id: d[24..root_at].try_into().unwrap(),
        root: d[root_at..root_at + N].try_into().unwrap(),
        pub_seed: d[root_at + N..guardian_at].try_into().unwrap(),
        guardian: d[guardian_at..guardian_at + 32].try_into().unwrap(),
        escape_after: u64::from_le_bytes(d[guardian_at + 32..guardian_at + 40].try_into().unwrap()),
    }
}

/// Current slot of the LiteSVM clock.
pub fn slot(svm: &LiteSVM) -> u64 {
    svm.get_sysvar::<solana_clock::Clock>().slot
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
    send_meta(svm, payer, ixs, extra).map(|(l, _)| l)
}

/// Like [`send_with_signers`], also returning the runtime metadata (logs).
pub fn send_meta(
    svm: &mut LiteSVM,
    payer: &Keypair,
    ixs: &[Instruction],
    extra: &[&Keypair],
) -> Result<(Landed, TransactionMetadata), FailedTransactionMetadata> {
    let mut signers: Vec<&Keypair> = vec![payer];
    signers.extend_from_slice(extra);
    let tx = Transaction::new_signed_with_payer(ixs, Some(&payer.pubkey()), &signers, svm.latest_blockhash());
    let tx_bytes = tx_size(&tx);
    assert!(tx_bytes <= 1232, "transaction is {tx_bytes} bytes, above the 1232-byte packet limit");
    let res = svm.send_transaction(tx);
    // Each test transaction gets a fresh blockhash, failed or not, so identical
    // retries are not deduplicated by the runtime: replay protection must come
    // from the program's bitmask, not from the signature cache.
    svm.expire_blockhash();
    let meta = res?;
    Ok((Landed { compute_units: meta.compute_units_consumed, tx_bytes }, meta))
}

/// Size limit of a v1 transaction (SIMD-0385).
pub const V1_PACKET_LIMIT: usize = 4096;
/// Loaded-accounts-data-size limit requested by v1 transactions. Without
/// config bit 3, SIMD-0385 caps loaded account data at 32 KiB, which the
/// 46.8 KB program alone exceeds (`MaxLoadedAccountsDataSizeExceeded`).
/// 4 MiB also covers Token-2022, the largest program the tests load.
pub const V1_LOADED_ACCOUNTS_LIMIT: u32 = 4 * 1024 * 1024;
/// Compute-unit limit requested by v1 transactions. SIMD-0385: "If bit 2 is
/// not set, the requested compute-unit-limit is 0", and Compute Budget
/// instructions are ignored in v1, so it must be set in the config mask.
pub const V1_COMPUTE_UNIT_LIMIT: u32 = 400_000;

/// Send `ixs` as one v1 transaction (SIMD-0385: up to 4,096 bytes, no
/// lookup tables). Returns the wire size: the serialized v1 message (with its
/// version byte) plus 64 bytes per signature.
pub fn send_v1(
    svm: &mut LiteSVM,
    payer: &Keypair,
    ixs: &[Instruction],
    extra: &[&Keypair],
) -> Result<(Landed, TransactionMetadata), FailedTransactionMetadata> {
    send_v1_cu(svm, payer, ixs, extra, V1_COMPUTE_UNIT_LIMIT)
}

/// [`send_v1`] with an explicit compute-unit limit (at most 1,400,000).
pub fn send_v1_cu(
    svm: &mut LiteSVM,
    payer: &Keypair,
    ixs: &[Instruction],
    extra: &[&Keypair],
    cu_limit: u32,
) -> Result<(Landed, TransactionMetadata), FailedTransactionMetadata> {
    use solana_message::{v1, VersionedMessage};
    use solana_transaction::versioned::VersionedTransaction;
    let mut signers: Vec<&Keypair> = vec![payer];
    signers.extend_from_slice(extra);
    let msg = v1::Message::try_compile_with_config(
        &payer.pubkey(),
        ixs,
        svm.latest_blockhash(),
        v1::TransactionConfig::empty()
            .with_compute_unit_limit(cu_limit)
            .with_loaded_accounts_data_size_limit(V1_LOADED_ACCOUNTS_LIMIT),
    )
    .expect("compile v1 message");
    let sigs = msg.header.num_required_signatures as usize;
    let tx_bytes = msg.serialize().len() + 64 * sigs;
    assert!(tx_bytes <= V1_PACKET_LIMIT, "v1 transaction is {tx_bytes} bytes, above {V1_PACKET_LIMIT}");
    let tx = VersionedTransaction::try_new(VersionedMessage::V1(msg), &signers).expect("sign v1");
    let res = svm.send_transaction(tx);
    svm.expire_blockhash();
    let meta = res?;
    Ok((Landed { compute_units: meta.compute_units_consumed, tx_bytes }, meta))
}

/// Wire size `ixs` would have as one v1 transaction from `payer` (one
/// signature), without sending it.
pub fn v1_size(payer: &Address, ixs: &[Instruction]) -> usize {
    use solana_message::v1;
    let msg = v1::Message::try_compile_with_config(
        payer,
        ixs,
        Default::default(),
        v1::TransactionConfig::empty()
            .with_compute_unit_limit(V1_COMPUTE_UNIT_LIMIT)
            .with_loaded_accounts_data_size_limit(V1_LOADED_ACCOUNTS_LIMIT),
    )
    .expect("compile v1 message");
    msg.serialize().len() + 64 * msg.header.num_required_signatures as usize
}

/// Assert a failed v1 transaction carries `Custom(code)`.
pub fn assert_custom_v1(res: Result<(Landed, TransactionMetadata), FailedTransactionMetadata>, code: u32) {
    assert_custom(res.map(|(l, _)| l), code)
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

/// Loader-v3 (`BPFLoaderUpgradeable`) helpers for the governance tests.
pub mod loader_v3 {
    use super::*;

    pub const ID: Address = Address::from_str_const("BPFLoaderUpgradeab1e11111111111111111111111");
    pub const SYSVAR_RENT: Address = Address::from_str_const("SysvarRent111111111111111111111111111111111");
    pub const SYSVAR_CLOCK: Address = Address::from_str_const("SysvarC1ock11111111111111111111111111111111");
    pub const BUFFER_META: usize = 37;
    pub const PROGRAM_LEN: usize = 36;
    pub const PROGRAMDATA_META: usize = 45;
    const CHUNK: usize = 900;

    pub fn programdata_address(program: &Address) -> Address {
        Address::find_program_address(&[program.as_ref()], &ID).0
    }

    fn create_account(payer: &Address, new: &Address, lamports: u64, space: usize) -> Instruction {
        let mut data = 0u32.to_le_bytes().to_vec();
        data.extend_from_slice(&lamports.to_le_bytes());
        data.extend_from_slice(&(space as u64).to_le_bytes());
        data.extend_from_slice(ID.as_ref());
        Instruction {
            program_id: SYSTEM_PROGRAM,
            accounts: vec![AccountMeta::new(*payer, true), AccountMeta::new(*new, true)],
            data,
        }
    }

    /// Create a buffer, write `elf` into it with `authority` (an Ed25519
    /// key) and return the buffer address.
    pub fn write_buffer(svm: &mut LiteSVM, payer: &Keypair, authority: &Keypair, elf: &[u8]) -> Address {
        let buffer = next_det_keypair();
        let len = BUFFER_META + elf.len();
        let lamports = svm.minimum_balance_for_rent_exemption(len);
        let init = Instruction {
            program_id: ID,
            accounts: vec![AccountMeta::new(buffer.pubkey(), false), AccountMeta::new_readonly(authority.pubkey(), false)],
            data: 0u32.to_le_bytes().to_vec(),
        };
        send_with_signers(svm, payer, &[create_account(&payer.pubkey(), &buffer.pubkey(), lamports, len), init], &[&buffer])
            .expect("create buffer");
        for (i, chunk) in elf.chunks(CHUNK).enumerate() {
            let mut data = 1u32.to_le_bytes().to_vec();
            data.extend_from_slice(&((i * CHUNK) as u32).to_le_bytes());
            data.extend_from_slice(&(chunk.len() as u64).to_le_bytes());
            data.extend_from_slice(chunk);
            let write = Instruction {
                program_id: ID,
                accounts: vec![AccountMeta::new(buffer.pubkey(), false), AccountMeta::new_readonly(authority.pubkey(), true)],
                data,
            };
            send_with_signers(svm, payer, &[write], &[authority]).expect("write buffer");
        }
        buffer.pubkey()
    }

    /// Deploy `elf` as an upgradeable program with `authority` as upgrade authority.
    pub fn deploy(svm: &mut LiteSVM, payer: &Keypair, program: &Keypair, authority: &Keypair, elf: &[u8]) -> Address {
        let buffer = write_buffer(svm, payer, authority, elf);
        let programdata = programdata_address(&program.pubkey());
        let lamports = svm.minimum_balance_for_rent_exemption(PROGRAM_LEN);
        let mut data = 2u32.to_le_bytes().to_vec();
        data.extend_from_slice(&((elf.len() * 2) as u64).to_le_bytes());
        let deploy = Instruction {
            program_id: ID,
            accounts: vec![
                AccountMeta::new(payer.pubkey(), true),
                AccountMeta::new(programdata, false),
                AccountMeta::new(program.pubkey(), false),
                AccountMeta::new(buffer, false),
                AccountMeta::new_readonly(SYSVAR_RENT, false),
                AccountMeta::new_readonly(SYSVAR_CLOCK, false),
                AccountMeta::new_readonly(SYSTEM_PROGRAM, false),
                AccountMeta::new_readonly(authority.pubkey(), true),
            ],
            data,
        };
        send_with_signers(
            svm,
            payer,
            &[create_account(&payer.pubkey(), &program.pubkey(), lamports, PROGRAM_LEN), deploy],
            &[program, authority],
        )
        .expect("deploy");
        // A freshly deployed program becomes invocable in the next slot.
        let slot = svm.get_sysvar::<solana_clock::Clock>().slot;
        svm.warp_to_slot(slot + 1);
        programdata
    }

    /// `SetAuthority` on a buffer or ProgramData account (`new = None` makes
    /// a program immutable; buffers require `Some`).
    pub fn set_authority_ix(account: &Address, current: &Address, new: Option<&Address>) -> Instruction {
        let mut accounts = vec![AccountMeta::new(*account, false), AccountMeta::new_readonly(*current, true)];
        if let Some(n) = new {
            accounts.push(AccountMeta::new_readonly(*n, false));
        }
        Instruction { program_id: ID, accounts, data: 4u32.to_le_bytes().to_vec() }
    }

    /// `Upgrade` `program` from `buffer`; `authority` signs (the PQ wallet PDA via Execute).
    pub fn upgrade_ix(program: &Address, buffer: &Address, spill: &Address, authority: &Address) -> Instruction {
        Instruction {
            program_id: ID,
            accounts: vec![
                AccountMeta::new(programdata_address(program), false),
                AccountMeta::new(*program, false),
                AccountMeta::new(*buffer, false),
                AccountMeta::new(*spill, false),
                AccountMeta::new_readonly(SYSVAR_RENT, false),
                AccountMeta::new_readonly(SYSVAR_CLOCK, false),
                AccountMeta::new_readonly(*authority, true),
            ],
            data: 3u32.to_le_bytes().to_vec(),
        }
    }

    /// Upgrade authority recorded in a ProgramData account.
    pub fn programdata_authority(svm: &LiteSVM, programdata: &Address) -> Option<Address> {
        let d = svm.get_account(programdata).expect("programdata").data;
        assert_eq!(u32::from_le_bytes(d[0..4].try_into().unwrap()), 3, "not a ProgramData account");
        (d[12] == 1).then(|| Address::new_from_array(d[13..45].try_into().unwrap()))
    }

    /// Authority recorded in a buffer account.
    pub fn buffer_authority(svm: &LiteSVM, buffer: &Address) -> Option<Address> {
        let d = svm.get_account(buffer).expect("buffer").data;
        assert_eq!(u32::from_le_bytes(d[0..4].try_into().unwrap()), 1, "not a buffer account");
        (d[4] == 1).then(|| Address::new_from_array(d[5..37].try_into().unwrap()))
    }

    pub fn governed_so(release: &str) -> Vec<u8> {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join(format!("../../target/deploy/governed_demo_{release}.so"));
        std::fs::read(&path).unwrap_or_else(|_| panic!("build {} first (scripts/build-program.sh)", path.display()))
    }
}

/// Token-2022 fixtures: a mint with the `TransferHook` extension, built from
/// raw instructions so every address is deterministic.
pub mod token2022 {
    use super::*;

    pub const TOKEN_2022: Address = Address::from_str_const("TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb");
    pub const ATA_PROGRAM: Address = Address::from_str_const("ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL");
    /// `sha256("spl-transfer-hook-interface:execute")[..8]`.
    const EXECUTE_DISCRIMINATOR: [u8; 8] = [105, 37, 101, 197, 75, 251, 102, 26];
    /// Base mint (82 B) padded to 165, + account type (1) + TLV header (4) +
    /// `TransferHook` value (authority 32 + program id 32).
    const MINT_WITH_HOOK_LEN: usize = 165 + 1 + 4 + 64;

    pub fn hook_so() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/deploy/test_transfer_hook.so")
    }

    pub fn ata(owner: &Address, mint: &Address) -> Address {
        Address::find_program_address(&[owner.as_ref(), TOKEN_2022.as_ref(), mint.as_ref()], &ATA_PROGRAM).0
    }

    pub fn create_ata_ix(payer: &Address, owner: &Address, mint: &Address) -> Instruction {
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
    pub fn validation_data(extra: &Address) -> Vec<u8> {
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

    pub struct Hooked {
        pub vault: Vault,
        pub mint: Address,
        pub source: Address,
        pub destination: Address,
        pub counter: Address,
        pub hooks: Vec<AccountMeta>,
    }

    /// A PQ wallet (seed `seed`) holding tokens of a Token-2022 mint whose
    /// transfer hook is `programs/test-transfer-hook`.
    pub fn setup_hooked(svm: &mut litesvm::LiteSVM, payer: &Keypair, seed: u8) -> Hooked {
        let hook_program = det_keypair(50).pubkey();
        if svm.get_account(&hook_program).is_none() {
            svm.add_program_from_file(hook_program, hook_so()).expect("build test-transfer-hook (scripts/build-program.sh)");
        }
        let vault = Vault::new([seed; 32]);
        send(svm, payer, &[vault.initialize_ix(&payer.pubkey())]).unwrap();
        svm.airdrop(&vault.wallet, 1_000_000_000).unwrap();

        let mint_kp = det_keypair(seed.wrapping_add(51));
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

        let recipient = det_keypair(seed.wrapping_add(53)).pubkey();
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

        let counter = det_keypair(seed.wrapping_add(52)).pubkey();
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

    pub fn token_amount(svm: &litesvm::LiteSVM, account: &Address) -> u64 {
        let d = svm.get_account(account).unwrap().data;
        u64::from_le_bytes(d[64..72].try_into().unwrap())
    }
}

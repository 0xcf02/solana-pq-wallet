//! # Solana PQ Wallet, HSS/LMS build (second review, item 15)
//!
//! A wallet whose actions are authorized by an HSS/LMS key (RFC 8554, with
//! the SHA-256/192 sets of RFC 9858), the stateful hash-based scheme that NIST
//! SP 800-208 approves and that HSMs implement. The key never leaves the HSM;
//! the HSM persists its leaf counter before releasing a signature (SP 800-208
//! §8.1). This program enforces the same rule on chain: every signature
//! carries its global leaf index (`lms_verify::hss_verify_indexed`), and an
//! index is accepted only if it is at least `next_index`, which then becomes
//! `index + 1`. A one-time key used twice (a cloned or rolled-back HSM, a
//! retry) can therefore land at most once, and landing index `k` burns every
//! index below `k`, so a published signature that never landed dies as soon
//! as any later one lands.
//!
//! A separate program with its own id, like the n = 24 build: the governed
//! main program is unchanged. Not deployed; no HSM was exercised (the tests
//! sign with the reference signer of `lms-verify`).
//!
//! Accounts: `state` = PDA(["pq-lms-state", id]), `wallet` =
//! PDA(["pq-lms-wallet", id]), `id = SHA-256("SOLANA-PQ-WALLET-LMS/v1/id" ||
//! first public key)`. The wallet address survives key replacement.
//!
//! Instructions (tag byte, then):
//! * `0` Initialize   `pk_len (u8) || hss_public_key`; accounts `[payer (s, w),
//!   state (w), system program]`. No signature: the id is the first key.
//! * `1` Execute      `auth || n || flags[n] || data_len (u16) || data`;
//!   accounts `[state (w), wallet, target, inner accounts...]`. Any CPI,
//!   signed by the wallet PDA (the body and layout of the main program's
//!   `Execute`).
//! * `2` ReplaceKey   `auth || pk_len (u8) || new_key || sig_len (u16) ||
//!   new_sig`; accounts `[state (w), wallet]`. The current key signs the new key; the
//!   new key signs the current key under the next key epoch (proof of
//!   possession, so a wrong key cannot lock the wallet). `next_index` restarts
//!   after the new key's proof index.
//!
//! `auth = expiry_slot (u64, nonzero, at most MAX_EXPIRY_HORIZON_SLOTS ahead)
//! || sig_len (u16) || hss_signature`. The signed message is
//! `SHA-256("SOLANA-PQ-WALLET-LMS/v1/msg" || program || state || wallet ||
//! le32(key_epoch) || le64(expiry) || tag || body)`.

#![cfg_attr(target_os = "solana", no_std)]

pub mod policy;
pub mod state;

use lms_verify::{hss_verify_indexed, LmsError};
use pinocchio::{
    cpi::{invoke_signed_with_bounds, Seed, Signer},
    error::ProgramError,
    instruction::{InstructionAccount, InstructionView},
    sysvars::{clock::Clock, rent::Rent, Sysvar},
    AccountView, Address, ProgramResult,
};
use pinocchio_system::instructions::{Allocate, Assign, CreateAccount, Transfer};
use pq_xmss::sha256v;
use state::*;

#[cfg(not(feature = "no-entrypoint"))]
mod entrypoint {
    use pinocchio::{no_allocator, nostd_panic_handler, program_entrypoint};

    program_entrypoint!(crate::process_instruction);
    no_allocator!();
    nostd_panic_handler!();
}

pub const STATE_SEED: &[u8] = b"pq-lms-state";
pub const WALLET_SEED: &[u8] = b"pq-lms-wallet";
pub const ID_DOMAIN: &[u8] = b"SOLANA-PQ-WALLET-LMS/v1/id";
pub const MSG_DOMAIN: &[u8] = b"SOLANA-PQ-WALLET-LMS/v1/msg";

pub mod tag {
    pub const INITIALIZE: u8 = 0;
    pub const EXECUTE: u8 = 1;
    pub const REPLACE_KEY: u8 = 2;
}

/// Custom errors (`custom program error: 0x<code>`).
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LmsWalletError {
    InvalidInstruction = 0,
    InvalidStateAccount = 1,
    InvalidSignature = 2,
    /// The signature's leaf index is below `next_index`: that one-time key,
    /// or an earlier one, was already used.
    IndexReused = 3,
    ExpiryRequired = 4,
    SignatureExpired = 5,
    ExpiryTooFar = 6,
    /// Not an HSS public key this program can verify.
    InvalidPublicKey = 7,
    InvalidWalletAccount = 8,
    SelfCpiForbidden = 9,
    AlreadyInitialized = 10,
    InvalidPda = 11,
    TooManyAccounts = 12,
    InvalidAccountFlags = 13,
    /// The leaf index space of the key is exhausted.
    IndexExhausted = 14,
}

impl From<LmsWalletError> for ProgramError {
    fn from(e: LmsWalletError) -> Self {
        ProgramError::Custom(e as u32)
    }
}

pub fn process_instruction(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    let accounts: &[AccountView] = accounts;
    let (tag, rest) = data.split_first().ok_or(ProgramError::InvalidInstructionData)?;
    match *tag {
        tag::INITIALIZE => initialize(program_id, accounts, rest),
        tag::EXECUTE => execute(program_id, accounts, rest),
        tag::REPLACE_KEY => replace_key(program_id, accounts, rest),
        _ => Err(ProgramError::InvalidInstructionData),
    }
}

/// The wallet id of a first public key.
pub fn wallet_id(first_key: &[u8]) -> [u8; 32] {
    sha256v(&[ID_DOMAIN, first_key])
}

/// Read a `u8`-length-prefixed field.
fn take_u8(data: &[u8]) -> Result<(&[u8], &[u8]), LmsWalletError> {
    let (&n, rest) = data.split_first().ok_or(LmsWalletError::InvalidInstruction)?;
    if rest.len() < n as usize {
        return Err(LmsWalletError::InvalidInstruction);
    }
    Ok(rest.split_at(n as usize))
}

/// Read a `u16`-length-prefixed field.
fn take_u16(data: &[u8]) -> Result<(&[u8], &[u8]), LmsWalletError> {
    if data.len() < 2 {
        return Err(LmsWalletError::InvalidInstruction);
    }
    let n = u16::from_le_bytes([data[0], data[1]]) as usize;
    if data.len() - 2 < n {
        return Err(LmsWalletError::InvalidInstruction);
    }
    Ok(data[2..].split_at(n))
}

fn initialize(program_id: &Address, accounts: &[AccountView], args: &[u8]) -> ProgramResult {
    let [payer, state_acc, system_program, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    let (pk, rest) = take_u8(args)?;
    if !rest.is_empty() {
        return Err(LmsWalletError::InvalidInstruction.into());
    }
    policy::check_public_key(pk)?;
    if !payer.is_signer() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    if system_program.address() != &pinocchio_system::ID {
        return Err(LmsWalletError::InvalidInstruction.into());
    }
    let id = wallet_id(pk);
    let (state_pda, state_bump) = Address::find_program_address(&[STATE_SEED, &id], program_id);
    if state_acc.address() != &state_pda {
        return Err(LmsWalletError::InvalidPda.into());
    }
    if state_acc.owned_by(program_id) {
        return Err(LmsWalletError::AlreadyInitialized.into());
    }
    let (_, wallet_bump) = Address::find_program_address(&[WALLET_SEED, &id], program_id);
    let bump = [state_bump];
    let seeds = [Seed::from(STATE_SEED), Seed::from(&id[..]), Seed::from(&bump)];
    let signer = Signer::from(&seeds);
    let rent = Rent::get()?.try_minimum_balance(STATE_LEN)?;
    if state_acc.lamports() == 0 {
        CreateAccount { from: payer, to: state_acc, lamports: rent, space: STATE_LEN as u64, owner: program_id }
            .invoke_signed(&[signer])?;
    } else {
        // Pre-funded by anyone: top up, allocate and assign instead of failing.
        let top_up = rent.saturating_sub(state_acc.lamports());
        if top_up > 0 {
            Transfer { from: payer, to: state_acc, lamports: top_up }.invoke()?;
        }
        Allocate { account: state_acc, space: STATE_LEN as u64 }.invoke_signed(core::slice::from_ref(&signer))?;
        Assign { account: state_acc, owner: program_id }.invoke_signed(&[signer])?;
    }
    let mut view = *state_acc;
    let mut data = view.try_borrow_mut()?;
    LmsState::init(&mut data, state_bump, wallet_bump, &id, pk);
    Ok(())
}

/// Parsed authorization header.
struct Auth<'a> {
    expiry: u64,
    sig: &'a [u8],
}

fn split_auth(data: &[u8]) -> Result<(Auth<'_>, &[u8]), LmsWalletError> {
    if data.len() < 8 {
        return Err(LmsWalletError::InvalidInstruction);
    }
    let expiry = u64::from_le_bytes(data[..8].try_into().unwrap());
    let (sig, rest) = take_u16(&data[8..])?;
    Ok((Auth { expiry, sig }, rest))
}

/// What a successful authorization hands to the action.
struct Authorized {
    id: [u8; 32],
    wallet_bump: u8,
}

/// Check expiry, the state account, the HSS signature over the action and
/// the monotone index; advance `next_index` before any CPI. With
/// `key_override` (`ReplaceKey`'s proof), the signature is checked against
/// that key under `key_epoch + 1` and the state is not changed here.
#[allow(clippy::too_many_arguments)]
fn authorize(
    program_id: &Address,
    state: &AccountView,
    wallet: &Address,
    action: u8,
    auth: &Auth,
    body: &[&[u8]],
) -> Result<Authorized, ProgramError> {
    let now = Clock::get()?.slot;
    policy::check_expiry(auth.expiry, now)?;
    let mut view = *state;
    let mut data = view.try_borrow_mut()?;
    let mut st = LmsState::load(program_id, state, &mut data)?;
    let id = st.id();
    let wallet_bump = st.wallet_bump();
    let expected_wallet = Address::derive_address(&[WALLET_SEED, &id], Some(wallet_bump), program_id);
    if wallet != &expected_wallet {
        return Err(LmsWalletError::InvalidWalletAccount.into());
    }
    let msg = message(program_id, state.address(), wallet, st.key_epoch(), auth.expiry, action, body);
    let index = hss_verify_indexed(st.public_key(), &msg, auth.sig).map_err(sig_error)?;
    let next = policy::advance(st.next_index(), index)?;
    st.set_next_index(next);
    st.set_actions(st.actions().saturating_add(1));
    Ok(Authorized { id, wallet_bump })
}

fn sig_error(e: LmsError) -> ProgramError {
    match e {
        LmsError::Invalid | LmsError::Malformed => LmsWalletError::InvalidSignature.into(),
        LmsError::Unsupported => LmsWalletError::InvalidPublicKey.into(),
    }
}

/// The message an HSS key signs for an action.
pub fn message(
    program_id: &Address,
    state: &Address,
    wallet: &Address,
    key_epoch: u32,
    expiry: u64,
    action: u8,
    body: &[&[u8]],
) -> [u8; 32] {
    const MAX_BODY: usize = 4 + 2 * MAX_EXEC_ACCOUNTS;
    let epoch = key_epoch.to_le_bytes();
    let exp = expiry.to_le_bytes();
    let t = [action];
    let mut parts: [&[u8]; 7 + MAX_BODY] = [&[]; 7 + MAX_BODY];
    parts[0] = MSG_DOMAIN;
    parts[1] = program_id.as_array();
    parts[2] = state.as_array();
    parts[3] = wallet.as_array();
    parts[4] = &epoch;
    parts[5] = &exp;
    parts[6] = &t;
    let n = body.len().min(MAX_BODY);
    parts[7..7 + n].copy_from_slice(&body[..n]);
    sha256v(&parts[..7 + n])
}

/// Most accounts of the inner instruction (as in the main program).
pub const MAX_EXEC_ACCOUNTS: usize = 16;
const FLAG_WRITABLE: u8 = 0b01;
const FLAG_SIGNER: u8 = 0b10;

/// Parsed `Execute` arguments: the layout of the main program's `Execute`.
pub struct ExecArgs<'a> {
    pub n_byte: &'a [u8],
    pub flags: &'a [u8],
    pub len_bytes: &'a [u8],
    pub cpi_data: &'a [u8],
}

/// Parse `n || flags[n] || data_len (u16 le) || data` with an exact fit (a
/// copy of `pq_wallet::instructions::execute::parse_args`, whose crate cannot
/// be a dependency of another SBF program because it is a cdylib).
pub fn parse_exec_args(args: &[u8]) -> Result<ExecArgs<'_>, LmsWalletError> {
    let (&n, rest) = args.split_first().ok_or(LmsWalletError::InvalidInstruction)?;
    let n = n as usize;
    if n > MAX_EXEC_ACCOUNTS {
        return Err(LmsWalletError::TooManyAccounts);
    }
    if rest.len() < n + 2 {
        return Err(LmsWalletError::InvalidInstruction);
    }
    let (flags, rest) = rest.split_at(n);
    let (len_bytes, cpi_data) = rest.split_at(2);
    if cpi_data.len() != u16::from_le_bytes([len_bytes[0], len_bytes[1]]) as usize {
        return Err(LmsWalletError::InvalidInstruction);
    }
    if flags.iter().any(|f| f & !(FLAG_WRITABLE | FLAG_SIGNER) != 0) {
        return Err(LmsWalletError::InvalidAccountFlags);
    }
    Ok(ExecArgs { n_byte: &args[..1], flags, len_bytes, cpi_data })
}

fn execute(program_id: &Address, accounts: &[AccountView], data: &[u8]) -> ProgramResult {
    let [state, wallet, target, metas @ ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    let (auth, args) = split_auth(data)?;
    let ExecArgs { n_byte, flags, len_bytes, cpi_data } = parse_exec_args(args)?;
    let n = flags.len();
    if metas.len() < n {
        return Err(LmsWalletError::InvalidInstruction.into());
    }
    if target.address() == program_id {
        return Err(LmsWalletError::SelfCpiForbidden.into());
    }
    let metas = &metas[..n];
    let mut body: [&[u8]; 4 + 2 * MAX_EXEC_ACCOUNTS] = [&[]; 4 + 2 * MAX_EXEC_ACCOUNTS];
    body[0] = target.address().as_array();
    body[1] = n_byte;
    let mut k = 2;
    for i in 0..n {
        body[k] = metas[i].address().as_array();
        body[k + 1] = &flags[i..i + 1];
        k += 2;
    }
    body[k] = len_bytes;
    body[k + 1] = cpi_data;
    k += 2;
    let ok = authorize(program_id, state, wallet.address(), tag::EXECUTE, &auth, &body[..k])?;

    let mut ix_accounts = [const { core::mem::MaybeUninit::<InstructionAccount>::uninit() }; MAX_EXEC_ACCOUNTS];
    for i in 0..n {
        ix_accounts[i].write(InstructionAccount::new(metas[i].address(), flags[i] & FLAG_WRITABLE != 0, flags[i] & FLAG_SIGNER != 0));
    }
    let ix = InstructionView {
        program_id: target.address(),
        data: cpi_data,
        // SAFETY: the first `n` entries were initialized above.
        accounts: unsafe { core::slice::from_raw_parts(ix_accounts.as_ptr() as *const InstructionAccount, n) },
    };
    let bump = [ok.wallet_bump];
    let seeds = [Seed::from(WALLET_SEED), Seed::from(&ok.id[..]), Seed::from(&bump)];
    invoke_signed_with_bounds::<MAX_EXEC_ACCOUNTS, AccountView>(&ix, metas, &[Signer::from(&seeds)])
}

fn replace_key(program_id: &Address, accounts: &[AccountView], data: &[u8]) -> ProgramResult {
    let [state, wallet, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    let (auth, args) = split_auth(data)?;
    let (new_pk, rest) = take_u8(args)?;
    let (new_sig, rest) = take_u16(rest)?;
    if !rest.is_empty() {
        return Err(LmsWalletError::InvalidInstruction.into());
    }
    policy::check_public_key(new_pk)?;
    // The current key signs the new key (and burns its index).
    let current: ([u8; MAX_PUBLIC_KEY], usize, u32) = {
        let mut view = *state;
        let mut d = view.try_borrow_mut()?;
        let st = LmsState::load(program_id, state, &mut d)?;
        let mut copy = [0u8; MAX_PUBLIC_KEY];
        let pk = st.public_key();
        copy[..pk.len()].copy_from_slice(pk);
        (copy, pk.len(), st.key_epoch())
    };
    let pk_len_byte = [new_pk.len() as u8];
    authorize(program_id, state, wallet.address(), tag::REPLACE_KEY, &auth, &[&pk_len_byte, new_pk])?;
    // Proof of possession: the new key signs the current key under the next
    // key epoch, with the same expiry.
    let next_epoch = current.2.checked_add(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let cur_len_byte = [current.1 as u8];
    let msg = message(
        program_id,
        state.address(),
        wallet.address(),
        next_epoch,
        auth.expiry,
        tag::REPLACE_KEY,
        &[&cur_len_byte, &current.0[..current.1]],
    );
    let proof_index = hss_verify_indexed(new_pk, &msg, new_sig).map_err(sig_error)?;
    let next = policy::advance(0, proof_index)?;
    let mut view = *state;
    let mut d = view.try_borrow_mut()?;
    let mut st = LmsState::load(program_id, state, &mut d)?;
    st.replace_key(new_pk, next_epoch, next);
    Ok(())
}

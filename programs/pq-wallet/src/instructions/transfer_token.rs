//! `TransferToken { auth, amount: u64, decimals: u8, [n_extra: u8, flags: [u8; n_extra]] }`
//!
//! Accounts:
//! 0. `[writable]` state PDA
//! 1. `[]`         wallet PDA (token account authority)
//! 2. `[writable]` source token account (owned by the wallet PDA)
//! 3. `[]`         mint
//! 4. `[writable]` destination token account
//! 5. `[]`         token program (SPL Token or Token-2022)
//! 6.. `n_extra` transfer-hook accounts (Token-2022 `TransferHook` mints): the
//!     hook program, its validation account and every extra account it lists,
//!     in the order `TransferChecked` expects them
//! *. optional trailing accounts: the guardian as signer (hybrid mode)
//!
//! `flags[i]`: bit 0 = writable. No other bit may be set: hook accounts are
//! never signers.
//!
//! Signed body:
//! `token_program || source || mint || destination || args || extra_pubkey_0 || ... `
//! where `args = amount (u64 le) || decimals (u8) [|| n_extra || flags]`.
//! Without hook accounts the body is byte-identical to protocol v2.
//!
//! Uses `TransferChecked`, so the mint and its decimals are enforced by the
//! token program as well as by the signature. Every hook account and its
//! writability is signed, so a relayer cannot redirect the hook.

use super::{authorize, check_wallet, split_auth, Tree};
use crate::{error::VaultError, signer_seeds, tag, WALLET_SEED};
use core::{mem::MaybeUninit, slice::from_raw_parts};
use pinocchio::{
    cpi::{invoke_signed_with_bounds, Signer},
    error::ProgramError,
    instruction::{InstructionAccount, InstructionView},
    AccountView, Address, ProgramResult,
};
use pinocchio_token::{TokenInterface, TokenProgram};

/// Maximum number of transfer-hook accounts.
pub const MAX_HOOK_ACCOUNTS: usize = 8;
const FLAG_WRITABLE: u8 = 0b01;
/// `TransferChecked` instruction discriminator (SPL Token and Token-2022).
const TRANSFER_CHECKED: u8 = 12;

/// Parsed `TransferToken` arguments.
pub struct TokenArgs<'a> {
    pub amount: u64,
    pub decimals: u8,
    pub hook_flags: &'a [u8],
}

/// Parse `amount || decimals [|| n_extra || flags]` with an exact fit.
pub fn parse_args(args: &[u8]) -> Result<TokenArgs<'_>, VaultError> {
    if args.len() < 9 {
        return Err(VaultError::InvalidInstruction);
    }
    let amount = u64::from_le_bytes(args[..8].try_into().unwrap());
    let decimals = args[8];
    let hook_flags: &[u8] = match args.len() {
        9 => &[],
        _ => {
            let n = args[9] as usize;
            if n == 0 {
                return Err(VaultError::InvalidInstruction);
            }
            if n > MAX_HOOK_ACCOUNTS {
                return Err(VaultError::TooManyHookAccounts);
            }
            if args.len() != 10 + n {
                return Err(VaultError::InvalidInstruction);
            }
            &args[10..]
        }
    };
    if hook_flags.iter().any(|f| f & !FLAG_WRITABLE != 0) {
        return Err(VaultError::InvalidAccountFlags);
    }
    Ok(TokenArgs { amount, decimals, hook_flags })
}

pub fn process(program_id: &Address, accounts: &[AccountView], data: &[u8]) -> ProgramResult {
    let [state, wallet, source, mint, destination, token_program, rest @ ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    let (auth, args) = split_auth(data)?;
    let parsed = parse_args(args)?;
    let n = parsed.hook_flags.len();
    if rest.len() < n {
        return Err(ProgramError::NotEnoughAccountKeys);
    }
    let hooks = &rest[..n];
    TokenProgram::verify(token_program.address()).map_err(|_| VaultError::InvalidProgram)?;

    let mut body: [&[u8]; 5 + MAX_HOOK_ACCOUNTS] = [&[]; 5 + MAX_HOOK_ACCOUNTS];
    body[0] = token_program.address().as_array();
    body[1] = source.address().as_array();
    body[2] = mint.address().as_array();
    body[3] = destination.address().as_array();
    body[4] = args;
    for (i, h) in hooks.iter().enumerate() {
        body[5 + i] = h.address().as_array();
    }
    let ok = authorize(program_id, accounts, state, tag::TRANSFER_TOKEN, &auth, &body[..5 + n], Tree::Current)?;
    check_wallet(wallet, &ok)?;

    let mut ix_data = [0u8; 10];
    ix_data[0] = TRANSFER_CHECKED;
    ix_data[1..9].copy_from_slice(&parsed.amount.to_le_bytes());
    ix_data[9] = parsed.decimals;

    const MAX: usize = 4 + MAX_HOOK_ACCOUNTS;
    let mut metas = [const { MaybeUninit::<InstructionAccount>::uninit() }; MAX];
    metas[0].write(InstructionAccount::writable(source.address()));
    metas[1].write(InstructionAccount::readonly(mint.address()));
    metas[2].write(InstructionAccount::writable(destination.address()));
    metas[3].write(InstructionAccount::readonly_signer(wallet.address()));
    let mut views: [AccountView; MAX] = [*source; MAX];
    views[1] = *mint;
    views[2] = *destination;
    views[3] = *wallet;
    for i in 0..n {
        metas[4 + i].write(InstructionAccount::new(
            hooks[i].address(),
            parsed.hook_flags[i] & FLAG_WRITABLE != 0,
            false,
        ));
        views[4 + i] = hooks[i];
    }
    let ix = InstructionView {
        program_id: token_program.address(),
        data: &ix_data,
        // SAFETY: the first `4 + n` entries were initialized above.
        accounts: unsafe { from_raw_parts(metas.as_ptr() as *const InstructionAccount, 4 + n) },
    };

    let bump = [ok.wallet_bump];
    let seeds = signer_seeds(WALLET_SEED, &ok.vault_id, &bump);
    invoke_signed_with_bounds::<MAX, AccountView>(&ix, &views[..4 + n], &[Signer::from(&seeds)])
}

use pinocchio::error::ProgramError;

/// Custom program errors. On-chain they surface as
/// `custom program error: 0x<code>`.
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VaultError {
    /// Instruction data has the wrong length or layout.
    InvalidInstruction = 0,
    /// Leaf index is outside the 64-leaf tree.
    InvalidLeafIndex = 1,
    /// The one-time key was already used (replay attempt).
    LeafAlreadySpent = 2,
    /// The Merkle-Winternitz signature does not verify against the root.
    InvalidSignature = 3,
    /// The signed intent's expiry slot has passed.
    SignatureExpired = 4,
    /// Leaf 63 is reserved for `RotateRoot`, so a wallet can never be bricked.
    ReservedLeaf = 5,
    /// State account has the wrong owner, size, discriminator or address.
    InvalidStateAccount = 6,
    /// Wallet account is not the vault's wallet PDA.
    InvalidWalletAccount = 7,
    /// A program account does not match the expected program id.
    InvalidProgram = 8,
    /// Execute requested more CPI accounts than supported.
    TooManyAccounts = 9,
    /// Execute may not call back into the vault program.
    SelfCpiForbidden = 10,
    /// The vault was already initialized.
    AlreadyInitialized = 11,
    /// A PDA passed to Initialize does not match its seeds.
    InvalidPda = 12,
    /// An Execute account flag byte has unknown bits set.
    InvalidAccountFlags = 13,
    /// Hybrid mode is on and the guardian (Ed25519 co-signer) did not sign,
    /// or `SetGuardian` names a new guardian that did not sign.
    GuardianSignatureMissing = 14,
    /// The guardian may not be the wallet PDA, the state PDA or the program.
    InvalidGuardian = 15,
}

impl From<VaultError> for ProgramError {
    #[inline(always)]
    fn from(e: VaultError) -> Self {
        ProgramError::Custom(e as u32)
    }
}

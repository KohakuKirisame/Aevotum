//! Offline signing and encrypted backups for N0 members.
use std::fmt;

pub use aevotum_sdk::{core, evidence};
#[cfg(feature = "agreements")]
pub mod agreements;
pub mod files;
#[cfg(feature = "custody")]
pub mod keystore;
pub mod request;
#[cfg(feature = "custody")]
pub mod terminal;
#[cfg(feature = "n1-wallet")]
pub mod wallet;
#[cfg(feature = "custody")]
mod wire;

/// Only fixed error codes cross the file and terminal boundaries.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Error {
    Format,
    Limit,
    Unsupported,
    KdfLimit,
    Password,
    Unlock,
    Entropy,
    KeyMismatch,
    Evidence,
    Intent,
    Proofs,
    ReviewMismatch,
    Confirmation,
    Member,
    Threshold,
    Io,
    Terminal,
    Cancelled,
    Permissions,
}
impl Error {
    pub fn code(self) -> &'static str {
        match self {
            Self::Format => "MALFORMED",
            Self::Limit => "RESOURCE_LIMIT",
            Self::Unsupported => "UNSUPPORTED_PROFILE",
            Self::KdfLimit => "KDF_LIMIT",
            Self::Password => "PASSWORD_POLICY",
            Self::Unlock => "UNLOCK_FAILED",
            Self::Entropy => "ENTROPY_FAILURE",
            Self::KeyMismatch => "KEY_MISMATCH",
            Self::Evidence => "EVIDENCE_REJECTED",
            Self::Intent => "INTENT_REJECTED",
            Self::Proofs => "WITNESSES_REJECTED",
            Self::ReviewMismatch => "REQUEST_MISMATCH",
            Self::Confirmation => "CONFIRMATION_REQUIRED",
            Self::Member => "MEMBER_MISMATCH",
            Self::Threshold => "AUTHORIZATION_REJECTED",
            Self::Io => "FILE_IO",
            Self::Terminal => "TERMINAL_REQUIRED",
            Self::Cancelled => "CANCELLED",
            Self::Permissions => "KEY_FILE_PERMISSIONS",
        }
    }
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}
impl std::error::Error for Error {}
pub type Result<T> = std::result::Result<T, Error>;

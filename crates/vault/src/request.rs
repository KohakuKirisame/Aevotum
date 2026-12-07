//! Public request review plus Vault-specific human confirmation and signing.
use crate::{
    Error, Result,
    core::{CanonicalIntent, Digest, Policy},
    evidence::{VerificationContext, VerifiedEvidence},
};
use aevotum_sdk::request as sdk;
pub use sdk::{MAX_REQUEST_BYTES, hex};

pub const MAX_RESPONSE_BYTES: usize = 32 * 1024;

impl From<sdk::Error> for Error {
    fn from(error: sdk::Error) -> Self {
        match error {
            sdk::Error::Format => Self::Format,
            sdk::Error::Limit => Self::Limit,
            sdk::Error::Unsupported => Self::Unsupported,
            sdk::Error::Evidence => Self::Evidence,
            sdk::Error::Intent => Self::Intent,
            sdk::Error::Proofs => Self::Proofs,
            sdk::Error::ReviewMismatch => Self::ReviewMismatch,
        }
    }
}

pub fn export(
    intent: &[u8],
    proofs: &[u8],
    bundle: &[u8],
    trust: VerificationContext,
) -> Result<Vec<u8>> {
    Ok(sdk::export(intent, proofs, bundle, trust)?)
}

/// A verified SDK request with the optional Vault confirmation and signing operations.
pub struct ReviewedRequest(sdk::ReviewedRequest);
impl ReviewedRequest {
    pub fn open(bytes: &[u8], trust: VerificationContext) -> Result<Self> {
        Ok(Self(sdk::ReviewedRequest::open(bytes, trust)?))
    }
    pub fn open_with_evidence(bytes: &[u8], trust: VerificationContext) -> Result<(Self, &[u8])> {
        let (review, evidence) = sdk::ReviewedRequest::open_with_evidence(bytes, trust)?;
        Ok((Self(review), evidence))
    }
    pub fn review(&self) -> String {
        self.0.review()
    }
    pub fn id(&self) -> Digest {
        self.0.id()
    }
    pub fn intent(&self) -> &CanonicalIntent {
        self.0.intent()
    }
    pub fn signing_policy(&self) -> &Policy {
        self.0.signing_policy()
    }
    pub fn snapshot(&self) -> &VerifiedEvidence {
        self.0.snapshot()
    }
}

#[cfg(feature = "custody")]
mod custody;

#[cfg(feature = "custody")]
pub use custody::{ConfirmedRequest, Registration};

//! N0 authorization and deterministic local ledger transitions.
//! Every required component verifies before an atomic next state is returned.
//! Imported state authentication and distributed finality are separate concerns.

#[cfg(feature = "agreements")]
pub mod agreements;
mod authorization;
mod diagnostic;
mod error;
pub mod execution;
mod ledger;
pub mod local_log;
mod structure;
use aevotum_core::*;
pub use authorization::{
    AuthorizedIntent, VerifiedGenesis, registration_message, signing_policy, verify_authorization,
    verify_genesis,
};
pub use error::Error;
pub use ledger::{
    Account, LedgerState, PendingRecovery, Registry, Transition, advance_height, apply,
    apply_encoded,
};
pub use structure::{validate_configuration, validate_policy};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthorityStatus {
    Active,
    RecoveryPending,
}

/// Caller-trusted input, not a verified-state capability. Authenticate or replay
/// external state before supplying it here. No balances are represented in W04.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthoritySnapshot {
    pub subject_id: SubjectId,
    pub auth_epoch: u64,
    pub payment_policy: Policy,
    pub recovery_descriptor: RecoveryDescriptor,
    pub recovery_commitment: Digest,
    pub spend_nonce: u64,
    pub recovery_seq: u64,
    pub status: AuthorityStatus,
}

/// Explicit trust and resource inputs. A host must reserve the returned
/// signature cost across operations; this object does not maintain a ledger.
#[derive(Clone, Debug)]
pub struct VerificationContext {
    pub chain: ChainContext,
    pub height: u64,
    pub registered_subjects: Vec<SubjectId>,
    pub remaining_signature_checks: usize,
}

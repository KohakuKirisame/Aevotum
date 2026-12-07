//! A single entry point for Aevotum application developers.
//!
//! The facade exposes canonical encoding, identifiers and real signature
//! primitives, N0 authorization and deterministic local ledger transitions.
//! Offline evidence verifies a complete local history against explicit trust and
//! an expected endpoint. Hosts can anchor a checkpoint in an external log or chain.
//!
//! # Features
//!
//! - `verify` (default): signatures, authorization and local transitions and offline evidence.
//! - `signing`: real signature providers and caller-supplied entropy, without Vault storage.
//! - `agreements`: two-party agreement authorization, local registration and historical verification; also enables `verify`.
//! - `cnsa2`: ML-DSA-87 verification, ML-KEM-1024 and SHA-384 for applications.
//!   Add `signing` to create ML-DSA-87 signatures.
//! - `client`: checkpoint commitments and a host-supplied external anchor transport.
//!
//! With default features disabled, only `core` and project metadata are exposed.
//! Features are additive build selections, not authorization or security checks.
//!
//! ```
//! use aevotum_sdk::{IMPLEMENTATION_STAGE, SDK_VERSION};
//! println!("Aevotum SDK {SDK_VERSION}; stage: {IMPLEMENTATION_STAGE}");
//! ```

/// Shared protocol types and canonical encoding, implemented in the core crate.
pub use aevotum_core as core;
pub use aevotum_core::{IMPLEMENTATION_STAGE, PROJECT_NAME};

/// Version of the SDK package in this checkout.
pub const SDK_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Raw signature primitives, available with `verify` independently of `signing`.
/// These functions do not evaluate policies or ledger state.
#[cfg(feature = "verify")]
pub use aevotum_crypto::{
    CryptoError, check_signature_lengths, verify as verify_signature,
    verify_intent as verify_intent_signature,
};

/// Policy evaluation namespace, available with `verify`.
#[cfg(feature = "verify")]
pub use aevotum_policy as policy;

/// Evidence verification namespace, available with `verify`.
#[cfg(feature = "verify")]
pub use aevotum_evidence as evidence;

/// Offline signing-request review using external trust and canonical proposal bytes.
#[cfg(feature = "verify")]
pub mod request;

/// Cryptographic provider namespace, available with `signing`, without a keystore.
#[cfg(feature = "signing")]
pub use aevotum_crypto as signing;

/// Two-party agreement construction, authorization and offline historical verification.
#[cfg(feature = "agreements")]
pub mod agreements {
    pub use aevotum_core::agreement::*;
    pub use aevotum_evidence::agreements::{
        Capacity, History, MAX_REQUEST_BYTES, PROFILE, RecordReport, Reviewed, Trust,
        complete_recovery, export_request, extend_recovery, opening, review_request, verify,
    };
    pub use aevotum_policy::agreements::{
        ConfirmedRecord, Event, Failure, State, verify_claimed_signatures,
    };
}

/// External checkpoint commitments and host-supplied anchor adapters.
#[cfg(feature = "client")]
pub mod client;

/// Application primitives for the CNSA 2.0 parameter selection.
#[cfg(feature = "cnsa2")]
pub mod cnsa2 {
    pub use aevotum_core::registry::CNSA2_V1 as PARAMETERS;
    #[cfg(feature = "signing")]
    pub use aevotum_crypto::cnsa2::SigningKey;
    pub use aevotum_crypto::cnsa2::{
        DecapsulationKey, SharedSecret, encapsulate, sha384, verify_signature,
    };
    pub use aevotum_crypto::{CryptoError, TryCryptoRng};
}

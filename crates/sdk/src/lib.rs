//! A single entry point for Aevotum application developers.
//!
//! The facade currently exposes project metadata and feature-gated namespaces.
//! Protocol verification, signing, agreements, and RPC operations are under
//! development; no operation is represented as implemented here.
//!
//! # Features
//!
//! - `verify` (default): policy and evidence namespaces for offline verification.
//! - `signing`: the cryptographic provider namespace, without Vault storage.
//! - `agreements`: an agreement namespace; also enables `verify`.
//! - `client`: a namespace reserved for optional network client adapters.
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

/// Policy evaluation namespace, available with `verify`.
#[cfg(feature = "verify")]
pub use aevotum_policy as policy;

/// Evidence verification namespace, available with `verify`.
#[cfg(feature = "verify")]
pub use aevotum_evidence as evidence;

/// Cryptographic provider namespace, available with `signing`.
/// Provider operations are under development; this does not include a keystore.
#[cfg(feature = "signing")]
pub use aevotum_crypto as signing;

/// Agreement construction and historical evidence APIs are under development.
#[cfg(feature = "agreements")]
pub mod agreements {}

/// Optional RPC adapters will be added when N1 has a defined RPC contract.
/// This scaffold has no HTTP runtime and opens no network connections.
#[cfg(feature = "client")]
pub mod client {}

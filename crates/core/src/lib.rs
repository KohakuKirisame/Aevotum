//! Bounded canonical intent encoding and domain-separated identifiers.
//!
//! A [`CanonicalIntent`] establishes wire-format validity, not signature validity,
//! authorization, freshness, or ledger acceptance. Those checks belong to the
//! policy and cryptographic layers.

mod codec;
mod digest;
mod types;
mod wire;

pub use codec::{CanonicalIntent, decode_intent, encode_intent, encode_policy};
pub use digest::{
    encode_genesis, encode_key_pop, encode_registry, genesis_digest, intent_id, key_id,
    policy_digest, recovery_commitment, registry_digest, subject_id, target_digest,
};
pub use types::*;
pub use wire::validate_cbor;

/// Project name shared by the public entry points.
pub const PROJECT_NAME: &str = "Aevotum";

/// The current repository capability level.
pub const IMPLEMENTATION_STAGE: &str = "signature-primitives";

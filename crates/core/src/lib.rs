//! Bounded canonical intent encoding and domain-separated identifiers.
//!
//! A [`CanonicalIntent`] establishes wire-format validity, not signature validity,
//! authorization, freshness, or ledger acceptance. Those checks belong to the
//! policy and cryptographic layers.

#[cfg(feature = "agreements")]
pub mod agreement;
mod checkpoint;
mod codec;
mod digest;
pub mod registry;
mod types;
mod wire;
mod witnesses;

pub use checkpoint::{decode_lower_hex, parse_replay_endpoint};
pub use codec::{
    CanonicalIntent, decode_genesis, decode_intent, encode_intent, encode_policy,
    validate_policy_structure,
};
pub use digest::{
    encode_genesis, encode_key_pop, encode_registry, genesis_digest, intent_id, key_id,
    policy_digest, recovery_commitment, registry_digest, subject_id, target_digest,
};
pub use types::*;
pub use wire::validate_cbor;
pub use witnesses::{decode_witnesses, encode_witnesses, validate_witness_structure};

/// Project name shared by the public entry points.
pub const PROJECT_NAME: &str = "Aevotum";

/// The current repository capability level.
pub const IMPLEMENTATION_STAGE: &str = "n0-preview";

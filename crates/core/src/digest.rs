use sha3::{Digest as HashDigest, Sha3_384};

use crate::codec::{CanonicalIntent, context_value, create_value, policy_value, recovery_value};
use crate::types::*;
use crate::wire::{self, Value, bytes, record, uint};

pub(crate) fn hash_value(tag: &[u8], values: Vec<Value>) -> Result<Digest, Error> {
    let mut fields = vec![bytes(tag)];
    fields.extend(values);
    let encoded = wire::encode(&Value::Array(fields), 1_048_576)?;
    Ok(Digest::from_bytes(Sha3_384::digest(encoded).into()))
}

/// Hashes a canonical message as a CBOR byte string inside the intent domain.
pub fn intent_id(intent: &CanonicalIntent) -> IntentId {
    // A streaming prefix avoids allocating another copy of a bounded message.
    let mut hasher = Sha3_384::new();
    hasher.update([0x82, 0x51]); // [b"AEVOTUM/INTENT/v1", bstr(M)]
    // The label is 17 bytes. The message's byte-string head uses shortest form.
    hasher.update(b"AEVOTUM/INTENT/v1");
    let length = intent.as_bytes().len() as u64;
    if length < 24 {
        hasher.update([0x40 | length as u8]);
    } else if length <= u8::MAX as u64 {
        hasher.update([0x58, length as u8]);
    } else if length <= u16::MAX as u64 {
        hasher.update([0x59]);
        hasher.update((length as u16).to_be_bytes());
    } else {
        hasher.update([0x5a]);
        hasher.update((length as u32).to_be_bytes());
    }
    hasher.update(intent.as_bytes());
    IntentId::from_bytes(hasher.finalize().into())
}

pub fn key_id(suite: Suite, public_key: &[u8]) -> Result<KeyId, Error> {
    if public_key.len() != suite.public_key_bytes() {
        return Err(Error::InvalidKeyLength);
    }
    let digest = hash_value(
        b"AEVOTUM/KEY/v1",
        vec![uint(suite as u16), bytes(public_key)],
    )?;
    Ok(KeyId::from_bytes(*digest.as_bytes()))
}

pub fn policy_digest(policy: &Policy) -> Result<Digest, Error> {
    hash_value(b"AEVOTUM/POLICY/v1", vec![policy_value(policy)?])
}

/// Derives the stable ID from the initial payment policy only, avoiding a cycle
/// through the recovery descriptor that later references this subject.
pub fn subject_id(
    chain_id: &[u8; 32],
    creation_salt: &[u8; 32],
    initial_payment_policy: &Policy,
) -> Result<SubjectId, Error> {
    if initial_payment_policy.purpose != AuthorityPurpose::Spend {
        return Err(Error::WrongDomain);
    }
    let digest = hash_value(
        b"AEVOTUM/SUBJECT/v1",
        vec![
            bytes(chain_id),
            bytes(creation_salt),
            bytes(policy_digest(initial_payment_policy)?.as_bytes()),
        ],
    )?;
    Ok(SubjectId::from_bytes(*digest.as_bytes()))
}

pub fn recovery_commitment(
    chain_id: &[u8; 32],
    subject_id: SubjectId,
    descriptor: &RecoveryDescriptor,
) -> Result<Digest, Error> {
    hash_value(
        b"AEVOTUM/RECOVERY/v1",
        vec![
            bytes(chain_id),
            bytes(subject_id.as_bytes()),
            uint(descriptor.recovery_version),
            recovery_value(descriptor)?,
        ],
    )
}

pub fn target_digest(
    subject_id: SubjectId,
    next_auth_epoch: u64,
    payment_policy: &Policy,
    recovery: &RecoveryDescriptor,
    commitment: Digest,
) -> Result<Digest, Error> {
    if payment_policy.purpose != AuthorityPurpose::Spend {
        return Err(Error::WrongDomain);
    }
    hash_value(
        b"AEVOTUM/TARGET/v1",
        vec![
            bytes(subject_id.as_bytes()),
            uint(next_auth_epoch),
            policy_value(payment_policy)?,
            recovery_value(recovery)?,
            bytes(commitment.as_bytes()),
        ],
    )
}

fn registry_value() -> Value {
    let suites = crate::registry::N0_SIGNATURE_SUITES
        .into_iter()
        .map(|suite| {
            record(vec![
                uint(suite as u16),
                uint(suite as u16),
                uint(1u8),
                uint(suite.public_key_bytes() as u64),
                uint(suite.signature_bytes() as u64),
                Value::Array(vec![uint(1u8), uint(2u8), uint(3u8)]),
                uint(1u8),
            ])
        })
        .collect();
    record(vec![uint(1u8), uint(1u8), Value::Array(suites)])
}

pub fn encode_registry() -> Result<Vec<u8>, Error> {
    wire::encode(&registry_value(), MAX_INTENT_BYTES)
}
pub fn registry_digest() -> Result<Digest, Error> {
    hash_value(b"AEVOTUM/REGISTRY/v1", vec![registry_value()])
}

fn genesis_value(config: &GenesisConfig) -> Result<Value, Error> {
    // Limits and fees are fixed profile data, not caller-adjustable authorities.
    let limits = record(vec![
        uint(1_048_576u64),
        uint(MAX_INTENT_BYTES as u64),
        uint(MAX_DEPTH as u64),
        uint(MAX_CONTAINER_ITEMS as u64),
        uint(MAX_DECODED_ITEMS as u64),
        uint(MAX_PARTICIPANTS as u64),
        uint(MAX_KEYS_PER_PARTICIPANT as u64),
        uint(48u8),
        uint(N0_MAX_HEIGHT_BYTES),
        uint(N0_MAX_HEIGHT_OPERATIONS),
        uint(N0_MAX_HEIGHT_SIGNATURE_CHECKS),
        uint(MAX_SUBJECTS as u64),
    ]);
    Ok(record(vec![
        uint(1u8),
        bytes(&config.chain_id),
        registry_value(),
        limits,
        Value::Array(vec![
            uint(0u8),
            uint(N0_SPEND_FEE),
            uint(N0_RECOVERY_BEGIN_FEE),
            uint(N0_RECOVERY_COMPLETE_FEE),
        ]),
        uint(N0_TOTAL_SUPPLY),
        record(vec![
            create_value(&config.bootstrap)?,
            uint(N0_TOTAL_SUPPLY),
        ]),
    ]))
}

pub fn encode_genesis(config: &GenesisConfig) -> Result<Vec<u8>, Error> {
    wire::encode(&genesis_value(config)?, MAX_INTENT_BYTES)
}
pub fn genesis_digest(config: &GenesisConfig) -> Result<Digest, Error> {
    hash_value(b"AEVOTUM/GENESIS/v1", vec![genesis_value(config)?])
}

/// Produces the message for a future signature provider; it does not sign it.
pub fn encode_key_pop(pop: &KeyPop) -> Result<Vec<u8>, Error> {
    if pop.key.public_key.len() != pop.key.suite.public_key_bytes() {
        return Err(Error::InvalidKeyLength);
    }
    wire::encode(
        &Value::Array(vec![
            bytes(KEY_POP_CONTEXT),
            context_value(&pop.context)?,
            bytes(pop.subject_id.as_bytes()),
            bytes(pop.operation_id.as_bytes()),
            bytes(pop.target_digest.as_bytes()),
            uint(pop.target_role as u8),
            bytes(&pop.participant_id),
            uint(pop.key.suite as u16),
            bytes(pop.key.key_id.as_bytes()),
            bytes(&pop.key.public_key),
        ]),
        MAX_INTENT_BYTES,
    )
}

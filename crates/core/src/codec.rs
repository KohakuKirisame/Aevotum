use crate::types::*;
use crate::wire::{
    self, Value, array, byte_string, bytes, fields, fixed, number, record, small_number, uint,
};

/// A bounded, canonical message. It carries no authorization decision.
///
/// ```compile_fail
/// use aevotum_core::{CanonicalIntent, Intent};
/// fn forge(intent: Intent) -> CanonicalIntent {
///     CanonicalIntent { bytes: Vec::new(), intent }
/// }
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CanonicalIntent {
    bytes: Vec<u8>,
    intent: Intent,
}

impl CanonicalIntent {
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
    pub fn intent(&self) -> &Intent {
        &self.intent
    }
    pub fn id(&self) -> IntentId {
        crate::intent_id(self)
    }
    /// Lossless display only: integers are decimal strings, byte strings are
    /// {"bytes":"hex"}, and map keys are decimal field numbers. Never sign JSON.
    pub fn to_diagnostic_json(&self) -> Result<String, Error> {
        Ok(wire::json_view(&wire::decode(&self.bytes)?))
    }
}

/// Rejects unsupported versions, malformed/noncanonical input and shape limits.
/// Signature checks, policy satisfaction and state checks are not performed.
pub fn decode_intent(input: &[u8]) -> Result<CanonicalIntent, Error> {
    let value = wire::decode(input)?;
    let f = fields(&value, 9)?;
    let protocol_version = version(f[0])?;
    let purpose = Purpose::try_from(number(f[1])?)?;
    let payload = parse_payload(f[8])?;
    if purpose != payload.purpose() {
        return Err(Error::WrongDomain);
    }
    let intent = Intent {
        protocol_version,
        purpose,
        payload,
        context: parse_context(f[2])?,
        authorization_refs: array(f[3], 1)?
            .iter()
            .map(parse_reference)
            .collect::<Result<_, _>>()?,
        valid_from_height: number(f[4])?,
        expires_at_height: number(f[5])?,
        fee_payer: match f[6] {
            Value::Null => None,
            value => Some(SubjectId::from_bytes(fixed(value)?)),
        },
        exact_fee: number(f[7])?,
    };
    check_references(&intent)?;
    Ok(CanonicalIntent {
        bytes: input.to_vec(),
        intent,
    })
}

/// Encodes without sorting, dropping fields or changing any intent value.
pub fn encode_intent(intent: &Intent) -> Result<CanonicalIntent, Error> {
    if intent.protocol_version != PROTOCOL_VERSION {
        return Err(Error::UnsupportedVersion);
    }
    if intent.purpose != intent.payload.purpose() {
        return Err(Error::WrongDomain);
    }
    check_references(intent)?;
    let value = record(vec![
        uint(intent.protocol_version),
        uint(intent.purpose as u8),
        context_value(&intent.context)?,
        Value::Array(
            intent
                .authorization_refs
                .iter()
                .map(reference_value)
                .collect(),
        ),
        uint(intent.valid_from_height),
        uint(intent.expires_at_height),
        intent
            .fee_payer
            .map_or(Value::Null, |payer| bytes(payer.as_bytes())),
        uint(intent.exact_fee),
        payload_value(&intent.payload)?,
    ]);
    // Both entry points must establish the same canonical construction boundary.
    decode_intent(&wire::encode(&value, MAX_INTENT_BYTES)?)
}

fn check_references(intent: &Intent) -> Result<(), Error> {
    if intent.authorization_refs.len() > 1 {
        return Err(Error::ResourceLimit);
    }
    match (intent.purpose, intent.authorization_refs.as_slice()) {
        (Purpose::Create | Purpose::RecoveryComplete, []) => Ok(()),
        (Purpose::Spend, [r])
            if r.purpose == AuthorityPurpose::Spend
                && r.sequence_kind == SequenceKind::SpendNonce =>
        {
            Ok(())
        }
        (Purpose::RecoveryBegin, [r])
            if r.purpose == AuthorityPurpose::Recovery
                && r.sequence_kind == SequenceKind::RecoverySeq =>
        {
            Ok(())
        }
        _ => Err(Error::WrongDomain),
    }
}

pub(crate) fn version(value: &Value) -> Result<u32, Error> {
    let version = small_number(value)?;
    if version != 1 {
        return Err(Error::UnsupportedVersion);
    }
    Ok(version)
}

fn authority_purpose(value: &Value) -> Result<AuthorityPurpose, Error> {
    match small_number::<u8>(value)? {
        1 => Ok(AuthorityPurpose::Spend),
        2 => Ok(AuthorityPurpose::Recovery),
        _ => Err(Error::WrongDomain),
    }
}

pub(crate) fn context_value(context: &ChainContext) -> Result<Value, Error> {
    if context.registry_version != 1 {
        return Err(Error::UnsupportedVersion);
    }
    Ok(record(vec![
        bytes(&context.chain_id),
        bytes(context.genesis_digest.as_bytes()),
        uint(context.registry_version),
        bytes(context.registry_digest.as_bytes()),
    ]))
}

fn parse_context(value: &Value) -> Result<ChainContext, Error> {
    let f = fields(value, 4)?;
    Ok(ChainContext {
        chain_id: fixed(f[0])?,
        genesis_digest: Digest::from_bytes(fixed(f[1])?),
        registry_version: version(f[2])?,
        registry_digest: Digest::from_bytes(fixed(f[3])?),
    })
}

pub(crate) fn key_value(key: &KeyRequirement) -> Result<Value, Error> {
    if key.public_key.len() != key.suite.public_key_bytes() {
        return Err(Error::InvalidKeyLength);
    }
    Ok(record(vec![
        uint(key.suite as u16),
        bytes(key.key_id.as_bytes()),
        bytes(&key.public_key),
    ]))
}

fn parse_key(value: &Value) -> Result<KeyRequirement, Error> {
    let f = fields(value, 3)?;
    let suite = Suite::try_from(number(f[0])?)?;
    let public_key = byte_string(f[2])?;
    if public_key.len() != suite.public_key_bytes() {
        return Err(Error::InvalidKeyLength);
    }
    Ok(KeyRequirement {
        suite,
        key_id: KeyId::from_bytes(fixed(f[1])?),
        public_key: public_key.to_vec(),
    })
}

/// Checks bounded policy shape, ordering and claimed-ID uniqueness only.
/// Key-ID derivation, profile restrictions and authorization belong to policy.
pub fn validate_policy_structure(policy: &Policy) -> Result<(), Error> {
    if policy.policy_version != 1 {
        return Err(Error::UnsupportedVersion);
    }
    if policy.participants.len() > MAX_PARTICIPANTS {
        return Err(Error::ResourceLimit);
    }
    if policy.threshold == 0 || usize::from(policy.threshold) > policy.participants.len() {
        return Err(Error::InvalidPolicy);
    }
    for (index, participant) in policy.participants.iter().enumerate() {
        if policy.participants[..index]
            .iter()
            .any(|prior| prior.participant_id == participant.participant_id)
        {
            return Err(Error::DuplicateParticipant);
        }
    }
    let mut previous = None;
    let mut keys = Vec::new();
    for participant in &policy.participants {
        if previous == Some(participant.participant_id) {
            return Err(Error::DuplicateParticipant);
        }
        if previous.is_some_and(|id| id > participant.participant_id) {
            return Err(Error::NoncanonicalEncoding);
        }
        previous = Some(participant.participant_id);
        if participant.all_of.len() > MAX_KEYS_PER_PARTICIPANT {
            return Err(Error::ResourceLimit);
        }
        if participant.all_of.is_empty() {
            return Err(Error::InvalidPolicy);
        }
        let mut previous_suite = None;
        for key in &participant.all_of {
            if previous_suite == Some(key.suite) {
                return Err(Error::InvalidPolicy);
            }
            if previous_suite.is_some_and(|suite| suite > key.suite) {
                return Err(Error::NoncanonicalEncoding);
            }
            previous_suite = Some(key.suite);
            if keys.contains(&key.key_id) {
                return Err(Error::DuplicateKey);
            }
            keys.push(key.key_id);
            if key.public_key.len() != key.suite.public_key_bytes() {
                return Err(Error::InvalidKeyLength);
            }
        }
    }
    Ok(())
}

pub fn encode_policy(policy: &Policy) -> Result<Vec<u8>, Error> {
    wire::encode(&policy_value(policy)?, MAX_INTENT_BYTES)
}

pub(crate) fn policy_value(policy: &Policy) -> Result<Value, Error> {
    validate_policy_structure(policy)?;
    let participants = policy
        .participants
        .iter()
        .map(|participant| {
            Ok(record(vec![
                bytes(&participant.participant_id),
                Value::Array(
                    participant
                        .all_of
                        .iter()
                        .map(key_value)
                        .collect::<Result<_, Error>>()?,
                ),
            ]))
        })
        .collect::<Result<_, Error>>()?;
    Ok(record(vec![
        uint(policy.policy_version),
        uint(policy.purpose as u8),
        uint(policy.threshold),
        Value::Array(participants),
    ]))
}

fn parse_policy(value: &Value) -> Result<Policy, Error> {
    parse_policy_with(value, authority_purpose)
}

pub(crate) fn parse_policy_with(
    value: &Value,
    purpose: fn(&Value) -> Result<AuthorityPurpose, Error>,
) -> Result<Policy, Error> {
    let f = fields(value, 4)?;
    let participants = array(f[3], MAX_PARTICIPANTS)?
        .iter()
        .map(|value| {
            let f = fields(value, 2)?;
            Ok(Participant {
                participant_id: fixed(f[0])?,
                all_of: array(f[1], MAX_KEYS_PER_PARTICIPANT)?
                    .iter()
                    .map(parse_key)
                    .collect::<Result<_, Error>>()?,
            })
        })
        .collect::<Result<_, Error>>()?;
    let policy = Policy {
        policy_version: version(f[0])?,
        purpose: purpose(f[1])?,
        threshold: small_number(f[2])?,
        participants,
    };
    validate_policy_structure(&policy)?;
    Ok(policy)
}

pub(crate) fn recovery_value(recovery: &RecoveryDescriptor) -> Result<Value, Error> {
    if recovery.recovery_policy.purpose != AuthorityPurpose::Recovery {
        return Err(Error::WrongDomain);
    }
    if recovery.target_constraint != 1 {
        return Err(Error::UnsupportedVersion);
    }
    Ok(record(vec![
        uint(recovery.recovery_version),
        policy_value(&recovery.recovery_policy)?,
        uint(recovery.delay_blocks),
        bytes(&recovery.registration_salt),
        uint(recovery.target_constraint),
    ]))
}

fn parse_recovery(value: &Value) -> Result<RecoveryDescriptor, Error> {
    let f = fields(value, 5)?;
    let recovery = RecoveryDescriptor {
        recovery_version: number(f[0])?,
        recovery_policy: parse_policy(f[1])?,
        delay_blocks: number(f[2])?,
        registration_salt: fixed(f[3])?,
        target_constraint: version(f[4])?,
    };
    if recovery.recovery_policy.purpose != AuthorityPurpose::Recovery {
        return Err(Error::WrongDomain);
    }
    Ok(recovery)
}

pub(crate) fn reference_value(reference: &AuthorizationRef) -> Value {
    record(vec![
        bytes(reference.subject_id.as_bytes()),
        uint(reference.purpose as u8),
        uint(reference.auth_epoch),
        uint(reference.sequence_kind as u8),
        uint(reference.sequence),
        bytes(reference.policy_digest.as_bytes()),
    ])
}

fn parse_reference(value: &Value) -> Result<AuthorizationRef, Error> {
    let f = fields(value, 6)?;
    let sequence_kind = match small_number::<u8>(f[3])? {
        1 => SequenceKind::SpendNonce,
        2 => SequenceKind::RecoverySeq,
        _ => return Err(Error::WrongDomain),
    };
    Ok(AuthorizationRef {
        subject_id: SubjectId::from_bytes(fixed(f[0])?),
        purpose: authority_purpose(f[1])?,
        auth_epoch: number(f[2])?,
        sequence_kind,
        sequence: number(f[4])?,
        policy_digest: Digest::from_bytes(fixed(f[5])?),
    })
}

pub(crate) fn create_value(create: &Create) -> Result<Value, Error> {
    if create.payment_policy.purpose != AuthorityPurpose::Spend {
        return Err(Error::WrongDomain);
    }
    Ok(record(vec![
        uint(Purpose::Create as u8),
        bytes(create.subject_id.as_bytes()),
        bytes(&create.creation_salt),
        policy_value(&create.payment_policy)?,
        recovery_value(&create.recovery_descriptor)?,
        bytes(create.recovery_commitment.as_bytes()),
    ]))
}

fn payload_value(payload: &Payload) -> Result<Value, Error> {
    match payload {
        Payload::Create(create) => create_value(create),
        Payload::Spend(spend) => Ok(record(vec![
            uint(Purpose::Spend as u8),
            bytes(spend.from_subject.as_bytes()),
            bytes(spend.to_subject.as_bytes()),
            uint(spend.asset_id),
            uint(spend.amount),
        ])),
        Payload::RecoveryBegin(begin) => {
            if begin.next_payment_policy.purpose != AuthorityPurpose::Spend {
                return Err(Error::WrongDomain);
            }
            Ok(record(vec![
                uint(Purpose::RecoveryBegin as u8),
                bytes(begin.subject_id.as_bytes()),
                bytes(begin.current_recovery_commitment.as_bytes()),
                policy_value(&begin.next_payment_policy)?,
                recovery_value(&begin.next_recovery_descriptor)?,
                bytes(begin.next_recovery_commitment.as_bytes()),
                uint(begin.completion_fee),
                bytes(begin.target_digest.as_bytes()),
            ]))
        }
        Payload::RecoveryComplete(complete) => Ok(record(vec![
            uint(Purpose::RecoveryComplete as u8),
            bytes(complete.subject_id.as_bytes()),
            bytes(complete.begin_intent_id.as_bytes()),
            uint(complete.old_auth_epoch),
            uint(complete.consumed_recovery_seq),
            bytes(complete.target_digest.as_bytes()),
        ])),
    }
}

fn parse_payload(value: &Value) -> Result<Payload, Error> {
    let Value::Map(values) = value else {
        return Err(Error::MalformedEncoding);
    };
    let Some((0, kind)) = values.first() else {
        return Err(Error::MalformedEncoding);
    };
    match Purpose::try_from(number(kind)?)? {
        Purpose::Create => {
            let f = fields(value, 6)?;
            let payment_policy = parse_policy(f[3])?;
            if payment_policy.purpose != AuthorityPurpose::Spend {
                return Err(Error::WrongDomain);
            }
            Ok(Payload::Create(Box::new(Create {
                subject_id: SubjectId::from_bytes(fixed(f[1])?),
                creation_salt: fixed(f[2])?,
                payment_policy,
                recovery_descriptor: parse_recovery(f[4])?,
                recovery_commitment: Digest::from_bytes(fixed(f[5])?),
            })))
        }
        Purpose::Spend => {
            let f = fields(value, 5)?;
            Ok(Payload::Spend(Spend {
                from_subject: SubjectId::from_bytes(fixed(f[1])?),
                to_subject: SubjectId::from_bytes(fixed(f[2])?),
                asset_id: small_number(f[3])?,
                amount: number(f[4])?,
            }))
        }
        Purpose::RecoveryBegin => {
            let f = fields(value, 8)?;
            let next_payment_policy = parse_policy(f[3])?;
            if next_payment_policy.purpose != AuthorityPurpose::Spend {
                return Err(Error::WrongDomain);
            }
            Ok(Payload::RecoveryBegin(Box::new(RecoveryBegin {
                subject_id: SubjectId::from_bytes(fixed(f[1])?),
                current_recovery_commitment: Digest::from_bytes(fixed(f[2])?),
                next_payment_policy,
                next_recovery_descriptor: parse_recovery(f[4])?,
                next_recovery_commitment: Digest::from_bytes(fixed(f[5])?),
                completion_fee: number(f[6])?,
                target_digest: Digest::from_bytes(fixed(f[7])?),
            })))
        }
        Purpose::RecoveryComplete => {
            let f = fields(value, 6)?;
            Ok(Payload::RecoveryComplete(RecoveryComplete {
                subject_id: SubjectId::from_bytes(fixed(f[1])?),
                begin_intent_id: IntentId::from_bytes(fixed(f[2])?),
                old_auth_epoch: number(f[3])?,
                consumed_recovery_seq: number(f[4])?,
                target_digest: Digest::from_bytes(fixed(f[5])?),
            }))
        }
    }
}

/// Decodes the fixed N0 genesis body. This establishes format validity only;
/// the caller must separately supply a trusted digest and verify all key PoPs.
pub fn decode_genesis(input: &[u8]) -> Result<GenesisConfig, Error> {
    let value = wire::decode_bounded(input, MAX_INTENT_BYTES)?;
    let fields = fields(&value, 7)?;
    version(fields[0])?;
    let bootstrap = crate::wire::fields(fields[6], 2)?;
    let Payload::Create(create) = parse_payload(bootstrap[0])? else {
        return Err(Error::WrongDomain);
    };
    let configuration = GenesisConfig {
        chain_id: fixed(fields[1])?,
        bootstrap: *create,
    };
    // Registry, limits, fees and both supply fields are fixed profile values.
    if crate::digest::encode_genesis(&configuration)? != input {
        return Err(Error::MalformedEncoding);
    }
    Ok(configuration)
}

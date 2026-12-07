//! Canonical, purpose-separated two-party application messages. The N0 v1 wire profile is unchanged.
use crate::codec::{parse_policy_with, policy_value, reference_value};
use crate::digest::hash_value;
use crate::wire::{
    self, Value, array, byte_string, bytes, fields, fixed, number, record, small_number, uint,
};
use crate::*;
use sha3::{Digest as Hash, Sha3_384};

mod documents;
pub use documents::{Document, MAX_DOCUMENT_BYTES, MAX_OPENING_BYTES, Opening};
pub const RECORD_CONTEXT: &[u8] = b"AEVOTUM/AGREEMENT_SIGN/v1";
pub const FEE_CONTEXT: &[u8] = b"AEVOTUM/FEE_SPONSOR/v1";
pub const ROTATE_CONTEXT: &[u8] = b"AEVOTUM/AGREEMENT_ROTATE/v1";
pub const RECOVERY_CONTEXT: &[u8] = b"AEVOTUM/AGREEMENT_ROTATE_RECOVERY/v1";
pub const POP_CONTEXT: &[u8] = b"AEVOTUM/AGREEMENT_KEY_POP/v1";
pub const RECORD_FEE: u64 = 1;
pub const MAX_EVENTS: usize = 64;
pub const MAX_HISTORY_BYTES: usize = 80 * 1024 * 1024;

pub fn tagged_digest(tag: &[u8], data: &[u8]) -> Digest {
    let mut h = Sha3_384::new();
    h.update((tag.len() as u64).to_be_bytes());
    h.update(tag);
    h.update((data.len() as u64).to_be_bytes());
    h.update(data);
    Digest::from_bytes(h.finalize().into())
}

/// A key can be generated before its public key enters the independently trusted roster.
pub fn key_scope(base_genesis: Digest, namespace: [u8; 32]) -> Digest {
    let mut binding = [0u8; 80];
    binding[..48].copy_from_slice(base_genesis.as_bytes());
    binding[48..].copy_from_slice(&namespace);
    tagged_digest(b"AEVOTUM/AGREEMENT_KEY_SCOPE/v1", &binding)
}

pub fn frame(tag: &[u8], parts: &[&[u8]], limit: usize) -> Result<Vec<u8>, Error> {
    let count = u32::try_from(parts.len()).map_err(|_| Error::ResourceLimit)?;
    let size = parts
        .iter()
        .try_fold(tag.len() + 4, |n, s| n.checked_add(4)?.checked_add(s.len()))
        .ok_or(Error::ResourceLimit)?;
    if size > limit || size > u32::MAX as usize {
        return Err(Error::ResourceLimit);
    }
    let mut out = Vec::with_capacity(size);
    out.extend(tag);
    out.extend(count.to_be_bytes());
    for part in parts {
        out.extend((part.len() as u32).to_be_bytes());
        out.extend(*part);
    }
    Ok(out)
}

pub fn unframe<'a>(
    tag: &[u8],
    input: &'a [u8],
    limit: usize,
    max_parts: usize,
) -> Result<Vec<&'a [u8]>, Error> {
    fn len(input: &mut &[u8]) -> Result<usize, Error> {
        let (p, rest) = input.split_at_checked(4).ok_or(Error::MalformedEncoding)?;
        *input = rest;
        Ok(u32::from_be_bytes(p.try_into().map_err(|_| Error::MalformedEncoding)?) as usize)
    }
    if input.len() > limit {
        return Err(Error::ResourceLimit);
    }
    let mut input = input.strip_prefix(tag).ok_or(Error::WrongDomain)?;
    let count = len(&mut input)?;
    if count > max_parts || count > input.len() / 4 {
        return Err(Error::ResourceLimit);
    }
    let mut parts = Vec::with_capacity(count);
    for _ in 0..count {
        let n = len(&mut input)?;
        let (part, rest) = input.split_at_checked(n).ok_or(Error::MalformedEncoding)?;
        parts.push(part);
        input = rest;
    }
    if !input.is_empty() {
        return Err(Error::NoncanonicalEncoding);
    }
    Ok(parts)
}

fn header<'a>(value: &'a Value, size: usize, tag: &[u8]) -> Result<Vec<&'a Value>, Error> {
    let f = fields(value, size)?;
    if byte_string(f[0])? != tag {
        return Err(Error::WrongDomain);
    }
    crate::codec::version(f[1])?;
    Ok(f)
}
fn wire_record(tag: &[u8], values: Vec<Value>) -> Result<Vec<u8>, Error> {
    let mut f = vec![bytes(tag), uint(1u8)];
    f.extend(values);
    wire::encode(&record(f), MAX_INTENT_BYTES)
}
fn app_purpose(v: &Value) -> Result<AuthorityPurpose, Error> {
    if number(v)? == AuthorityPurpose::AgreementSign as u64 {
        Ok(AuthorityPurpose::AgreementSign)
    } else {
        Err(Error::WrongDomain)
    }
}
fn read_digest(v: &Value) -> Result<Digest, Error> {
    Ok(Digest::from_bytes(fixed(v)?))
}
fn ref_for(
    v: &Value,
    purpose: AuthorityPurpose,
    kind: SequenceKind,
) -> Result<AuthorizationRef, Error> {
    let f = fields(v, 6)?;
    if number(f[1])? != purpose as u64 || number(f[3])? != kind as u64 {
        return Err(Error::WrongDomain);
    }
    Ok(AuthorizationRef {
        subject_id: SubjectId::from_bytes(fixed(f[0])?),
        purpose,
        auth_epoch: number(f[2])?,
        sequence_kind: kind,
        sequence: number(f[4])?,
        policy_digest: read_digest(f[5])?,
    })
}
fn check_ref(r: &AuthorizationRef, p: AuthorityPurpose, k: SequenceKind) -> Result<(), Error> {
    if (r.purpose, r.sequence_kind) != (p, k) {
        return Err(Error::WrongDomain);
    }
    Ok(())
}
fn app_policy(p: &Policy) -> Result<Value, Error> {
    if p.purpose != AuthorityPurpose::AgreementSign {
        return Err(Error::WrongDomain);
    }
    policy_value(p)
}
/// Decode an application policy for inspection or primitive-only comparisons.
pub fn decode_business_policy(input: &[u8]) -> Result<Policy, Error> {
    parse_policy_with(&wire::decode(input)?, app_purpose)
}
fn pair<T>(items: Vec<T>) -> Result<[T; 2], Error> {
    items.try_into().map_err(|_| Error::MalformedEncoding)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Genesis {
    pub base_genesis: Digest,
    pub base_events: u64,
    pub base_height: u64,
    pub base_end: Digest,
    pub namespace: [u8; 32],
    pub authorities: [(SubjectId, Policy); 2],
}
impl Genesis {
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        if self.authorities[0].0 >= self.authorities[1].0 {
            return Err(Error::InvalidPolicy);
        }
        let policies = self
            .authorities
            .iter()
            .map(|(id, p)| Ok(record(vec![bytes(id.as_bytes()), app_policy(p)?])))
            .collect::<Result<_, Error>>()?;
        wire_record(
            b"AGREEMENT_GENESIS",
            vec![
                bytes(self.base_genesis.as_bytes()),
                uint(self.base_events),
                uint(self.base_height),
                bytes(self.base_end.as_bytes()),
                bytes(&self.namespace),
                Value::Array(policies),
            ],
        )
    }
    pub fn decode(input: &[u8]) -> Result<Self, Error> {
        let v = wire::decode(input)?;
        let f = header(&v, 8, b"AGREEMENT_GENESIS")?;
        let authorities = pair(
            array(f[7], 2)?
                .iter()
                .map(|v| {
                    let a = fields(v, 2)?;
                    Ok((
                        SubjectId::from_bytes(fixed(a[0])?),
                        parse_policy_with(a[1], app_purpose)?,
                    ))
                })
                .collect::<Result<Vec<_>, Error>>()?,
        )?;
        let g = Self {
            base_genesis: read_digest(f[2])?,
            base_events: number(f[3])?,
            base_height: number(f[4])?,
            base_end: read_digest(f[5])?,
            namespace: fixed(f[6])?,
            authorities,
        };
        g.encode()?;
        Ok(g)
    }
    pub fn anchor(&self) -> Result<Digest, Error> {
        Ok(tagged_digest(
            b"AEVOTUM/AGREEMENT_GENESIS/v1",
            &self.encode()?,
        ))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Party {
    pub role: u32,
    pub authority: AuthorizationRef,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgreementIntent {
    pub root: Digest,
    pub namespace: [u8; 32],
    pub agreement_id: [u8; 32],
    pub round: u64,
    pub previous: Option<Digest>,
    pub commitment: Digest,
    pub parties: [Party; 2],
    pub valid_from: u64,
    pub expires: u64,
    pub payer: AuthorizationRef,
    pub exact_fee: u64,
}
impl AgreementIntent {
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let [a, b] = &self.parties;
        if a.role == 0
            || b.role == 0
            || a.authority.subject_id == b.authority.subject_id
            || (a.role, a.authority.subject_id) >= (b.role, b.authority.subject_id)
            || self.round == 0
            || (self.round == 1) != self.previous.is_none()
            || self.valid_from > self.expires
        {
            return Err(Error::InvalidPolicy);
        }
        for p in &self.parties {
            check_ref(
                &p.authority,
                AuthorityPurpose::AgreementSign,
                SequenceKind::ActionNonce,
            )?;
        }
        check_ref(
            &self.payer,
            AuthorityPurpose::Spend,
            SequenceKind::SpendNonce,
        )?;
        let parties = self
            .parties
            .iter()
            .map(|p| record(vec![uint(p.role), reference_value(&p.authority)]))
            .collect();
        wire_record(
            b"AGREEMENT_RECORD",
            vec![
                bytes(self.root.as_bytes()),
                bytes(&self.namespace),
                bytes(&self.agreement_id),
                uint(self.round),
                self.previous.map_or(Value::Null, |d| bytes(d.as_bytes())),
                bytes(self.commitment.as_bytes()),
                uint(1u8),
                Value::Array(parties),
                uint(1u8),
                uint(self.valid_from),
                uint(self.expires),
                reference_value(&self.payer),
                uint(self.exact_fee),
            ],
        )
    }
    pub fn decode(input: &[u8]) -> Result<Self, Error> {
        let v = wire::decode(input)?;
        let f = header(&v, 15, b"AGREEMENT_RECORD")?;
        if number(f[8])? != 1 || number(f[10])? != 1 {
            return Err(Error::UnsupportedVersion);
        }
        let parties = pair(
            array(f[9], 2)?
                .iter()
                .map(|v| {
                    let p = fields(v, 2)?;
                    Ok(Party {
                        role: small_number(p[0])?,
                        authority: ref_for(
                            p[1],
                            AuthorityPurpose::AgreementSign,
                            SequenceKind::ActionNonce,
                        )?,
                    })
                })
                .collect::<Result<Vec<_>, Error>>()?,
        )?;
        let m = Self {
            root: read_digest(f[2])?,
            namespace: fixed(f[3])?,
            agreement_id: fixed(f[4])?,
            round: number(f[5])?,
            previous: if f[6] == &Value::Null {
                None
            } else {
                Some(read_digest(f[6])?)
            },
            commitment: read_digest(f[7])?,
            parties,
            valid_from: number(f[11])?,
            expires: number(f[12])?,
            payer: ref_for(f[13], AuthorityPurpose::Spend, SequenceKind::SpendNonce)?,
            exact_fee: number(f[14])?,
        };
        m.encode()?;
        Ok(m)
    }
    pub fn id(&self) -> Result<Digest, Error> {
        Ok(tagged_digest(
            b"AEVOTUM/AGREEMENT_INTENT_ID/v1",
            &self.encode()?,
        ))
    }
    pub fn fee_message(&self) -> Result<Vec<u8>, Error> {
        wire_record(
            b"FEE_SPONSOR",
            vec![
                bytes(self.id()?.as_bytes()),
                reference_value(&self.payer),
                uint(self.exact_fee),
            ],
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rotation {
    pub root: Digest,
    pub current: AuthorizationRef,
    pub recovery: AuthorizationRef,
    pub next: Policy,
    pub valid_from: u64,
    pub expires: u64,
}
impl Rotation {
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        check_ref(
            &self.current,
            AuthorityPurpose::AgreementSign,
            SequenceKind::ActionNonce,
        )?;
        check_ref(
            &self.recovery,
            AuthorityPurpose::Recovery,
            SequenceKind::RecoverySeq,
        )?;
        if self.current.subject_id != self.recovery.subject_id || self.valid_from > self.expires {
            return Err(Error::InvalidPolicy);
        }
        wire_record(
            b"AGREEMENT_POLICY_ROTATE",
            vec![
                bytes(self.root.as_bytes()),
                reference_value(&self.current),
                reference_value(&self.recovery),
                app_policy(&self.next)?,
                uint(self.valid_from),
                uint(self.expires),
            ],
        )
    }
    pub fn decode(input: &[u8]) -> Result<Self, Error> {
        let v = wire::decode(input)?;
        let f = header(&v, 8, b"AGREEMENT_POLICY_ROTATE")?;
        let r = Self {
            root: read_digest(f[2])?,
            current: ref_for(
                f[3],
                AuthorityPurpose::AgreementSign,
                SequenceKind::ActionNonce,
            )?,
            recovery: ref_for(f[4], AuthorityPurpose::Recovery, SequenceKind::RecoverySeq)?,
            next: parse_policy_with(f[5], app_purpose)?,
            valid_from: number(f[6])?,
            expires: number(f[7])?,
        };
        r.encode()?;
        Ok(r)
    }
    pub fn id(&self) -> Result<Digest, Error> {
        Ok(tagged_digest(ROTATE_CONTEXT, &self.encode()?))
    }
}
pub fn proof_message(
    root: Digest,
    operation: Digest,
    subject: SubjectId,
    policy: Digest,
    member: [u8; 32],
    key: &KeyRequirement,
) -> Result<Vec<u8>, Error> {
    wire_record(
        b"AGREEMENT_KEY_POP",
        vec![
            bytes(root.as_bytes()),
            bytes(operation.as_bytes()),
            bytes(subject.as_bytes()),
            bytes(policy.as_bytes()),
            bytes(&member),
            uint(key.suite as u16),
            bytes(key.key_id.as_bytes()),
        ],
    )
}
pub fn encode_votes(votes: &[Witness]) -> Result<Vec<u8>, Error> {
    if votes.len() > MAX_WITNESSES {
        return Err(Error::ResourceLimit);
    }
    for w in votes {
        if w.signature.len() != w.suite.signature_bytes() {
            return Err(Error::InvalidSignatureLength);
        }
    }
    crate::witnesses::encode_with_roles(
        &WitnessSet {
            authorization: votes.to_vec(),
            key_pop: vec![],
        },
        true,
    )
}
pub fn decode_votes(input: &[u8]) -> Result<Vec<Witness>, Error> {
    let w = crate::witnesses::decode_with_roles(input, true)?;
    if !w.key_pop.is_empty() {
        return Err(Error::WrongDomain);
    }
    Ok(w.authorization)
}

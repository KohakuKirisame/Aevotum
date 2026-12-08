//! Strict decoding of the public, committed N1 application leaves. Authenticate
//! a leaf with the exact query and external header before using these values.
use super::{Error, MAX_VALUE};
use crate::core::{ChainContext, Digest, IntentId, SubjectId, validate_cbor};
use minicbor::{Decoder, data::Type};

#[derive(Debug, Clone)]
pub struct Meta {
    pub chain: ChainContext,
    pub height: u64,
    pub fee_pool: u64,
}

impl Meta {
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != 152 || &bytes[..4] != b"N1M1" {
            return Err(Error::Format);
        }
        let mut b = &bytes[4..];
        Ok(Self {
            chain: ChainContext {
                chain_id: super::take(&mut b)?,
                genesis_digest: Digest::from_bytes(super::take(&mut b)?),
                registry_version: u32::from_be_bytes(super::take(&mut b)?),
                registry_digest: Digest::from_bytes(super::take(&mut b)?),
            },
            height: u64::from_be_bytes(super::take(&mut b)?),
            fee_pool: u64::from_be_bytes(super::take(&mut b)?),
        })
    }
}

#[derive(Clone, Debug)]
pub struct Pending {
    pub begin: IntentId,
    pub old_epoch: u64,
    pub sequence: u64,
    pub target: Digest,
    pub next_payment: Digest,
    pub next_recovery: Digest,
    pub start: u64,
    pub ready: u64,
    pub fee: u64,
}

#[derive(Clone, Debug)]
pub struct Account {
    pub subject: SubjectId,
    pub epoch: u64,
    pub payment_nonce: u64,
    pub recovery_sequence: u64,
    pub payment_policy: Digest,
    pub recovery_commitment: Digest,
    pub balance: u64,
    pub reserved_fee: u64,
    pub last_authority_event: Digest,
    pub pending: Option<Pending>,
}

impl From<minicbor::decode::Error> for Error {
    fn from(_: minicbor::decode::Error) -> Self {
        Self::Format
    }
}

fn id(d: &mut Decoder<'_>) -> Result<[u8; 48], Error> {
    d.bytes()?.try_into().map_err(|_| Error::Format)
}

impl Account {
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() > MAX_VALUE || validate_cbor(bytes).is_err() {
            return Err(Error::Format);
        }
        let mut d = Decoder::new(bytes);
        if d.array()? != Some(11) {
            return Err(Error::Format);
        }
        let subject = SubjectId::from_bytes(id(&mut d)?);
        let epoch = d.u64()?;
        let payment_nonce = d.u64()?;
        let recovery_sequence = d.u64()?;
        let status = d.u8()?;
        let payment_policy = Digest::from_bytes(id(&mut d)?);
        let recovery_commitment = Digest::from_bytes(id(&mut d)?);
        let balance = d.u64()?;
        let reserved_fee = d.u64()?;
        let last_authority_event = Digest::from_bytes(id(&mut d)?);
        let pending = match (status, d.datatype()?) {
            (1, Type::Null) => {
                d.null()?;
                None
            }
            (2, Type::Array) if d.array()? == Some(9) => Some(Pending {
                begin: IntentId::from_bytes(id(&mut d)?),
                old_epoch: d.u64()?,
                sequence: d.u64()?,
                target: Digest::from_bytes(id(&mut d)?),
                next_payment: Digest::from_bytes(id(&mut d)?),
                next_recovery: Digest::from_bytes(id(&mut d)?),
                start: d.u64()?,
                ready: d.u64()?,
                fee: d.u64()?,
            }),
            _ => return Err(Error::Format),
        };
        if d.position() != bytes.len() {
            return Err(Error::Format);
        }
        Ok(Self {
            subject,
            epoch,
            payment_nonce,
            recovery_sequence,
            payment_policy,
            recovery_commitment,
            balance,
            reserved_fee,
            last_authority_event,
            pending,
        })
    }
}

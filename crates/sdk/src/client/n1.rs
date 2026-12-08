//! Offline application proofs for the fixed-validator N1 research profile.
//! The caller supplies the AppHash and height from an authenticated CometBFT header.
pub mod account;
pub mod transaction;

use sha3::{Digest as _, Sha3_256};
use std::sync::OnceLock;

pub type Hash = [u8; 32];
pub const DEPTH: usize = 256;
pub const MAX_VALUE: usize = 4096;
pub const MAX_PROOF: usize = 26_000;
pub const MAGIC: &[u8; 4] = b"N1P1";

pub fn hash(tag: &[u8], fields: &[&[u8]]) -> Hash {
    let mut h = Sha3_256::new();
    h.update(b"AEVOTUM/N1/v1\0");
    h.update((tag.len() as u64).to_be_bytes());
    h.update(tag);
    for field in fields {
        h.update((field.len() as u64).to_be_bytes());
        h.update(field);
    }
    h.finalize().into()
}
pub fn branch(left: &Hash, right: &Hash) -> Hash {
    hash(b"branch", &[left, right])
}
pub fn path(key: &[u8]) -> Hash {
    hash(b"key", &[key])
}
pub fn leaf(key: &[u8], value: &[u8]) -> Hash {
    hash(b"leaf", &[key, value])
}
pub fn empty(depth: usize) -> Hash {
    static EMPTY: OnceLock<[Hash; DEPTH + 1]> = OnceLock::new();
    EMPTY.get_or_init(|| {
        let mut t = [[0; 32]; DEPTH + 1];
        t[DEPTH] = hash(b"empty", &[]);
        for i in (0..DEPTH).rev() {
            t[i] = branch(&t[i + 1], &t[i + 1]);
        }
        t
    })[depth]
}
pub fn bit(key: &Hash, depth: usize) -> bool {
    key[depth / 8] & (0x80 >> (depth % 8)) != 0
}
pub fn app_hash(height: u64, state: &Hash, receipts: &Hash) -> Hash {
    hash(b"app", &[&height.to_be_bytes(), state, receipts])
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Query {
    Meta,
    Account([u8; 48]),
    Receipt(u32),
    Before(u32, [u8; 48]),
    After(u32, [u8; 48]),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Query,
    Format,
    Height,
    Key,
    Root,
    Receipt,
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "N1_{self:?}")
    }
}
impl std::error::Error for Error {}
impl Query {
    pub fn parse(text: &str) -> Result<Self, Error> {
        if text.len() > 128 {
            return Err(Error::Query);
        }
        let s: Vec<_> = text.split('/').collect();
        let id = |v: &str| crate::core::decode_lower_hex::<48>(v).ok_or(Error::Query);
        let index = |v: &str| {
            v.parse::<u32>()
                .ok()
                .filter(|x| x.to_string() == v)
                .ok_or(Error::Query)
        };
        match s.as_slice() {
            ["meta"] => Ok(Self::Meta),
            ["account", v] => Ok(Self::Account(id(v)?)),
            ["receipt", i] => Ok(Self::Receipt(index(i)?)),
            ["before", i, v] => Ok(Self::Before(index(i)?, id(v)?)),
            ["after", i, v] => Ok(Self::After(index(i)?, id(v)?)),
            _ => Err(Error::Query),
        }
    }
    pub fn key(&self) -> Vec<u8> {
        match self {
            Self::Meta => vec![b'm'],
            Self::Account(id) => [&b"a"[..], id].concat(),
            Self::Receipt(i) | Self::Before(i, _) | Self::After(i, _) => {
                [&b"r"[..], &i.to_be_bytes()].concat()
            }
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Receipt {
    pub index: u32,
    pub transaction: Hash,
    pub intent: Hash,
    pub witnesses: Hash,
    pub before: Hash,
    pub after: Hash,
    pub event: [u8; 48],
    pub code: String,
}
impl Receipt {
    pub fn encode(&self) -> Vec<u8> {
        let mut b = self.index.to_be_bytes().to_vec();
        for h in [
            &self.transaction,
            &self.intent,
            &self.witnesses,
            &self.before,
            &self.after,
        ] {
            b.extend(h);
        }
        b.extend(self.event);
        b.extend(self.code.as_bytes());
        b
    }
    pub fn decode(mut b: &[u8]) -> Result<Self, Error> {
        let index = u32::from_be_bytes(take(&mut b)?);
        let (transaction, intent, witnesses, before, after, event) = (
            take(&mut b)?,
            take(&mut b)?,
            take(&mut b)?,
            take(&mut b)?,
            take(&mut b)?,
            take(&mut b)?,
        );
        if b.is_empty()
            || b.len() > 64
            || !b
                .iter()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || *c == b'_')
        {
            return Err(Error::Receipt);
        }
        Ok(Self {
            index,
            transaction,
            intent,
            witnesses,
            before,
            after,
            event,
            code: std::str::from_utf8(b).map_err(|_| Error::Receipt)?.into(),
        })
    }
}
fn take<const N: usize>(data: &mut &[u8]) -> Result<[u8; N], Error> {
    let (a, b) = data.split_at_checked(N).ok_or(Error::Format)?;
    *data = b;
    a.try_into().map_err(|_| Error::Format)
}
fn opening<'a>(input: &mut &'a [u8], key: &[u8], root: &Hash) -> Result<Option<&'a [u8]>, Error> {
    let len = usize::from(take::<1>(input)?[0]);
    let (got, b) = input.split_at_checked(len).ok_or(Error::Format)?;
    *input = b;
    if got != key {
        return Err(Error::Key);
    }
    let size = u32::from_be_bytes(take(input)?);
    let value = if size == u32::MAX {
        None
    } else {
        if size as usize > MAX_VALUE {
            return Err(Error::Format);
        }
        let (v, b) = input.split_at_checked(size as usize).ok_or(Error::Format)?;
        *input = b;
        Some(v)
    };
    let (siblings, rest) = input.split_at_checked(DEPTH * 32).ok_or(Error::Format)?;
    *input = rest;
    let addr = path(key);
    let mut h = value.map_or_else(|| empty(DEPTH), |v| leaf(key, v));
    for (d, sibling) in siblings.as_chunks::<32>().0.iter().enumerate().rev() {
        h = if bit(&addr, d) {
            branch(sibling, &h)
        } else {
            branch(&h, sibling)
        };
    }
    if &h != root {
        return Err(Error::Root);
    }
    Ok(value)
}
/// Verifies membership or absence for the caller's exact query. Operation-level
/// account queries first authenticate the receipt, then its pre/post state root.
pub fn verify<'a>(
    header_height: u64,
    authenticated_app_hash: &Hash,
    state_height: u64,
    query: &Query,
    mut proof: &'a [u8],
) -> Result<Option<&'a [u8]>, Error> {
    if proof.len() > MAX_PROOF || &take::<4>(&mut proof)? != MAGIC {
        return Err(Error::Format);
    }
    let h = u64::from_be_bytes(take(&mut proof)?);
    if h == 0 || h != state_height || h.checked_add(1) != Some(header_height) {
        return Err(Error::Height);
    }
    let (state, receipts) = (take(&mut proof)?, take(&mut proof)?);
    if app_hash(h, &state, &receipts) != *authenticated_app_hash {
        return Err(Error::Root);
    }
    let key = query.key();
    let value = match query {
        Query::Meta | Query::Account(_) => opening(&mut proof, &key, &state)?,
        Query::Receipt(i) => {
            let v = opening(&mut proof, &key, &receipts)?;
            if let Some(raw) = v
                && Receipt::decode(raw)?.index != *i
            {
                return Err(Error::Receipt);
            }
            v
        }
        Query::Before(i, id) | Query::After(i, id) => {
            let raw = opening(&mut proof, &key, &receipts)?.ok_or(Error::Receipt)?;
            let r = Receipt::decode(raw)?;
            if r.index != *i {
                return Err(Error::Receipt);
            }
            let root = if matches!(query, Query::Before(..)) {
                r.before
            } else {
                r.after
            };
            opening(&mut proof, &Query::Account(*id).key(), &root)?
        }
    };
    if !proof.is_empty() {
        return Err(Error::Format);
    }
    if let Some(raw) = value {
        match query {
            Query::Account(id) | Query::Before(_, id) | Query::After(_, id) => {
                if account::Account::decode(raw)?.subject.as_bytes() != id {
                    return Err(Error::Key);
                }
            }
            Query::Meta if account::Meta::decode(raw)?.height != h => return Err(Error::Height),
            _ => {}
        }
    }
    Ok(value)
}

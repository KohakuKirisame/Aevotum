//! Text fields shared by offline evidence and external checkpoint descriptors.
use crate::{Digest, MAX_LOG_EVENTS};

/// Decode fixed-size lowercase hexadecimal without accepting alternate spellings.
pub fn decode_lower_hex<const N: usize>(text: &str) -> Option<[u8; N]> {
    fn nibble(b: u8) -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            _ => None,
        }
    }
    if text.len() != N.checked_mul(2)? {
        return None;
    }
    let mut bytes = [0; N];
    for (out, pair) in bytes.iter_mut().zip(text.as_bytes().as_chunks::<2>().0) {
        *out = nibble(pair[0])? << 4 | nibble(pair[1])?;
    }
    Some(bytes)
}

/// Decode the local-replay-v1 event count, height and execution digest.
pub fn parse_replay_endpoint(text: &str) -> Option<(u64, u64, Digest)> {
    fn decimal(text: &str) -> Option<u64> {
        if text.is_empty()
            || (text.len() > 1 && text.starts_with('0'))
            || !text.bytes().all(|b| b.is_ascii_digit())
        {
            return None;
        }
        text.parse().ok()
    }
    if text.len() > 138 {
        return None;
    }
    let (events, rest) = text.split_once(':')?;
    let (height, digest) = rest.split_once(':')?;
    let events = decimal(events)?;
    if events > MAX_LOG_EVENTS as u64 {
        return None;
    }
    Some((
        events,
        decimal(height)?,
        Digest::from_bytes(decode_lower_hex(digest)?),
    ))
}

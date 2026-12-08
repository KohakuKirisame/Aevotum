//! N1 transaction framing. The transport carries a four-byte big-endian
//! intent length, the complete intent and the complete witness suffix.
//! Canonical decoding and authorization run after framing at ledger admission.
use super::Error;
use crate::core::{MAX_INTENT_BYTES, MAX_OPERATION_BYTES};

pub const MAX_BYTES: usize = 4 + MAX_OPERATION_BYTES;

fn lengths(intent: usize, witnesses: usize) -> Result<(), Error> {
    if intent == 0
        || intent > MAX_INTENT_BYTES
        || witnesses == 0
        || witnesses > MAX_OPERATION_BYTES - intent
    {
        return Err(Error::Format);
    }
    Ok(())
}

pub fn encode(intent: &[u8], witnesses: &[u8]) -> Result<Vec<u8>, Error> {
    lengths(intent.len(), witnesses.len())?;
    let size = u32::try_from(intent.len()).map_err(|_| Error::Format)?;
    let mut result = Vec::with_capacity(4 + intent.len() + witnesses.len());
    result.extend(size.to_be_bytes());
    result.extend(intent);
    result.extend(witnesses);
    Ok(result)
}

pub fn split(tx: &[u8]) -> Result<(&[u8], &[u8]), Error> {
    if tx.len() > MAX_BYTES {
        return Err(Error::Format);
    }
    let (length, body) = tx.split_first_chunk::<4>().ok_or(Error::Format)?;
    let (intent, witnesses) = body
        .split_at_checked(u32::from_be_bytes(*length) as usize)
        .ok_or(Error::Format)?;
    lengths(intent.len(), witnesses.len())?;
    Ok((intent, witnesses))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::{WitnessSet, decode_witnesses, encode_witnesses};

    #[test]
    fn exact_boundaries_and_whole_suffix() {
        let intent = vec![42; MAX_INTENT_BYTES];
        let witnesses = vec![7; MAX_OPERATION_BYTES - MAX_INTENT_BYTES];
        let mut frame = encode(&intent, &witnesses).unwrap();
        assert_eq!(frame.len(), MAX_BYTES);
        assert_eq!(split(&frame), Ok((intent.as_slice(), witnesses.as_slice())));
        frame.push(0);
        assert_eq!(split(&frame), Err(Error::Format));
        assert_eq!(encode(&intent, &frame), Err(Error::Format));
        assert_eq!(
            encode(&vec![0; MAX_INTENT_BYTES + 1], &[1]),
            Err(Error::Format)
        );
        for (intent, witnesses) in [(&[][..], &[1][..]), (&[1][..], &[][..])] {
            assert_eq!(encode(intent, witnesses), Err(Error::Format));
        }
        for malformed in [
            &[][..],
            &[0, 0, 0, 0, 1, 1],
            &[0, 0, 0, 2, 1, 1],
            &[0xff, 0xff, 0xff, 0xff, 1, 1],
        ] {
            assert_eq!(split(malformed), Err(Error::Format));
        }
        let canonical = encode_witnesses(&WitnessSet::default()).unwrap();
        let mut frame = encode(&[1], &canonical).unwrap();
        assert!(decode_witnesses(split(&frame).unwrap().1).is_ok());
        frame.push(0);
        assert!(decode_witnesses(split(&frame).unwrap().1).is_err());
    }
}

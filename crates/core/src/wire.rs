use minicbor::{Decoder, Encoder};

use crate::{Error, MAX_CONTAINER_ITEMS, MAX_DECODED_ITEMS, MAX_DEPTH, MAX_INTENT_BYTES};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Value {
    Uint(u64),
    Bytes(Vec<u8>),
    Array(Vec<Value>),
    Map(Vec<(u64, Value)>),
    Null,
}

pub(crate) fn uint(value: impl Into<u64>) -> Value {
    Value::Uint(value.into())
}

pub(crate) fn bytes(value: &[u8]) -> Value {
    Value::Bytes(value.to_vec())
}

pub(crate) fn record(values: Vec<Value>) -> Value {
    Value::Map(
        values
            .into_iter()
            .enumerate()
            .map(|(i, v)| (i as u64, v))
            .collect(),
    )
}

/// Checks the bounded CBOR subset only; it does not check an intent schema.
pub fn validate_cbor(input: &[u8]) -> Result<(), Error> {
    decode(input).map(|_| ())
}

pub(crate) fn decode(input: &[u8]) -> Result<Value, Error> {
    decode_bounded(input, MAX_INTENT_BYTES)
}

pub(crate) fn decode_bounded(input: &[u8], maximum: usize) -> Result<Value, Error> {
    if input.len() > maximum {
        return Err(Error::ResourceLimit);
    }
    let mut decoder = Decoder::new(input);
    let value = read(&mut decoder, 1, &mut 0)?;
    if decoder.position() != input.len() {
        return Err(Error::NoncanonicalEncoding);
    }
    Ok(value)
}

fn malformed<T>(result: Result<T, minicbor::decode::Error>) -> Result<T, Error> {
    result.map_err(|_| Error::MalformedEncoding)
}

// Inspect the head before invoking the general decoder. No length-controlled
// allocation occurs until shortest form and resource bounds have been checked.
fn head(decoder: &Decoder<'_>) -> Result<(u8, u64), Error> {
    let input = &decoder.input()[decoder.position()..];
    let first = *input.first().ok_or(Error::MalformedEncoding)?;
    let additional = first & 31;
    let (width, minimum) = match additional {
        0..=23 => return Ok((first >> 5, u64::from(additional))),
        24 => (1, 24),
        25 => (2, 256),
        26 => (4, 65_536),
        27 => (8, 4_294_967_296),
        _ => return Err(Error::MalformedEncoding),
    };
    let encoded = input.get(1..1 + width).ok_or(Error::MalformedEncoding)?;
    let value = encoded
        .iter()
        .fold(0u64, |value, byte| (value << 8) | u64::from(*byte));
    if value < minimum {
        return Err(Error::NoncanonicalEncoding);
    }
    Ok((first >> 5, value))
}

fn read(decoder: &mut Decoder<'_>, depth: usize, items: &mut usize) -> Result<Value, Error> {
    *items += 1;
    if *items > MAX_DECODED_ITEMS {
        return Err(Error::ResourceLimit);
    }
    let first = *decoder
        .input()
        .get(decoder.position())
        .ok_or(Error::MalformedEncoding)?;
    if !matches!(first >> 5, 0 | 2 | 4 | 5) && first != 0xf6 {
        return Err(Error::MalformedEncoding);
    }
    let (major, argument) = head(decoder)?;
    match major {
        0 => Ok(uint(malformed(decoder.u64())?)),
        2 => {
            if argument > MAX_INTENT_BYTES as u64 {
                return Err(Error::ResourceLimit);
            }
            Ok(bytes(malformed(decoder.bytes())?))
        }
        4 | 5 => {
            if depth > MAX_DEPTH || argument > MAX_CONTAINER_ITEMS as u64 {
                return Err(Error::ResourceLimit);
            }
            if major == 4 {
                malformed(decoder.array())?;
                let mut values = Vec::with_capacity(argument as usize);
                for _ in 0..argument {
                    values.push(read(decoder, depth + 1, items)?);
                }
                Ok(Value::Array(values))
            } else {
                malformed(decoder.map())?;
                let mut values = Vec::with_capacity(argument as usize);
                let mut previous = None;
                for _ in 0..argument {
                    let Value::Uint(key) = read(decoder, depth + 1, items)? else {
                        return Err(Error::MalformedEncoding);
                    };
                    if previous == Some(key) {
                        return Err(Error::MalformedEncoding);
                    }
                    if previous.is_some_and(|last| last > key) {
                        return Err(Error::NoncanonicalEncoding);
                    }
                    previous = Some(key);
                    values.push((key, read(decoder, depth + 1, items)?));
                }
                Ok(Value::Map(values))
            }
        }
        7 if argument == 22 => {
            malformed(decoder.null())?;
            Ok(Value::Null)
        }
        _ => Err(Error::MalformedEncoding),
    }
}

struct Writer {
    bytes: Vec<u8>,
    limit: usize,
}

impl minicbor::encode::Write for Writer {
    type Error = Error;
    fn write_all(&mut self, input: &[u8]) -> Result<(), Error> {
        if input.len() > self.limit.saturating_sub(self.bytes.len()) {
            return Err(Error::ResourceLimit);
        }
        self.bytes.extend_from_slice(input);
        Ok(())
    }
}

pub(crate) fn encode(value: &Value, limit: usize) -> Result<Vec<u8>, Error> {
    let mut encoder = Encoder::new(Writer {
        bytes: Vec::new(),
        limit,
    });
    write(&mut encoder, value).map_err(|_| Error::ResourceLimit)?;
    Ok(encoder.into_writer().bytes)
}

fn write(
    encoder: &mut Encoder<Writer>,
    value: &Value,
) -> Result<(), minicbor::encode::Error<Error>> {
    match value {
        Value::Uint(value) => {
            encoder.u64(*value)?;
        }
        Value::Bytes(value) => {
            encoder.bytes(value)?;
        }
        Value::Null => {
            encoder.null()?;
        }
        Value::Array(values) => {
            encoder.array(values.len() as u64)?;
            for value in values {
                write(encoder, value)?;
            }
        }
        Value::Map(values) => {
            encoder.map(values.len() as u64)?;
            for (key, value) in values {
                encoder.u64(*key)?;
                write(encoder, value)?;
            }
        }
    }
    Ok(())
}

pub(crate) fn fields(value: &Value, count: usize) -> Result<Vec<&Value>, Error> {
    let Value::Map(values) = value else {
        return Err(Error::MalformedEncoding);
    };
    if values.len() != count
        || values
            .iter()
            .enumerate()
            .any(|(i, (key, _))| *key != i as u64)
    {
        return Err(Error::MalformedEncoding);
    }
    Ok(values.iter().map(|(_, value)| value).collect())
}

pub(crate) fn number(value: &Value) -> Result<u64, Error> {
    match value {
        Value::Uint(value) => Ok(*value),
        _ => Err(Error::MalformedEncoding),
    }
}

pub(crate) fn small_number<T: TryFrom<u64>>(value: &Value) -> Result<T, Error> {
    T::try_from(number(value)?).map_err(|_| Error::MalformedEncoding)
}

pub(crate) fn byte_string(value: &Value) -> Result<&[u8], Error> {
    match value {
        Value::Bytes(value) => Ok(value),
        _ => Err(Error::MalformedEncoding),
    }
}

pub(crate) fn fixed<const N: usize>(value: &Value) -> Result<[u8; N], Error> {
    byte_string(value)?
        .try_into()
        .map_err(|_| Error::MalformedEncoding)
}

pub(crate) fn array(value: &Value, maximum: usize) -> Result<&[Value], Error> {
    let Value::Array(values) = value else {
        return Err(Error::MalformedEncoding);
    };
    if values.len() > maximum {
        return Err(Error::ResourceLimit);
    }
    Ok(values)
}

pub(crate) fn json_view(value: &Value) -> String {
    match value {
        Value::Uint(value) => format!("\"{value}\""),
        Value::Bytes(value) => {
            let hex: String = value.iter().map(|byte| format!("{byte:02x}")).collect();
            format!("{{\"bytes\":\"{hex}\"}}")
        }
        Value::Null => "null".into(),
        Value::Array(values) => format!(
            "[{}]",
            values.iter().map(json_view).collect::<Vec<_>>().join(",")
        ),
        Value::Map(values) => format!(
            "{{{}}}",
            values
                .iter()
                .map(|(key, value)| format!("\"{key}\":{}", json_view(value)))
                .collect::<Vec<_>>()
                .join(",")
        ),
    }
}

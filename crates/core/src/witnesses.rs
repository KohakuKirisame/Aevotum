use crate::wire::{
    self, Value, array, byte_string, bytes, fields, fixed, number, record, small_number, uint,
};
use crate::*;

/// Checks count, canonical ordering, uniqueness and exact signature lengths.
/// No signature or authority is established by this check.
pub fn validate_witness_structure(witnesses: &WitnessSet) -> Result<(), Error> {
    if witnesses.authorization.len() > MAX_WITNESSES
        || witnesses.key_pop.len() > MAX_WITNESSES - witnesses.authorization.len()
    {
        return Err(Error::ResourceLimit);
    }
    for group in [&witnesses.authorization, &witnesses.key_pop] {
        for (index, witness) in group.iter().enumerate() {
            if group[..index]
                .iter()
                .any(|other| other.sort_key() == witness.sort_key())
            {
                return Err(Error::DuplicateWitness);
            }
        }
        if group
            .windows(2)
            .any(|pair| pair[0].sort_key() > pair[1].sort_key())
        {
            return Err(Error::NoncanonicalEncoding);
        }
        for witness in group {
            if witness.signature.len() != witness.suite.signature_bytes() {
                return Err(Error::InvalidSignatureLength);
            }
        }
    }
    Ok(())
}

pub fn encode_witnesses(witnesses: &WitnessSet) -> Result<Vec<u8>, Error> {
    encode_with_roles(witnesses, false)
}

pub(crate) fn encode_with_roles(witnesses: &WitnessSet, business: bool) -> Result<Vec<u8>, Error> {
    if !business
        && witnesses
            .authorization
            .iter()
            .chain(&witnesses.key_pop)
            .any(|w| w.role == AuthorityPurpose::AgreementSign)
    {
        return Err(Error::WrongDomain);
    }
    validate_witness_structure(witnesses)?;
    let group = |items: &[Witness]| {
        Value::Array(
            items
                .iter()
                .map(|w| {
                    record(vec![
                        uint(w.role as u8),
                        bytes(&w.participant_id),
                        uint(w.suite as u16),
                        bytes(w.key_id.as_bytes()),
                        bytes(&w.signature),
                    ])
                })
                .collect(),
        )
    };
    wire::encode(
        &record(vec![
            group(&witnesses.authorization),
            group(&witnesses.key_pop),
        ]),
        MAX_OPERATION_BYTES,
    )
}

/// Decodes the bounded witness envelope; policy membership remains unchecked.
pub fn decode_witnesses(input: &[u8]) -> Result<WitnessSet, Error> {
    decode_with_roles(input, false)
}

pub(crate) fn decode_with_roles(input: &[u8], business: bool) -> Result<WitnessSet, Error> {
    let value = wire::decode_bounded(input, MAX_OPERATION_BYTES)?;
    let f = fields(&value, 2)?;
    let group = |value: &Value| -> Result<Vec<Witness>, Error> {
        array(value, MAX_WITNESSES)?
            .iter()
            .map(|v| {
                let f = fields(v, 5)?;
                let role = match small_number::<u8>(f[0])? {
                    1 => AuthorityPurpose::Spend,
                    2 => AuthorityPurpose::Recovery,
                    3 if business => AuthorityPurpose::AgreementSign,
                    _ => return Err(Error::WrongDomain),
                };
                let suite = Suite::try_from(number(f[2])?)?;
                let signature = byte_string(f[4])?;
                if signature.len() != suite.signature_bytes() {
                    return Err(Error::InvalidSignatureLength);
                }
                Ok(Witness {
                    role,
                    participant_id: fixed(f[1])?,
                    suite,
                    key_id: KeyId::from_bytes(fixed(f[3])?),
                    signature: signature.to_vec(),
                })
            })
            .collect()
    };
    let witnesses = WitnessSet {
        authorization: group(f[0])?,
        key_pop: group(f[1])?,
    };
    validate_witness_structure(&witnesses)?;
    Ok(witnesses)
}

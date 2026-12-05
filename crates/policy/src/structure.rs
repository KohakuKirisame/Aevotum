use crate::Error;
use aevotum_core::*;

/// Validates shape, expected purpose, actual public-key uniqueness and KeyIDs.
/// This checks a policy definition; it does not prove possession of any key.
pub fn validate_policy(policy: &Policy, expected: AuthorityPurpose) -> Result<(), Error> {
    validate_policy_structure(policy)?;
    if policy.purpose != expected {
        return Err(Error::WrongDomain);
    }
    let keys: Vec<_> = policy.participants.iter().flat_map(|p| &p.all_of).collect();
    for (index, key) in keys.iter().enumerate() {
        if keys[..index]
            .iter()
            .any(|other| other.suite == key.suite && other.public_key == key.public_key)
        {
            return Err(Error::DuplicateKey);
        }
    }
    for key in keys {
        if key_id(key.suite, &key.public_key)? != key.key_id {
            return Err(Error::KeyIdMismatch);
        }
    }
    Ok(())
}

/// Checks N0's fixed recovery template and separation from payment keys.
pub fn validate_configuration(
    payment: &Policy,
    recovery: &RecoveryDescriptor,
) -> Result<(), Error> {
    validate_policy(payment, AuthorityPurpose::Spend)?;
    validate_policy(&recovery.recovery_policy, AuthorityPurpose::Recovery)?;
    let policy = &recovery.recovery_policy;
    if policy.threshold != 2
        || policy.participants.len() != 3
        || recovery.delay_blocks != N0_RECOVERY_DELAY_BLOCKS
        || recovery.target_constraint != 1
        || policy.participants.iter().any(|p| {
            p.all_of.len() != 2
                || p.all_of[0].suite != Suite::MlDsa65
                || p.all_of[1].suite != Suite::SlhDsaSha2_192s
        })
    {
        return Err(Error::InvalidPolicy);
    }
    let payment_keys: Vec<_> = payment
        .participants
        .iter()
        .flat_map(|p| &p.all_of)
        .collect();
    for key in policy.participants.iter().flat_map(|p| &p.all_of) {
        if payment_keys.iter().any(|other| other.key_id == key.key_id) {
            return Err(Error::KeyReuse);
        }
    }
    Ok(())
}

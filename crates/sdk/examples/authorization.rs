//! Public synthetic verification demo. No signing feature or ledger is needed.
use aevotum_sdk::{
    core::*,
    policy::{self, AuthoritySnapshot, AuthorityStatus, VerificationContext},
};
use std::{io::Read, path::Path};

// Explicit anchor for the committed synthetic regression configuration.
const TRUSTED_GENESIS: Digest = Digest::from_bytes([
    35, 164, 153, 19, 119, 82, 238, 8, 118, 145, 18, 163, 190, 197, 235, 181, 69, 16, 121, 190, 50,
    197, 194, 76, 232, 10, 185, 0, 138, 179, 241, 9, 7, 216, 219, 7, 20, 242, 112, 102, 107, 248,
    130, 159, 20, 162, 88, 168,
]);

fn load(directory: &Path, name: &str) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut bytes = Vec::new();
    std::fs::File::open(directory.join(name))?
        .take(MAX_OPERATION_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_OPERATION_BYTES {
        return Err(policy::Error::ResourceLimit.into());
    }
    Ok(bytes)
}

pub fn exercise_authorization(directory: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let bootstrap = decode_intent(&load(directory, "bootstrap.cbor")?)?;
    let Payload::Create(bootstrap_create) = &bootstrap.intent().payload else {
        return Err("expected bootstrap".into());
    };
    let config = GenesisConfig {
        chain_id: [42; 32],
        bootstrap: *bootstrap_create.clone(),
    };
    let genesis = policy::verify_genesis(
        &config,
        TRUSTED_GENESIS,
        &decode_witnesses(&load(directory, "genesis-witnesses.cbor")?)?,
        48,
    )?;
    let create = decode_intent(&load(directory, "create.cbor")?)?;
    let mut context = VerificationContext {
        chain: genesis.chain().clone(),
        height: 10,
        registered_subjects: vec![config.bootstrap.subject_id],
        remaining_signature_checks: 1024,
    };
    let authorized = policy::verify_authorization(
        &context,
        None,
        &create,
        &decode_witnesses(&load(directory, "create-witnesses.cbor")?)?,
    )?;
    assert_eq!(authorized.signature_checks(), 7);
    let Payload::Create(c) = &create.intent().payload else {
        return Err("expected CREATE".into());
    };
    context.registered_subjects.push(c.subject_id);
    // Explicit synthetic trusted snapshot: this example does not replay a ledger.
    let mut current = AuthoritySnapshot {
        subject_id: c.subject_id,
        auth_epoch: 0,
        payment_policy: c.payment_policy.clone(),
        recovery_descriptor: c.recovery_descriptor.clone(),
        recovery_commitment: c.recovery_commitment,
        spend_nonce: 4,
        recovery_seq: 0,
        status: AuthorityStatus::Active,
    };
    let spend = decode_intent(&load(directory, "spend.cbor")?)?;
    let spend_token = policy::verify_authorization(
        &context,
        Some(&current),
        &spend,
        &decode_witnesses(&load(directory, "spend-witnesses.cbor")?)?,
    )?;
    let begin = decode_intent(&load(directory, "begin.cbor")?)?;
    let mut witnesses = decode_witnesses(&load(directory, "begin-witnesses.cbor")?)?;
    witnesses.authorization.truncate(4);
    let recovery_token =
        policy::verify_authorization(&context, Some(&current), &begin, &witnesses)?;
    assert_eq!(recovery_token.signature_checks(), 11);
    witnesses.authorization.pop();
    assert_eq!(
        policy::verify_authorization(&context, Some(&current), &begin, &witnesses).unwrap_err(),
        policy::Error::PolicyUnsatisfied
    );
    let mut extra = decode_witnesses(&load(directory, "begin-witnesses.cbor")?)?;
    extra.authorization[5].signature[0] ^= 1;
    assert_eq!(
        policy::verify_authorization(&context, Some(&current), &begin, &extra).unwrap_err(),
        policy::Error::SignatureInvalid
    );
    current.spend_nonce += 1;
    assert_eq!(
        spend_token.recheck(&context, Some(&current)),
        Err(policy::Error::ReplayedNonce)
    );
    recovery_token.recheck(&context, Some(&current))?;
    Ok(())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let directory = std::env::args_os()
        .nth(1)
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| Path::new(env!("CARGO_MANIFEST_DIR")).join("../policy/tests/fixtures"));
    exercise_authorization(&directory)?;
    println!("Synthetic policy authorization passed; no ledger execution or finality.");
    Ok(())
}

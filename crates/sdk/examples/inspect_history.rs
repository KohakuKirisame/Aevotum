//! Offline consumer of the public verification SDK. All file I/O stays in this example.
use aevotum_sdk::{core, evidence, policy, request};
use std::io::{self, ErrorKind, Read};
use std::process::ExitCode;

fn bounded(path: &str, maximum: usize) -> io::Result<Vec<u8>> {
    if !std::fs::symlink_metadata(path)?.is_file() {
        return Err(ErrorKind::InvalidInput.into());
    }
    let file = std::fs::File::open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(ErrorKind::InvalidInput.into());
    }
    if metadata.len() > maximum as u64 {
        return Err(ErrorKind::FileTooLarge.into());
    }
    let mut bytes = Vec::new();
    file.take(maximum as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > maximum {
        return Err(ErrorKind::FileTooLarge.into());
    }
    Ok(bytes)
}

fn inspect_intent(
    file: &str,
    genesis: &str,
    endpoint: &str,
    proposal: &str,
    witnesses: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let context = evidence::VerificationContext::from_text(genesis, endpoint)?;
    let snapshot = evidence::verify(&bounded(file, evidence::MAX_BUNDLE_BYTES)?, context)?;
    let intent = core::decode_intent(&bounded(proposal, core::MAX_INTENT_BYTES)?)?;
    let limit = core::MAX_OPERATION_BYTES - intent.as_bytes().len();
    let proofs = core::decode_witnesses(&bounded(witnesses, limit)?)?;
    let policy = policy::signing_policy(snapshot.state(), &intent, &proofs)?;
    let body = intent.intent();
    let reference = body
        .authorization_refs
        .first()
        .ok_or("missing authorization reference")?;
    println!(
        concat!(
            r#"{{"intent_id":"{}","subject":"{}","epoch":"{}","sequence":"{}","#,
            r#""fee":"{}","as_of_height":"{}","threshold":"{}","policy_digest":"{}"}}"#
        ),
        intent.id(),
        reference.subject_id,
        reference.auth_epoch,
        reference.sequence,
        body.exact_fee,
        snapshot.endpoint().height,
        policy.threshold,
        reference.policy_digest
    );
    Ok(())
}

fn main() -> Result<ExitCode, Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    match args.as_slice() {
        [command, file, genesis, endpoint] if command == "request" => {
            let context = evidence::VerificationContext::from_text(genesis, endpoint)?;
            let bytes = bounded(file, request::MAX_REQUEST_BYTES)?;
            match request::ReviewedRequest::open(&bytes, context) {
                Ok(checked) => {
                    println!("{}Request ID: {}", checked.review(), checked.id());
                    Ok(ExitCode::SUCCESS)
                }
                Err(error) => {
                    println!("{}", error.code());
                    Ok(ExitCode::from(2))
                }
            }
        }
        [file, genesis, endpoint] => {
            let bytes = bounded(file, evidence::MAX_BUNDLE_BYTES);
            let input = match &bytes {
                Ok(data) => evidence::ReportInput::Bytes(data),
                Err(e) if e.kind() == ErrorKind::FileTooLarge => evidence::ReportInput::TooLarge,
                Err(_) => evidence::ReportInput::Unavailable,
            };
            let inspection = evidence::inspect(input, genesis, endpoint);
            println!("{}", inspection.to_json());
            Ok(if inspection.report().result().is_ok() { ExitCode::SUCCESS } else { ExitCode::from(2) })
        }
        [file, genesis, endpoint, proposal, witnesses] => {
            inspect_intent(file, genesis, endpoint, proposal, witnesses)?;
            Ok(ExitCode::SUCCESS)
        }
        _ => Err("usage: inspect_history [request] <file> <genesis> <endpoint> [canonical-intent target-proofs]".into()),
    }
}

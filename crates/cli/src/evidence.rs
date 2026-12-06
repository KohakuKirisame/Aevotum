use crate::local::{anchor, bounded, lock, publish};
use aevotum_sdk::{
    evidence::{self, ExpectedEndpoint, VerificationContext},
    policy::local_log,
};
use std::{path::Path, process::ExitCode};
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

pub(super) fn run(args: &[String]) -> Result<ExitCode> {
    match args.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        ["export", journal, bundle, trusted] => {
            let path = Path::new(bundle);
            let _guard = lock(path)?;
            if path.exists() { return Err("bundle already exists".into()); }
            let trusted = anchor(trusted)?;
            let raw = bounded(Path::new(journal), local_log::MAX_LOG_BYTES)?;
            let bundle = evidence::export(&raw, trusted)?;
            publish(path, bundle.bytes(), None)?;
            println!("{{\"evidence_profile\":\"local-replay-v1\",\"execution_profile\":\"local\",\"outcome\":\"exported\",\"trusted_genesis\":\"{}\",\"endpoint\":\"{}\",\"endpoint_source\":\"verified_local_journal\",\"bundle_bytes\":\"{}\"}}", trusted, bundle.endpoint(), bundle.bytes().len());
        }
        ["verify", bundle, trusted, endpoint] => {
            let trusted_genesis = anchor(trusted)?;
            let expected_endpoint = match endpoint.parse::<ExpectedEndpoint>() {
                Ok(endpoint) => endpoint,
                Err(error) => { println!("{}", error.to_json()); return Ok(ExitCode::from(2)); }
            };
            let raw = bounded(Path::new(bundle), evidence::MAX_BUNDLE_BYTES)?;
            match evidence::verify(&raw, VerificationContext { trusted_genesis, expected_endpoint }) {
                Ok(verified) => println!("{}", verified.report().to_json()),
                Err(error) => { println!("{}", error.to_json()); return Ok(ExitCode::from(2)); }
            }
        }
        _ => return Err("usage: aevotum evidence export|verify (see --help); verification requires an external trusted genesis AND expected endpoint".into()),
    }
    Ok(ExitCode::SUCCESS)
}

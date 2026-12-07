//! External, verify-only M3 consumer. An authorized document opening can be supplied on stdin.
use aevotum_sdk::{
    agreements as app,
    core::{Digest, decode_lower_hex},
};
use std::{
    env,
    fs::File,
    io::{self, Read},
    path::Path,
    process::ExitCode,
};
fn bounded(reader: impl Read, max: usize) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut bytes = Vec::new();
    reader.take((max + 1) as u64).read_to_end(&mut bytes)?;
    if bytes.len() > max {
        return Err("RESOURCE_LIMIT".into());
    }
    Ok(bytes)
}
fn run() -> Result<bool, Box<dyn std::error::Error>> {
    let args: Vec<_> = env::args().skip(1).collect();
    let [file, anchor, end, target] = args.as_slice() else {
        return Err(
            "agreement_verify HISTORY TRUSTED_GENESIS EXPECTED_ENDPOINT RECORD < private-opening"
                .into(),
        );
    };
    let path = Path::new(file);
    if !path.symlink_metadata()?.is_file() {
        return Err("REGULAR_FILE_REQUIRED".into());
    }
    let bytes = bounded(File::open(path)?, app::MAX_HISTORY_BYTES)?;
    let history = app::verify(&bytes, app::Trust::from_text(anchor, end)?)?;
    let opening = bounded(io::stdin().lock(), app::MAX_OPENING_BYTES)?;
    let private = if opening.is_empty() {
        None
    } else {
        Some(app::Opening::decode(&opening)?)
    };
    let target = Digest::from_bytes(decode_lower_hex(target).ok_or("INVALID_RECORD")?);
    let r = history.report(target, private.as_ref())?;
    println!("{}", r.to_json());
    Ok(r.document == "matched")
}
fn main() -> ExitCode {
    match run() {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}

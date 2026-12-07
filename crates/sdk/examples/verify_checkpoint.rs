//! Verify files from the public checkpoint example or a host's trusted receipt flow.
use aevotum_sdk::{
    client::{Commitment, ExternalCheckpoint, MAX_DESCRIPTOR_BYTES},
    evidence::{MAX_BUNDLE_BYTES, ReportInput},
};
use std::{error::Error, fs::File, io::Read, path::Path};

fn read(path: &Path, max: usize) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut bytes = Vec::new();
    File::open(path)?
        .take(max as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > max {
        return Err("file exceeds its SDK limit".into());
    }
    Ok(bytes)
}
fn main() -> Result<(), Box<dyn Error>> {
    let dir = std::env::args_os()
        .nth(1)
        .ok_or("usage: verify_checkpoint <example-directory>")?;
    let dir = Path::new(&dir);
    let descriptor = read(&dir.join("checkpoint.txt"), MAX_DESCRIPTOR_BYTES)?;
    let checkpoint: ExternalCheckpoint = std::str::from_utf8(&descriptor)?.parse()?;
    let pin = read(&dir.join("pin.bin"), 48)?
        .try_into()
        .map_err(|_| "pin must contain 48 bytes")?;
    let bytes = read(&dir.join("recovery.evidence"), MAX_BUNDLE_BYTES)?;
    let report = checkpoint.verify(ReportInput::Bytes(&bytes), Commitment(pin))?;
    println!("{}", report.to_json());
    report.result().map_err(Clone::clone)?;
    Ok(())
}

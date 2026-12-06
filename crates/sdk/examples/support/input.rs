//! Bounded regular-file inputs for the stand-alone SDK examples.
use std::{fs::File, io::Read, path::Path};

pub fn read_bounded(path: &Path, limit: usize) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    if !path.metadata()?.is_file() {
        return Err("expected a regular file".into());
    }
    let file = File::open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() > limit as u64 {
        return Err("invalid or oversized input file".into());
    }
    let mut bytes = Vec::new();
    file.take(limit as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err("input limit exceeded".into());
    }
    Ok(bytes)
}

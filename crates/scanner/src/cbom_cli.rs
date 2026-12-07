//! Shared stdout interface for the standalone scanner and the Aevotum CLI.
use crate::{Error, MAX_INVENTORY_BYTES, cbom, repository};
use std::{
    fs::File,
    io::{Read, Write},
    path::Path,
};

pub const USAGE: &str = "repository <directory> [--spec-version 1.6|1.7] [--include-vendored]\n       cbom <inventory.json> [--spec-version 1.6|1.7]";
pub fn write(args: &[String], mut out: impl Write) -> Result<(), Error> {
    let usage = || Error::new("USAGE", "/scan");
    let [mode, input, flags @ ..] = args else {
        return Err(usage());
    };
    let mut flags = flags.iter().map(String::as_str);
    let mut spec = None;
    let mut include_vendored = false;
    while let Some(flag) = flags.next() {
        match flag {
            "--spec-version" if spec.is_none() => {
                spec = Some(flags.next().ok_or_else(usage)?.parse()?)
            }
            "--include-vendored" if mode == "repository" && !include_vendored => {
                include_vendored = true
            }
            _ => return Err(usage()),
        }
    }
    let spec_version = spec.unwrap_or_default();
    let result = match mode.as_str() {
        "repository" => repository::scan(
            Path::new(input),
            repository::Options {
                spec_version,
                include_vendored,
            },
        )?,
        "cbom" => {
            let path = Path::new(input);
            if !std::fs::symlink_metadata(path).is_ok_and(|m| m.is_file()) {
                return Err(Error::new("INPUT_IO", "/input"));
            }
            let mut raw = Vec::new();
            File::open(path)
                .and_then(|f| f.take(MAX_INVENTORY_BYTES as u64 + 1).read_to_end(&mut raw))
                .map_err(|_| Error::new("INPUT_IO", "/input"))?;
            cbom::from_inventory(&raw, spec_version)?
        }
        _ => return Err(usage()),
    };
    out.write_all(&result)
        .map_err(|_| Error::new("OUTPUT_IO", "/output"))
}

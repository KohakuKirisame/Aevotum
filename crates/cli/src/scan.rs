use aevotum_scanner::{self as scanner, Error};
use aevotum_sdk::evidence::{self, ExpectedEndpoint, VerificationContext};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
    process::ExitCode,
    time::{SystemTime, UNIX_EPOCH},
};
fn bounded(path: &str, maximum: usize) -> Result<Vec<u8>, Error> {
    let mut bytes = Vec::new();
    File::open(path)
        .map_err(|_| Error::new("INPUT_IO", "/input"))?
        .take(maximum as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| Error::new("INPUT_IO", "/input"))?;
    if bytes.len() > maximum {
        return Err(Error::new("INPUT_LIMIT", "/input"));
    }
    Ok(bytes)
}
struct Output {
    root: PathBuf,
    files: Vec<PathBuf>,
    complete: bool,
}
impl Drop for Output {
    fn drop(&mut self) {
        if !self.complete {
            for p in &self.files {
                let _ = fs::remove_file(p);
            }
            let _ = fs::remove_dir(&self.root);
        }
    }
}
fn write_output(
    path: &str,
    name: &str,
    body: &str,
    markdown: &str,
    digest: &str,
) -> Result<(), Error> {
    let root = Path::new(path);
    let error = || Error::new("OUTPUT_IO", "/output");
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::new("CLOCK", "/metadata"))?
        .as_secs();
    fs::create_dir(root).map_err(|_| error())?;
    let mut guard = Output {
        root: root.to_path_buf(),
        files: vec![],
        complete: false,
    };
    let metadata = format!(
        "{{\"generated_at_unix\":\"{stamp}\",\"canonical_digest\":\"{digest}\",\"scope\":\"display_metadata_only\"}}\n"
    );
    for (name, data) in [
        (name, body),
        ("report.md", markdown),
        ("metadata.json", metadata.as_str()),
    ] {
        let path = root.join(name);
        let mut options = OpenOptions::new();
        options.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&path).map_err(|_| error())?;
        guard.files.push(path);
        file.write_all(data.as_bytes()).map_err(|_| error())?;
        file.sync_all().map_err(|_| error())?;
    }
    guard.complete = true;
    Ok(())
}
pub(super) fn run(args: &[String]) -> Result<ExitCode, Error> {
    if args
        .first()
        .is_some_and(|mode| matches!(mode.as_str(), "repository" | "cbom"))
    {
        scanner::cbom_cli::write(args, std::io::stdout().lock())?;
        return Ok(ExitCode::SUCCESS);
    }
    match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["manifest", input, output] => {
            let raw = bounded(input, scanner::MAX_MANIFEST_BYTES)?;
            let inventory = scanner::scan_manifest(&raw)?;
            write_output(
                output,
                "inventory.json",
                &inventory.to_json(),
                &inventory.report_markdown(),
                inventory.digest(),
            )?;
            println!(
                "{{\"outcome\":\"written\",\"inventory_digest\":\"{}\"}}",
                inventory.digest()
            );
        }
        ["evidence", input, bundle, genesis, endpoint, output] => {
            let raw = bounded(input, scanner::MAX_MANIFEST_BYTES)?;
            scanner::validate_manifest(&raw)?;
            let trusted_genesis = scanner::parse_genesis(genesis)?;
            let expected_endpoint = endpoint
                .parse::<ExpectedEndpoint>()
                .map_err(|_| Error::new("INVALID_ENDPOINT", "/expected_endpoint"))?;
            let bytes = bounded(bundle, evidence::MAX_BUNDLE_BYTES)?;
            let inventory = scanner::scan_evidence(
                &raw,
                &bytes,
                VerificationContext {
                    trusted_genesis,
                    expected_endpoint,
                },
            )?;
            write_output(
                output,
                "inventory.json",
                &inventory.to_json(),
                &inventory.report_markdown(),
                inventory.digest(),
            )?;
            println!(
                "{{\"outcome\":\"written\",\"inventory_digest\":\"{}\"}}",
                inventory.digest()
            );
        }
        ["diff", old, new, output] => {
            let left = bounded(old, scanner::MAX_INVENTORY_BYTES)?;
            let right = bounded(new, scanner::MAX_INVENTORY_BYTES)?;
            let result = scanner::diff(&left, &right)?;
            write_output(
                output,
                "diff.json",
                &result.to_json(),
                &result.report_markdown(),
                result.digest(),
            )?;
            println!(
                "{{\"outcome\":\"written\",\"diff_digest\":\"{}\"}}",
                result.digest()
            );
        }
        _ => return Err(Error::new("USAGE", "/scan")),
    }
    Ok(ExitCode::SUCCESS)
}

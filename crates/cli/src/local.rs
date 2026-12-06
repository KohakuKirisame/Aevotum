use aevotum_node::LocalExecutor;
use aevotum_sdk::{
    core::*,
    policy::{
        execution::{Command, Submission},
        local_log,
    },
};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Component, Path, PathBuf},
    process::ExitCode,
    sync::atomic::{AtomicU64, Ordering},
};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
const MAX_MANIFEST_BYTES: usize = 131_072;
static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

fn prefix(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    File::open(path)?
        .take(limit as u64)
        .read_to_end(&mut bytes)?;
    Ok(bytes)
}
pub(super) fn bounded(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let bytes = prefix(path, limit + 1)?;
    if bytes.len() > limit {
        return Err("input exceeds transport limit".into());
    }
    Ok(bytes)
}
fn submission(intent: &Path, witnesses: &Path) -> Result<Submission> {
    let intent = prefix(intent, MAX_INTENT_BYTES + 1)?;
    let witnesses = if intent.len() > MAX_INTENT_BYTES {
        vec![]
    } else {
        prefix(witnesses, MAX_OPERATION_BYTES + 1 - intent.len())?
    };
    Ok(Submission::capture(&intent, &witnesses))
}
pub(super) fn anchor(value: &str) -> Result<Digest> {
    if value.len() != 96
        || !value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err("trusted genesis must be 96 lowercase hex characters".into());
    }
    let mut bytes = [0; 48];
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&value[2 * index..2 * index + 2], 16)?;
    }
    Ok(Digest::from_bytes(bytes))
}
fn create(bootstrap: &Path, witnesses: &Path, trusted: Digest) -> Result<LocalExecutor> {
    let carrier = decode_intent(&bounded(bootstrap, MAX_INTENT_BYTES)?)?;
    let Payload::Create(bootstrap) = &carrier.intent().payload else {
        return Err("bootstrap must carry CREATE".into());
    };
    let configuration = GenesisConfig {
        chain_id: carrier.intent().context.chain_id,
        bootstrap: *bootstrap.clone(),
    };
    Ok(LocalExecutor::create(
        &encode_genesis(&configuration)?,
        &bounded(witnesses, MAX_OPERATION_BYTES)?,
        trusted,
    )?)
}
fn snapshot(executor: &LocalExecutor) -> Result<String> {
    let events = executor
        .store()
        .events()
        .iter()
        .map(|r| r.to_diagnostic_json())
        .collect::<Vec<_>>()
        .join(",");
    Ok(format!(
        "{{\"execution_profile\":\"local\",\"log_profile\":\"local-log-v1\",\"summary\":{},\"state\":{},\"events\":[{}]}}",
        executor.summary()?.to_diagnostic_json(),
        executor.store().state().ledger().to_diagnostic_json()?,
        events
    ))
}
fn load(path: &Path, trusted: Digest) -> Result<(LocalExecutor, Vec<u8>)> {
    let bytes = bounded(path, local_log::MAX_LOG_BYTES)?;
    Ok((LocalExecutor::replay(&bytes, trusted)?, bytes))
}

pub(super) struct OwnedFile(PathBuf);
impl Drop for OwnedFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}
fn new_file(path: &Path) -> Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    Ok(options.open(path)?)
}
pub(super) fn lock(path: &Path) -> Result<OwnedFile> {
    if let Ok(metadata) = fs::symlink_metadata(path)
        && !metadata.file_type().is_file()
    {
        return Err("journal must be a regular file, not a symlink".into());
    }
    let mut name = path
        .file_name()
        .ok_or("journal must have a filename")?
        .to_os_string();
    name.push(".lock");
    let lock = path.with_file_name(name);
    let mut file = new_file(&lock).map_err(|error| {
        format!("cannot acquire journal lock (a crashed writer may leave a stale lock): {error}")
    })?;
    let guard = OwnedFile(lock);
    writeln!(file, "pid={}", std::process::id())?;
    Ok(guard)
}
pub(super) fn publish(path: &Path, bytes: &[u8], previous: Option<&[u8]>) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let name = format!(
        ".aevotum-{}-{}.tmp",
        std::process::id(),
        NEXT_TEMP.fetch_add(1, Ordering::Relaxed)
    );
    let temporary = parent.join(name);
    let mut file = new_file(&temporary)?;
    let guard = OwnedFile(temporary);
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    if let Some(previous) = previous {
        if !fs::symlink_metadata(path)?.file_type().is_file()
            || bounded(path, local_log::MAX_LOG_BYTES)? != previous
        {
            return Err("journal changed while preparing the update".into());
        }
        fs::rename(&guard.0, path)?;
    } else {
        // Atomic no-clobber publication in the same directory/filesystem.
        fs::hard_link(&guard.0, path)?;
    }
    Ok(())
}

enum Input {
    Height(u128),
    Apply(PathBuf, PathBuf),
}
fn local_file(root: &Path, name: &str) -> Result<PathBuf> {
    let relative = Path::new(name);
    if name.is_empty()
        || !relative
            .components()
            .all(|part| matches!(part, Component::Normal(_)))
    {
        return Err("manifest paths must stay inside its directory".into());
    }
    let path = root.join(relative).canonicalize()?;
    if !path.starts_with(root) || !path.is_file() {
        return Err("manifest path escapes its directory".into());
    }
    Ok(path)
}
fn height(value: &str) -> Result<u128> {
    if value.is_empty()
        || !value.bytes().all(|b| b.is_ascii_digit())
        || (value.len() > 1 && value.starts_with('0'))
    {
        return Err("height must be a canonical decimal u128".into());
    }
    Ok(value.parse()?)
}
fn manifest(path: &Path) -> Result<(PathBuf, Vec<Input>)> {
    let path = path.canonicalize()?;
    let root = path
        .parent()
        .ok_or("manifest has no directory")?
        .to_path_buf();
    let raw = bounded(&path, MAX_MANIFEST_BYTES)?;
    if !raw.is_ascii() {
        return Err("manifest must use ASCII commands and fixture paths".into());
    }
    let text = std::str::from_utf8(&raw)?;
    let lines: Vec<_> = text.lines().collect();
    if lines.len() > local_log::MAX_LOG_EVENTS {
        return Err("too many manifest events".into());
    }
    let commands = lines
        .into_iter()
        .map(|line| -> Result<Input> {
            match line.split_ascii_whitespace().collect::<Vec<_>>().as_slice() {
                ["height", value] => Ok(Input::Height(height(value)?)),
                ["apply", intent, witnesses] => Ok(Input::Apply(
                    local_file(&root, intent)?,
                    local_file(&root, witnesses)?,
                )),
                _ => Err("expected 'height <u128>' or 'apply <intent> <witnesses>'".into()),
            }
        })
        .collect::<Result<Vec<_>>>()?;
    Ok((root, commands))
}

pub(super) fn run(args: &[String]) -> Result<ExitCode> {
    match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["create", journal, bootstrap, witnesses, trusted] => {
            let path = Path::new(journal);
            let _guard = lock(path)?;
            if path.exists() {
                return Err("journal already exists".into());
            }
            let executor = create(Path::new(bootstrap), Path::new(witnesses), anchor(trusted)?)?;
            publish(path, &executor.store().encode()?, None)?;
            println!("{}", snapshot(&executor)?);
        }
        ["submit", journal, intent, witnesses, trusted] => {
            let path = Path::new(journal);
            let _guard = lock(path)?;
            let (mut executor, previous) = load(path, anchor(trusted)?)?;
            let command = Command::Submit(submission(Path::new(intent), Path::new(witnesses))?);
            let accepted = executor.execute(command)?.outcome.accepted();
            publish(path, &executor.store().encode()?, Some(&previous))?;
            println!("{}", snapshot(&executor)?);
            return Ok(ExitCode::from(if accepted { 0 } else { 3 }));
        }
        ["advance", journal, value, trusted] => {
            let path = Path::new(journal);
            let _guard = lock(path)?;
            let (mut executor, previous) = load(path, anchor(trusted)?)?;
            let accepted = executor.advance(height(value)?)?.outcome.accepted();
            publish(path, &executor.store().encode()?, Some(&previous))?;
            println!("{}", snapshot(&executor)?);
            return Ok(ExitCode::from(if accepted { 0 } else { 3 }));
        }
        ["show" | "replay", journal, trusted] => {
            let (executor, _) = load(Path::new(journal), anchor(trusted)?)?;
            println!("{}", snapshot(&executor)?);
        }
        ["run", scenario, journal, trusted] => {
            let path = Path::new(journal);
            let _guard = lock(path)?;
            if path.exists() {
                return Err("journal already exists".into());
            }
            let (root, commands) = manifest(Path::new(scenario))?;
            let mut executor = create(
                &local_file(&root, "bootstrap.cbor")?,
                &local_file(&root, "genesis-witnesses.cbor")?,
                anchor(trusted)?,
            )?;
            for input in commands {
                match input {
                    Input::Height(height) => {
                        executor.advance(height)?;
                    }
                    Input::Apply(intent, witnesses) => {
                        executor.execute(Command::Submit(submission(&intent, &witnesses)?))?;
                    }
                }
            }
            publish(path, &executor.store().encode()?, None)?;
            println!("{}", snapshot(&executor)?);
        }
        _ => {
            return Err(
                "usage: aevotum local create|submit|advance|show|replay|run (see --help)".into(),
            );
        }
    }
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn publication_preserves_existing_and_concurrently_changed_files() {
        let directory =
            std::env::temp_dir().join(format!("aevotum-publish-{}", std::process::id()));
        fs::create_dir(&directory).unwrap();
        let path = directory.join("ledger");
        publish(&path, b"old", None).unwrap();
        assert!(publish(&path, b"overwrite", None).is_err());
        assert_eq!(fs::read(&path).unwrap(), b"old");
        fs::write(&path, b"changed").unwrap();
        assert!(publish(&path, b"lost update", Some(b"old")).is_err());
        assert_eq!(fs::read(&path).unwrap(), b"changed");
        publish(&path, b"new", Some(b"changed")).unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"new");
        let guard = lock(&path).unwrap();
        assert!(lock(&path).is_err());
        drop(guard);
        assert!(!path.with_file_name("ledger.lock").exists());
        fs::remove_dir_all(directory).unwrap();
    }
}

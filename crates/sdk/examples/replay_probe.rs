//! Bounded diagnostic replay for cross-implementation tests, with an explicit trust anchor.
//! This adapter delegates every protocol decision to the shared SDK.
use aevotum_sdk::{
    core::*,
    policy::{self, LedgerState, Registry, advance_height, apply_encoded},
};
use std::{
    io::Read,
    path::{Component, Path, PathBuf},
};

#[path = "support/state_json.rs"]
mod state_json;

const MAX_STEPS: usize = 128;
const MAX_MANIFEST_BYTES: usize = 16_384;

#[derive(Debug)]
enum Step {
    Height(u128),
    Apply(PathBuf, PathBuf),
}

fn read(path: &Path, maximum: usize) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut bytes = Vec::new();
    std::fs::File::open(path)?
        .take(maximum as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > maximum {
        return Err(policy::Error::ResourceLimit.into());
    }
    Ok(bytes)
}

fn local_file(root: &Path, name: &str) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let relative = Path::new(name);
    if name.is_empty()
        || !relative
            .components()
            .all(|part| matches!(part, Component::Normal(_)))
    {
        return Err("fixture path must stay inside the manifest directory".into());
    }
    let path = root.join(relative).canonicalize()?;
    if !path.starts_with(root) || !path.is_file() {
        return Err("fixture path escapes the manifest directory".into());
    }
    Ok(path)
}

fn steps(root: &Path, bytes: &[u8]) -> Result<Vec<Step>, Box<dyn std::error::Error>> {
    if bytes.len() > MAX_MANIFEST_BYTES {
        return Err(policy::Error::ResourceLimit.into());
    }
    let text = std::str::from_utf8(bytes)?;
    if !text.is_ascii() {
        return Err("manifest must use ASCII fixture paths and commands".into());
    }
    let lines: Vec<_> = text.lines().collect();
    if lines.len() > MAX_STEPS {
        return Err(policy::Error::ResourceLimit.into());
    }
    lines
        .into_iter()
        .map(|line| {
            let fields: Vec<_> = line.split_ascii_whitespace().collect();
            match fields.as_slice() {
                ["height", number]
                    if number.bytes().all(|b| b.is_ascii_digit())
                        && (*number == "0" || !number.starts_with('0')) =>
                {
                    Ok(Step::Height(number.parse()?))
                }
                ["apply", intent, witnesses] => Ok(Step::Apply(
                    local_file(root, intent)?,
                    local_file(root, witnesses)?,
                )),
                _ => Err("expected 'height <u128>' or 'apply <intent> <witnesses>'".into()),
            }
        })
        .collect()
}

fn anchor(value: &str) -> Result<Digest, Box<dyn std::error::Error>> {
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

fn outcome(
    state: &LedgerState,
    result: Result<(LedgerState, Option<IntentId>, usize), policy::Error>,
) -> (LedgerState, String) {
    match result {
        Ok((next, id, checks)) => {
            let id = id.map_or("null".into(), |id| format!("\"{id}\""));
            let json = format!(
                "{{\"outcome\":\"accept\",\"code\":\"OK\",\"intent_id\":{id},\"signature_checks\":\"{checks}\",\"state\":{}}}",
                state_json::state(&next)
            );
            (next, json)
        }
        Err(error) => {
            let json = format!(
                "{{\"outcome\":\"reject\",\"stage\":\"{}\",\"code\":\"{}\",\"state\":{}}}",
                error.stage(),
                error.code(),
                state_json::state(state)
            );
            (state.clone(), json)
        }
    }
}

fn run(manifest: &Path, trusted: Digest) -> Result<(), Box<dyn std::error::Error>> {
    let manifest = manifest.canonicalize()?;
    let root = manifest.parent().ok_or("manifest has no parent")?;
    let steps = steps(root, &read(&manifest, MAX_MANIFEST_BYTES)?)?;
    let bootstrap = decode_intent(&read(
        &local_file(root, "bootstrap.cbor")?,
        MAX_INTENT_BYTES,
    )?)?;
    let Payload::Create(create) = &bootstrap.intent().payload else {
        return Err("bootstrap must carry CREATE".into());
    };
    let configuration = GenesisConfig {
        chain_id: bootstrap.intent().context.chain_id,
        bootstrap: *create.clone(),
    };
    let witnesses = decode_witnesses(&read(
        &local_file(root, "genesis-witnesses.cbor")?,
        MAX_OPERATION_BYTES,
    )?)?;
    let genesis = policy::verify_genesis(&configuration, trusted, &witnesses, 48)?;
    let registry = Registry::n0_v1()?;
    let mut state = LedgerState::from_genesis(&genesis, &registry)?;
    println!(
        "{{\"scope\":\"local_diagnostic_replay\",\"genesis\":{}}}",
        state_json::state(&state)
    );
    for step in steps {
        let result = match step {
            Step::Height(height) => advance_height(&state, height).map(|next| (next, None, 0)),
            Step::Apply(intent, witnesses) => {
                // Allow the one-byte-over-limit boundary to reach the reducer.
                let intent = read(&intent, MAX_OPERATION_BYTES + 1)?;
                let witnesses = read(&witnesses, MAX_OPERATION_BYTES + 1)?;
                apply_encoded(&state, &intent, &witnesses, state.height(), &registry).map(|value| {
                    (
                        value.next_state,
                        Some(value.intent_id),
                        value.signature_checks,
                    )
                })
            }
        };
        let (next, json) = outcome(&state, result);
        state = next;
        println!("{json}");
    }
    Ok(())
}

fn main() -> std::process::ExitCode {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let result = match args.as_slice() {
        [manifest, trusted] => {
            anchor(trusted).and_then(|trusted| run(Path::new(manifest), trusted))
        }
        _ => Err("usage: replay_probe <steps.txt> <trusted-genesis-hex>".into()),
    };
    match result {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            std::process::ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn malformed_and_oversized_manifests_stop_before_replay() {
        let root = std::env::temp_dir();
        for bytes in [
            b"height 01".to_vec(),
            b"height -1".to_vec(),
            b"unknown 1".to_vec(),
            b"height 340282366920938463463374607431768211456".to_vec(),
            b"height 1\n".repeat(MAX_STEPS + 1),
            vec![b'x'; MAX_MANIFEST_BYTES + 1],
            vec![255],
        ] {
            assert!(steps(&root, &bytes).is_err());
        }
        assert!(local_file(&root, "../escape").is_err());
        assert!(local_file(&root, "/absolute").is_err());
        assert!(anchor(&"0".repeat(95)).is_err());
        assert!(anchor(&"A".repeat(96)).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn symlink_cannot_escape_fixture_directory() {
        struct Directory(PathBuf);
        impl Drop for Directory {
            fn drop(&mut self) {
                std::fs::remove_dir_all(&self.0).unwrap();
            }
        }
        let directory =
            std::env::temp_dir().join(format!("aevotum-probe-path-{}", std::process::id()));
        std::fs::create_dir(&directory).unwrap();
        let directory = Directory(directory);
        let inside = directory.0.join("inside");
        std::fs::create_dir(&inside).unwrap();
        let outside = directory.0.join("outside");
        std::fs::write(&outside, b"public synthetic path fixture").unwrap();
        std::os::unix::fs::symlink(&outside, inside.join("link")).unwrap();
        assert!(local_file(&inside.canonicalize().unwrap(), "link").is_err());
    }
}

//! Generate ephemeral keys, sign complete messages, and export public test data.
//! OS entropy and filesystem access are example-side adapters only.
use std::io::Write;
use std::path::{Path, PathBuf};

use aevotum_core::{SIGNING_CONTEXT, Suite};
use aevotum_crypto::{SecretKey, verify};

fn write_public(directory: &Path, name: &str, data: &[u8]) -> std::io::Result<()> {
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(directory.join(name))?
        .write_all(data)
}

fn exercise(output: Option<PathBuf>) -> Result<(), String> {
    let message = b"Aevotum synthetic public signature fixture";
    if let Some(directory) = &output {
        std::fs::create_dir_all(directory).map_err(|e| e.to_string())?;
    }
    for suite in [Suite::MlDsa65, Suite::SlhDsaSha2_192s] {
        let start = std::time::Instant::now();
        let key = SecretKey::generate(suite, &mut getrandom::SysRng).map_err(|e| e.to_string())?;
        let signature = key
            .sign_with_rng(message, SIGNING_CONTEXT, &mut getrandom::SysRng)
            .map_err(|e| e.to_string())?;
        let public_key = key.public_key();
        verify(
            suite as u16,
            &public_key,
            message,
            SIGNING_CONTEXT,
            &signature,
        )
        .map_err(|e| e.to_string())?;
        if let Some(directory) = &output {
            for (field, bytes) in [
                ("pk", public_key.as_slice()),
                ("message", message.as_slice()),
                ("context", SIGNING_CONTEXT),
                ("signature", signature.as_slice()),
            ] {
                write_public(directory, &format!("{}-{field}.bin", suite as u16), bytes)
                    .map_err(|e| e.to_string())?;
            }
        }
        println!(
            "suite={} pk_bytes={} signature_bytes={} keygen_sign_verify_ms={}",
            suite as u16,
            public_key.len(),
            signature.len(),
            start.elapsed().as_millis()
        );
    }
    Ok(())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let output = args.next().filter(|arg| arg != "-").map(PathBuf::from);
    let stack_bytes = args
        .next()
        .map(|value| value.parse::<usize>())
        .transpose()?
        .unwrap_or(8 * 1024 * 1024);
    if args.next().is_some() || !(64 * 1024..=16 * 1024 * 1024).contains(&stack_bytes) {
        return Err("invalid arguments".into());
    }
    let worker = std::thread::Builder::new()
        .stack_size(stack_bytes)
        .spawn(move || exercise(output))?;
    worker.join().map_err(|_| "signature example panicked")??;
    println!("scope=signature_primitive_only; configured_worker_stack_bytes={stack_bytes}");
    Ok(())
}

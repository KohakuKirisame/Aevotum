use std::io::Read;
use std::process::ExitCode;
mod agreement;
mod evidence;
mod local;
mod scan;
mod vault;

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    match arguments.as_slice() {
        [command, rest @ ..] if command == "agreement" => {
            return match agreement::run(rest) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("{e}");
                    ExitCode::FAILURE
                }
            };
        }
        [command, help] if command == "vault" && (help == "--help" || help == "-h") => print_help(),
        [command, rest @ ..] if command == "vault" => {
            return match vault::run(rest) {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => {
                    eprintln!("vault/{}", error.code());
                    ExitCode::from(2)
                }
            };
        }
        [command, rest @ ..] if command == "scan" => {
            return match scan::run(rest) {
                Ok(code) => code,
                Err(error) => {
                    eprintln!("{}", error.to_json());
                    ExitCode::from(2)
                }
            };
        }
        [command, rest @ ..] if command == "evidence" => {
            return match evidence::run(rest) {
                Ok(code) => code,
                Err(error) => {
                    eprintln!("{error}");
                    ExitCode::from(2)
                }
            };
        }
        [command, rest @ ..] if command == "local" => {
            return match local::run(rest) {
                Ok(code) => code,
                Err(error) => {
                    eprintln!("{error}");
                    ExitCode::from(2)
                }
            };
        }
        [] => print_help(),
        [command] if command == "--help" || command == "-h" => print_help(),
        [command] if command == "--version" || command == "-V" => {
            println!("aevotum {}", env!("CARGO_PKG_VERSION"));
        }
        [command] if command == "status" => {
            println!(
                "{} | SDK {}",
                aevotum_sdk::PROJECT_NAME,
                aevotum_sdk::SDK_VERSION
            );
            println!("Stage: {}", aevotum_sdk::IMPLEMENTATION_STAGE);
            println!(
                "Implemented: canonical encoding, domain-separated IDs, real signatures, authorization, budgeted local execution, offline evidence, security inventory and offline Vault signing with encrypted backups, and two-party agreement replay."
            );
            println!(
                "Integrated recovery demo: python3 scripts/demo_recovery.py --output .local/integrated-recovery. Execution profile: local."
            );
        }
        [command, action, path] if command == "intent" && action == "inspect" => {
            if let Err(error) = inspect(path) {
                eprintln!("{error}");
                return ExitCode::from(2);
            }
        }
        [command, action, suite, key, message, context, signature]
            if command == "crypto" && action == "verify" =>
        {
            if let Err(error) = verify_primitive(suite, key, message, context, signature) {
                eprintln!("{error}");
                return ExitCode::from(2);
            }
        }
        _ => {
            eprintln!("Unsupported command. Use --help for available commands.");
            return ExitCode::from(2);
        }
    }
    ExitCode::SUCCESS
}

fn print_help() {
    println!(
        "       aevotum agreement --help    Two-party offline signing, registration and replay"
    );
    println!("Aevotum CLI (research preview)");
    println!("Usage: aevotum [status | intent inspect <file.cbor> | --version | --help]");
    println!(
        "       aevotum crypto verify <N0-suite-id|ML-DSA-87> <public-key.bin> <message.bin> <context.bin> <signature.bin>"
    );
    println!(
        "       aevotum local create <log> <bootstrap.cbor> <genesis-witnesses.cbor> <trusted-genesis-hex>"
    );
    println!(
        "       aevotum local submit <log> <intent.cbor> <witnesses.cbor> <trusted-genesis-hex>"
    );
    println!("       aevotum local advance <log> <height> <trusted-genesis-hex>");
    println!("       aevotum local show|replay <log> <trusted-genesis-hex>");
    println!("       aevotum local run <steps.txt> <new-log> <trusted-genesis-hex>");
    println!("       aevotum evidence export <log> <new-bundle> <trusted-genesis-hex>");
    println!(
        "       aevotum evidence verify <bundle> <trusted-genesis-hex> <count:height:execution-digest>"
    );
    println!(
        "       aevotum scan repository <directory> [--spec-version 1.6|1.7] [--include-vendored]"
    );
    println!("       aevotum scan cbom <inventory.json> [--spec-version 1.6|1.7]");
    println!("       aevotum scan manifest <manifest.json> <new-directory>");
    println!(
        "       aevotum scan evidence <manifest.json> <bundle> <genesis> <endpoint> <new-directory>"
    );
    println!("       aevotum scan diff <old-inventory.json> <new-inventory.json> <new-directory>");
    println!(
        "       aevotum vault keygen <chain> <genesis> <subject> <spend|recovery|agreement> <epoch> <participant> <suite> <new-keypack>"
    );
    println!(
        "       aevotum evidence report <bundle> <trusted-genesis-hex> <count:height:execution-digest>"
    );
    println!("       aevotum evidence history <bundle> [trusted-genesis-hex] [expected-endpoint]");
    println!("       aevotum evidence report-schema");
    println!("       aevotum vault backup|import <keypack> <new-keypack>");
    println!(
        "       aevotum vault prove <intent> <evidence> <genesis> <endpoint> <keypack> <new-pop>"
    );
    println!("       aevotum vault merge-pops <new-target-pops> <pop>...");
    println!("       aevotum vault public <keypack> <new-public-key>");
    println!(
        "       aevotum vault request <intent> <target-pops> <evidence> <genesis> <endpoint> <new-request>"
    );
    println!("       aevotum vault inspect <request> <genesis> <endpoint>");
    println!(
        "       aevotum vault sign <request> <genesis> <endpoint> <new-response> <keypack> [keypack]"
    );
    println!(
        "       aevotum vault assemble <request> <genesis> <endpoint> <new-witnesses> <response>..."
    );
    println!("Getting started: README.md");
}

fn read_bounded(path: &str, maximum: usize) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut input = Vec::new();
    std::fs::File::open(path)?
        .take(maximum as u64 + 1)
        .read_to_end(&mut input)?;
    if input.len() > maximum {
        return Err(aevotum_sdk::CryptoError::ResourceLimit.into());
    }
    Ok(input)
}

fn verify_primitive(
    suite: &str,
    key: &str,
    message: &str,
    context: &str,
    signature: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    use aevotum_sdk::core::{Suite, registry::ML_DSA_87};
    let (params, wire_id) = if suite == ML_DSA_87.name {
        (ML_DSA_87, None)
    } else {
        let id: u16 = suite
            .parse()
            .map_err(|_| aevotum_sdk::CryptoError::UnknownSuite)?;
        let suite =
            Suite::try_from(u64::from(id)).map_err(|_| aevotum_sdk::CryptoError::UnknownSuite)?;
        (suite.parameters(), Some(id))
    };
    let key = read_bounded(key, params.public_key_bytes)?;
    let message = read_bounded(message, aevotum_sdk::core::MAX_INTENT_BYTES)?;
    let context = read_bounded(context, 255)?;
    let signature = read_bounded(signature, params.signature_bytes)?;
    if let Some(id) = wire_id {
        aevotum_sdk::verify_signature(id, &key, &message, &context, &signature)?;
        println!(r#"{{"scope":"signature_primitive_only","suite_id":{id},"valid":true}}"#);
    } else {
        aevotum_sdk::cnsa2::verify_signature(&key, &message, &context, &signature)?;
        println!(r#"{{"scope":"signature_primitive_only","algorithm":"ML-DSA-87","valid":true}}"#);
    }
    Ok(())
}

fn inspect(path: &str) -> Result<(), Box<dyn std::error::Error>> {
    use aevotum_sdk::core::{MAX_INTENT_BYTES, decode_intent};
    let mut input = Vec::new();
    std::fs::File::open(path)?
        .take(MAX_INTENT_BYTES as u64 + 1)
        .read_to_end(&mut input)?;
    let message = decode_intent(&input)?;
    println!(
        "{{\"scope\":\"canonical_encoding_only\",\"intent_id\":\"{}\",\"canonical\":{}}}",
        message.id(),
        message.to_diagnostic_json()?
    );
    Ok(())
}

use std::io::Read;
use std::process::ExitCode;

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    match arguments.as_slice() {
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
                "Implemented: canonical encoding, domain-separated IDs and SDK feature boundaries."
            );
            println!("Next: signature providers and authorization state transitions.");
        }
        [command, action, path] if command == "intent" && action == "inspect" => {
            if let Err(error) = inspect(path) {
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
    println!("Aevotum CLI (research preview)");
    println!("Usage: aevotum [status | intent inspect <file.cbor> | --version | --help]");
    println!("Getting started: README.md");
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

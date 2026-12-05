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
            println!("Implemented: SDK feature boundaries, workspace metadata and CLI status.");
            println!("Next: canonical encoding, crypto providers, recovery state machine.");
        }
        _ => {
            eprintln!("Unsupported command. Use --help for available commands.");
            return ExitCode::from(2);
        }
    }
    ExitCode::SUCCESS
}

fn print_help() {
    println!("Aevotum CLI (scaffold)");
    println!("Usage: aevotum [status | --version | --help]");
    println!("Getting started: README.md");
}

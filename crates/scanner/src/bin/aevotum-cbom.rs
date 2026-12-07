use aevotum_scanner::cbom_cli;
use std::{env, io, process::ExitCode};
fn main() -> ExitCode {
    let args: Vec<_> = env::args().skip(1).collect();
    if args == ["--help"] {
        println!("Usage: aevotum-cbom {}", cbom_cli::USAGE);
        return ExitCode::SUCCESS;
    }
    if args == ["--version"] {
        println!("aevotum-cbom {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }
    match cbom_cli::write(&args, io::stdout().lock()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}

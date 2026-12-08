//! Child process for the Vault Desktop Windows shell.
#[cfg(any(target_os = "macos", target_os = "windows"))]
fn main() {
    if std::env::args_os().count() != 1
        || aevotum_vault_desktop::windows_service::run_stdio().is_err()
    {
        eprintln!("VAULT_BRIDGE_CLOSED");
        std::process::exit(2);
    }
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
fn main() {
    eprintln!("VAULT_BRIDGE_PLATFORM");
    std::process::exit(2);
}

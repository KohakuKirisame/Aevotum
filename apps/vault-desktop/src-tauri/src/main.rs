#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]
#[cfg(any(target_os = "macos", target_os = "windows"))]
fn main() {
    aevotum_vault_desktop::native::run();
}
#[cfg(not(any(target_os = "macos", target_os = "windows")))]
fn main() {
    eprintln!("Vault Desktop supports macOS and Windows.");
    std::process::exit(2);
}

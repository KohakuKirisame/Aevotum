#[cfg(target_os = "macos")]
fn main() {
    aevotum_vault_desktop::native::run();
}
#[cfg(not(target_os = "macos"))]
fn main() {
    #[cfg(target_os = "windows")]
    eprintln!("Use the Vault Desktop graphical installer on Windows.");
    #[cfg(not(target_os = "windows"))]
    eprintln!("Vault Desktop supports macOS and Windows.");
    std::process::exit(2);
}

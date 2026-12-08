//! Test-only process for the scripted desktop matrix. It uses the same framed
//! service as production, with a synthesized picker instead of native dialogs.
fn main() {
    if std::env::args_os().count() != 1
        || aevotum_vault_desktop::windows_service::probe::run().is_err()
    {
        eprintln!("WINDOWS_SERVICE_PROBE_FAILED");
        std::process::exit(2);
    }
}

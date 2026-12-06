//! PUBLIC SYNTHETIC CLI fixtures; all keys and trust anchors are test data.
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
    sync::atomic::{AtomicU64, Ordering},
};
static NEXT: AtomicU64 = AtomicU64::new(0);
const TRUSTED: &str = "23a499137752ee08769112a3bec5ebb5451079be32c5c24ce80ab9008ab3f10907d8db0714f270666bf8829f14a258a8";
struct Directory(PathBuf);
impl Directory {
    fn new() -> Self {
        let p = std::env::temp_dir().join(format!(
            "aevotum-evidence-cli-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&p).unwrap();
        Self(p)
    }
}
impl Drop for Directory {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}
fn cli(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_aevotum"))
        .args(args)
        .output()
        .unwrap()
}
fn path(p: &Path) -> &str {
    p.to_str().unwrap()
}
fn setup(dir: &Path) -> (PathBuf, PathBuf, String) {
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("../policy/tests/fixtures");
    let log = dir.join("genesis.local");
    let bundle = dir.join("genesis.evidence");
    let created = cli(&[
        "local",
        "create",
        path(&log),
        path(&fixtures.join("bootstrap.cbor")),
        path(&fixtures.join("genesis-witnesses.cbor")),
        TRUSTED,
    ]);
    assert!(created.status.success());
    let exported = cli(&["evidence", "export", path(&log), path(&bundle), TRUSTED]);
    assert!(
        exported.status.success(),
        "{}",
        String::from_utf8_lossy(&exported.stderr)
    );
    let output = String::from_utf8(exported.stdout).unwrap();
    let endpoint = output
        .split("\"endpoint\":\"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap()
        .to_string();
    (log, bundle, endpoint)
}
#[test]
fn new_process_verifies_only_with_explicit_anchor_and_endpoint() {
    let directory = Directory::new();
    let (_, bundle, endpoint) = setup(&directory.0);
    let verified = cli(&["evidence", "verify", path(&bundle), TRUSTED, &endpoint]);
    assert!(verified.status.success());
    let report = String::from_utf8_lossy(&verified.stdout);
    assert!(
        report.contains("\"as_of_height\":\"0\"")
            && report.contains("\"latest_state\":\"not_established\"")
    );
    let repeated = cli(&["evidence", "verify", path(&bundle), TRUSTED, &endpoint]);
    assert_eq!(verified.stdout, repeated.stdout);
    let missing = cli(&["evidence", "verify", path(&bundle), TRUSTED]);
    assert_eq!(missing.status.code(), Some(2));
    assert!(missing.stdout.is_empty());
    let wrong = cli(&[
        "evidence",
        "verify",
        path(&bundle),
        &"0".repeat(96),
        &endpoint,
    ]);
    assert_eq!(wrong.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&wrong.stdout).contains("TRUST_ANCHOR_MISMATCH"));
    let wrong = cli(&[
        "evidence",
        "verify",
        path(&bundle),
        TRUSTED,
        &endpoint.replacen("0:0:", "0:1:", 1),
    ]);
    assert_eq!(wrong.status.code(), Some(2));
    let report = String::from_utf8_lossy(&wrong.stdout);
    assert!(report.contains("ENDPOINT_MISMATCH") && report.contains("\"as_of_height\":null"));
}
#[test]
fn export_never_overwrites_and_truncated_bundles_return_a_failure_report() {
    let directory = Directory::new();
    let (log, bundle, endpoint) = setup(&directory.0);
    let before = fs::read(&bundle).unwrap();
    let repeated = cli(&["evidence", "export", path(&log), path(&bundle), TRUSTED]);
    assert_eq!(repeated.status.code(), Some(2));
    assert_eq!(fs::read(&bundle).unwrap(), before);
    fs::write(&bundle, &before[..before.len() - 1]).unwrap();
    let rejected = cli(&["evidence", "verify", path(&bundle), TRUSTED, &endpoint]);
    assert_eq!(rejected.status.code(), Some(2));
    let report = String::from_utf8_lossy(&rejected.stdout);
    assert!(report.contains("\"code\":\"MALFORMED\"") && report.contains("\"terminal\":null"));
}

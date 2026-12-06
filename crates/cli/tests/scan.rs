//! PUBLIC SYNTHETIC scanner declarations and non-secret canaries.
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
    sync::atomic::{AtomicU64, Ordering},
};
static NEXT: AtomicU64 = AtomicU64::new(0);
struct Directory(PathBuf);
impl Directory {
    fn new() -> Self {
        let p = std::env::temp_dir().join(format!(
            "aevotum-scan-cli-{}-{}",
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
fn path(p: &Path) -> &str {
    p.to_str().unwrap()
}
fn cli(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_aevotum"))
        .args(args)
        .output()
        .unwrap()
}
const MANIFEST: &str = r#"{"schema":"aevotum-scan-manifest-v1","source_id":"public-synthetic","observed_height":"31","subjects":[{"id":"subject-a"}]}"#;
#[test]
fn new_processes_write_identical_inventory_and_separate_display_metadata() {
    let d = Directory::new();
    let input = d.0.join("manifest.json");
    fs::write(&input, MANIFEST).unwrap();
    let a = d.0.join("a");
    let b = d.0.join("b");
    for out in [&a, &b] {
        let result = cli(&["scan", "manifest", path(&input), path(out)]);
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
    }
    let inventory = fs::read(a.join("inventory.json")).unwrap();
    assert_eq!(inventory, fs::read(b.join("inventory.json")).unwrap());
    assert_eq!(
        fs::read(a.join("report.md")).unwrap(),
        fs::read(b.join("report.md")).unwrap()
    );
    let text = String::from_utf8(inventory.clone()).unwrap();
    assert!(text.contains("\"observed_height\":\"31\""));
    assert!(!text.contains("generated_at"));
    assert!(
        fs::read_to_string(a.join("metadata.json"))
            .unwrap()
            .contains("generated_at_unix")
    );
    let repeated = cli(&["scan", "manifest", path(&input), path(&a)]);
    assert_eq!(repeated.status.code(), Some(2));
    assert_eq!(fs::read(a.join("inventory.json")).unwrap(), inventory);
    let diff = d.0.join("diff");
    assert!(
        cli(&[
            "scan",
            "diff",
            path(&a.join("inventory.json")),
            path(&b.join("inventory.json")),
            path(&diff)
        ])
        .status
        .success()
    );
    assert!(
        fs::read_to_string(diff.join("diff.json"))
            .unwrap()
            .contains("\"changed\":[]")
    );
}
#[test]
fn secrets_and_io_errors_never_echo_values_or_create_reports() {
    let d = Directory::new();
    let canary = "SYNTHETIC_DO_NOT_ECHO_2764";
    let input = d.0.join("manifest.json");
    let out = d.0.join("out");
    fs::write(&input, format!("{{\"private_key\":\"{canary}")).unwrap();
    for args in [
        vec!["scan", "manifest", path(&input), path(&out)],
        vec![
            "scan",
            "evidence",
            path(&input),
            canary,
            canary,
            canary,
            path(&out),
        ],
    ] {
        let result = cli(&args);
        assert_eq!(result.status.code(), Some(2));
        let error = String::from_utf8_lossy(&result.stderr);
        assert!(error.contains("SECRET_FIELD"));
        assert!(!error.contains(canary));
        assert!(!error.contains("private_key"));
        assert!(result.stdout.is_empty());
        assert!(!out.exists());
    }
    let missing = d.0.join(canary);
    let result = cli(&["scan", "manifest", path(&missing), path(&out)]);
    assert_eq!(result.status.code(), Some(2));
    assert!(!String::from_utf8_lossy(&result.stderr).contains(canary));
    assert!(!out.exists());
}
#[test]
fn report_tampering_is_rejected_without_writing_a_diff() {
    let d = Directory::new();
    let input = d.0.join("manifest.json");
    fs::write(&input, MANIFEST).unwrap();
    let out = d.0.join("out");
    assert!(
        cli(&["scan", "manifest", path(&input), path(&out)])
            .status
            .success()
    );
    let good = out.join("inventory.json");
    let bad = d.0.join("bad.json");
    let text = fs::read_to_string(&good)
        .unwrap()
        .replacen("RECOVERY_UNKNOWN", "FORGED_REASON", 1);
    fs::write(&bad, text).unwrap();
    let resultdir = d.0.join("diff");
    let result = cli(&["scan", "diff", path(&good), path(&bad), path(&resultdir)]);
    assert_eq!(result.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&result.stderr).contains("REPORT_MISMATCH"));
    assert!(!resultdir.exists());
}

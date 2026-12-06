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
        let path = std::env::temp_dir().join(format!(
            "aevotum-local-cli-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}
impl Drop for Directory {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}
fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../policy/tests/fixtures")
        .join(name)
}
fn cli(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_aevotum"))
        .args(args)
        .output()
        .unwrap()
}
fn path(path: &Path) -> &str {
    path.to_str().unwrap()
}

#[test]
fn separate_processes_record_rejections_and_replay_with_an_explicit_anchor() {
    let directory = Directory::new();
    let log = directory.0.join("ledger.local");
    let created = cli(&[
        "local",
        "create",
        path(&log),
        path(&fixture("bootstrap.cbor")),
        path(&fixture("genesis-witnesses.cbor")),
        TRUSTED,
    ]);
    assert!(
        created.status.success(),
        "{}",
        String::from_utf8_lossy(&created.stderr)
    );
    let before = fs::read(&log).unwrap();
    assert!(
        !cli(&[
            "local",
            "create",
            path(&log),
            path(&fixture("bootstrap.cbor")),
            path(&fixture("genesis-witnesses.cbor")),
            TRUSTED
        ])
        .status
        .success()
    );
    assert_eq!(fs::read(&log).unwrap(), before);
    assert!(
        cli(&["local", "advance", path(&log), "1", TRUSTED])
            .status
            .success()
    );
    let accepted = cli(&[
        "local",
        "submit",
        path(&log),
        path(&fixture("create.cbor")),
        path(&fixture("create-witnesses.cbor")),
        TRUSTED,
    ]);
    assert!(accepted.status.success());
    let rejected = cli(&[
        "local",
        "submit",
        path(&log),
        path(&fixture("create.cbor")),
        path(&fixture("create-witnesses.cbor")),
        TRUSTED,
    ]);
    assert_eq!(rejected.status.code(), Some(3));
    let output = String::from_utf8_lossy(&rejected.stdout);
    assert!(
        output.contains("SUBJECT_EXISTS")
            && output.contains("\"operations\":\"2\"")
            && output.contains("\"signature_slots\":\"14\"")
    );
    let before_replay = fs::read(&log).unwrap();
    let replayed = Command::new(env!("CARGO_BIN_EXE_aevotum"))
        .args(["local", "replay", path(&log), TRUSTED])
        .env("TZ", "Pacific/Honolulu")
        .output()
        .unwrap();
    assert!(replayed.status.success());
    assert_eq!(rejected.stdout, replayed.stdout);
    assert_eq!(before_replay, fs::read(&log).unwrap());
    let wrong = cli(&["local", "show", path(&log), &"0".repeat(96)]);
    assert_eq!(wrong.status.code(), Some(2));
    assert!(wrong.stdout.is_empty());
    assert_eq!(before_replay, fs::read(&log).unwrap());
    let invalid_height = cli(&["local", "advance", path(&log), "1", TRUSTED]);
    assert_eq!(invalid_height.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&invalid_height.stdout).contains("\"operations\":\"2\""));
}

#[test]
fn transport_overflow_is_recorded_as_a_bounded_failure() {
    let directory = Directory::new();
    let log = directory.0.join("ledger.local");
    assert!(
        cli(&[
            "local",
            "create",
            path(&log),
            path(&fixture("bootstrap.cbor")),
            path(&fixture("genesis-witnesses.cbor")),
            TRUSTED
        ])
        .status
        .success()
    );
    let oversized = directory.0.join("oversized.cbor");
    fs::write(&oversized, vec![0; 300_000]).unwrap();
    // The intent overflow is decisive; the witness file is not opened.
    let attempt = cli(&[
        "local",
        "submit",
        path(&log),
        path(&oversized),
        path(&directory.0.join("absent-witness")),
        TRUSTED,
    ]);
    assert_eq!(attempt.status.code(), Some(3));
    let output = String::from_utf8_lossy(&attempt.stdout);
    assert!(
        output.contains("RESOURCE_LIMIT")
            && output.contains("\"observed_bytes\":\"131073\"")
            && output.contains("\"signature_slots\":\"48\"")
    );
    assert_eq!(
        cli(&["local", "replay", path(&log), TRUSTED]).stdout,
        attempt.stdout
    );
    let before = fs::read(&log).unwrap();
    fs::write(log.with_file_name("ledger.local.lock"), b"test lock").unwrap();
    let blocked = cli(&["local", "advance", path(&log), "2", TRUSTED]);
    assert_eq!(blocked.status.code(), Some(2));
    assert_eq!(fs::read(&log).unwrap(), before);
}

#[test]
fn a_tampered_file_never_returns_a_replayed_state() {
    let directory = Directory::new();
    let log = directory.0.join("ledger.local");
    assert!(
        cli(&[
            "local",
            "create",
            path(&log),
            path(&fixture("bootstrap.cbor")),
            path(&fixture("genesis-witnesses.cbor")),
            TRUSTED
        ])
        .status
        .success()
    );
    let mut bytes = fs::read(&log).unwrap();
    *bytes.last_mut().unwrap() ^= 1;
    fs::write(&log, &bytes).unwrap();
    let result = cli(&["local", "replay", path(&log), TRUSTED]);
    assert_eq!(result.status.code(), Some(2));
    assert!(result.stdout.is_empty());
    assert_eq!(fs::read(&log).unwrap(), bytes);
}

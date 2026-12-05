use std::io::Write;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use aevotum_sdk::core::*;

static NEXT_FILE: AtomicU64 = AtomicU64::new(0);

struct InputFile(PathBuf);

impl InputFile {
    fn new(bytes: &[u8]) -> Self {
        let path = std::env::temp_dir().join(format!(
            "aevotum-inspect-{}-{}.cbor",
            std::process::id(),
            NEXT_FILE.fetch_add(1, Ordering::Relaxed)
        ));
        let mut file = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&path)
            .unwrap();
        file.write_all(bytes).unwrap();
        Self(path)
    }
    fn inspect(&self) -> std::process::Output {
        Command::new(env!("CARGO_BIN_EXE_aevotum"))
            .args(["intent", "inspect"])
            .arg(&self.0)
            .output()
            .unwrap()
    }
}

impl Drop for InputFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

#[test]
fn inspection_reports_format_scope_and_canonical_identifier() {
    let subject = SubjectId::from_bytes([1; 48]);
    let intent = Intent {
        protocol_version: 1,
        purpose: Purpose::RecoveryComplete,
        context: ChainContext {
            chain_id: [2; 32],
            genesis_digest: Digest::from_bytes([3; 48]),
            registry_version: 1,
            registry_digest: registry_digest().unwrap(),
        },
        authorization_refs: vec![],
        valid_from_height: 20,
        expires_at_height: u64::MAX,
        fee_payer: Some(subject),
        exact_fee: 3,
        payload: Payload::RecoveryComplete(RecoveryComplete {
            subject_id: subject,
            begin_intent_id: IntentId::from_bytes([4; 48]),
            old_auth_epoch: 0,
            consumed_recovery_seq: 0,
            target_digest: Digest::from_bytes([5; 48]),
        }),
    };
    let message = encode_intent(&intent).unwrap();
    let result = InputFile::new(message.as_bytes()).inspect();
    assert!(result.status.success());
    assert!(result.stderr.is_empty());
    let output = String::from_utf8(result.stdout).unwrap();
    assert!(output.contains("\"scope\":\"canonical_encoding_only\""));
    assert!(output.contains(&message.id().to_string()));
    assert!(output.contains(&message.to_diagnostic_json().unwrap()));
}

#[test]
fn file_boundary_rejects_malformed_and_oversized_input() {
    for (bytes, error) in [
        (vec![0], "MALFORMED_ENCODING"),
        (vec![0; MAX_INTENT_BYTES + 1], "RESOURCE_LIMIT"),
    ] {
        let result = InputFile::new(&bytes).inspect();
        assert_eq!(result.status.code(), Some(2));
        assert!(result.stdout.is_empty());
        assert_eq!(String::from_utf8(result.stderr).unwrap().trim(), error);
    }
}

#[test]
fn primitive_bridge_rejects_unknown_suite_before_opening_files() {
    let result = Command::new(env!("CARGO_BIN_EXE_aevotum"))
        .args([
            "crypto",
            "verify",
            "3",
            "missing-key",
            "missing-message",
            "missing-context",
            "missing-signature",
        ])
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(2));
    assert!(result.stdout.is_empty());
    assert_eq!(
        String::from_utf8(result.stderr).unwrap().trim(),
        "UNKNOWN_SUITE"
    );
}

#[test]
fn primitive_bridge_bounds_public_key_files_before_other_inputs() {
    let oversized = InputFile::new(&vec![0; 1953]);
    let result = Command::new(env!("CARGO_BIN_EXE_aevotum"))
        .args(["crypto", "verify", "1"])
        .arg(&oversized.0)
        .args(["missing-message", "missing-context", "missing-signature"])
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(2));
    assert!(result.stdout.is_empty());
    assert_eq!(
        String::from_utf8(result.stderr).unwrap().trim(),
        "RESOURCE_LIMIT"
    );
}

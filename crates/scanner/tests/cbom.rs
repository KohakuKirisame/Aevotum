use aevotum_scanner::{
    self as scanner,
    cbom::{self, SpecVersion},
    repository::{self, Options},
};
use serde_json::{Value, json};
use std::fs;
use tempfile::tempdir;
fn parse(raw: &[u8]) -> Value {
    serde_json::from_slice(raw).unwrap()
}
fn component<'a>(bom: &'a Value, name: &str, version: Option<&str>) -> &'a Value {
    bom["components"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == name && c["version"].as_str() == version)
        .unwrap()
}
fn depends(bom: &Value, from: &Value, to: &Value) -> bool {
    bom["dependencies"].as_array().unwrap().iter().any(|d| {
        d["ref"] == from["bom-ref"] && d["dependsOn"].as_array().unwrap().contains(&to["bom-ref"])
    })
}
#[test]
fn repository_sources_transitive_locks_and_reproducibility() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    let mut source = "// text padding\n".repeat(18000);
    source.push_str("let a = MlDsa87; let b = ML_KEM_1024; let c = NotMlDsa87Extra;\n");
    fs::write(root.join("wallet.rs"), source).unwrap();
    let mut cargo = "version = 4\n".to_string();
    for i in 0..75 {
        cargo.push_str(&format!(
            "[[package]]\nname='app{i}'\nversion='1.0.0'\ndependencies=['ml-kem']\n"
        ));
    }
    cargo.push_str("[[package]]\nname='ml-kem'\nversion='0.3.4'\nsource='registry+https://PRIVATE_SOURCE_TOKEN@example.invalid'\n");
    fs::write(root.join("Cargo.lock"), cargo).unwrap();
    let lock = json!({"name":"test","lockfileVersion":3,"packages":{
        "":{"dependencies":{"a":"*"}},"node_modules/a":{"version":"1.0.0","dependencies":{"js-sha256":"*"}},
        "node_modules/js-sha256":{"version":"1.0.0"},"node_modules/a/node_modules/js-sha256":{"version":"2.0.0"}
    }});
    fs::write(root.join("package-lock.json"), lock.to_string()).unwrap();
    let raw = repository::scan(root, Options::default()).unwrap();
    assert_eq!(raw, repository::scan(root, Options::default()).unwrap());
    assert!(
        !std::str::from_utf8(&raw)
            .unwrap()
            .contains("PRIVATE_SOURCE_TOKEN")
    );
    let b = parse(&raw);
    assert_eq!(b["specVersion"], "1.6");
    let sig = component(&b, "ML-DSA-87", None);
    assert_eq!(sig["evidence"]["occurrences"][0]["line"], 18001);
    assert_eq!(
        sig["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"],
        5
    );
    assert!(
        sig["cryptoProperties"]["algorithmProperties"]
            .get("algorithmFamily")
            .is_none()
    );
    assert!(depends(
        &b,
        component(&b, "app70", Some("1.0.0")),
        component(&b, "ml-kem", Some("0.3.4"))
    ));
    assert!(depends(
        &b,
        component(&b, "ml-kem", Some("0.3.4")),
        component(&b, "ML-KEM", None)
    ));
    assert!(!depends(
        &b,
        component(&b, "ml-kem", Some("0.3.4")),
        component(&b, "ML-KEM-1024", None)
    ));
    assert!(depends(
        &b,
        component(&b, "a", Some("1.0.0")),
        component(&b, "js-sha256", Some("2.0.0"))
    ));
    assert!(!depends(
        &b,
        component(&b, "a", Some("1.0.0")),
        component(&b, "js-sha256", Some("1.0.0"))
    ));
    let b = parse(
        &repository::scan(
            root,
            Options {
                spec_version: SpecVersion::V1_7,
                ..Default::default()
            },
        )
        .unwrap(),
    );
    assert_eq!(
        component(&b, "ML-KEM-1024", None)["cryptoProperties"]["algorithmProperties"]["algorithmFamily"],
        "ML-KEM"
    );
}
#[test]
fn explicit_scope_and_failures() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    fs::create_dir(root.join("vendor")).unwrap();
    fs::write(root.join("vendor/signer.c"), "Ed25519").unwrap();
    fs::write(
        root.join("unrelated.py"),
        "run_an_untrusted_program_if_executed(); NotMlDsa87Extra;",
    )
    .unwrap();
    assert!(
        parse(&repository::scan(root, Options::default()).unwrap())["components"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    let b = parse(
        &repository::scan(
            root,
            Options {
                include_vendored: true,
                ..Default::default()
            },
        )
        .unwrap(),
    );
    assert_eq!(
        component(&b, "Ed25519", None)["evidence"]["occurrences"][0]["location"],
        "vendor/signer.c"
    );
    fs::write(root.join("package-lock.json"), "{").unwrap();
    assert_eq!(
        repository::scan(root, Options::default())
            .unwrap_err()
            .code(),
        "INVALID_LOCKFILE"
    );
    fs::write(
        root.join("package-lock.json"),
        r#"{"lockfileVersion":3,"packages":{"node_modules/a":{},"node_modules/a":{}}}"#,
    )
    .unwrap();
    assert_eq!(
        repository::scan(root, Options::default())
            .unwrap_err()
            .code(),
        "DUPLICATE_FIELD"
    );
    fs::remove_file(root.join("package-lock.json")).unwrap();
    fs::File::create(root.join("big.rs"))
        .unwrap()
        .set_len(16 * 1024 * 1024 + 1)
        .unwrap();
    assert_eq!(
        repository::scan(root, Options::default())
            .unwrap_err()
            .code(),
        "SCAN_LIMIT"
    );
    assert!("1.5".parse::<SpecVersion>().is_err());
}
#[cfg(unix)]
#[test]
fn outside_symlinks_are_never_inventory_evidence() {
    use std::os::unix::fs::symlink;
    let dir = tempdir().unwrap();
    let outside = tempdir().unwrap();
    fs::write(outside.path().join("key.rs"), "ML-DSA-87").unwrap();
    symlink(outside.path(), dir.path().join("external")).unwrap();
    symlink(outside.path().join("key.rs"), dir.path().join("alias.rs")).unwrap();
    assert!(
        parse(&repository::scan(dir.path(), Options::default()).unwrap())["components"]
            .as_array()
            .unwrap()
            .is_empty()
    );
}
#[test]
fn inventory_export_validates_digest_and_preserves_provenance() {
    let inv = scanner::scan_manifest(include_bytes!("fixtures/before.json")).unwrap();
    let bom = parse(&inv.to_cbom(SpecVersion::V1_6).unwrap());
    assert_eq!(
        component(&bom, "ML-DSA-65", None)["cryptoProperties"]["oid"],
        "2.16.840.1.101.3.4.3.18"
    );
    let data = inv.to_json();
    let imported = parse(&cbom::from_inventory(data.as_bytes(), SpecVersion::V1_7).unwrap());
    assert_eq!(
        imported["metadata"]["properties"][0]["value"],
        "imported-inventory"
    );
    let mut tampered = parse(data.as_bytes());
    tampered["inventory_digest"] = Value::from("00".repeat(48));
    assert!(cbom::from_inventory(tampered.to_string().as_bytes(), SpecVersion::V1_6).is_err());
}

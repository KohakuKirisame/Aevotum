//! PUBLIC SYNTHETIC identifiers and secret canaries. No real secrets are used.
use aevotum_scanner::{self as scanner, scan_manifest};
use serde_json::{Value, json};
fn id(n: u8) -> String {
    format!("{n:02x}").repeat(48)
}
fn policy(patterns: &[&[u16]], threshold: usize, start: u8) -> Value {
    let mut counter = start;
    json!({"knowledge":"known","threshold":threshold,"members":patterns.iter().enumerate().map(|(i,keys)|json!({"id":format!("member-{i}"),"all_of":keys.iter().map(|suite|{let v=json!({"id":id(counter),"suite":suite});counter+=1;v}).collect::<Vec<_>>()})).collect::<Vec<_>>()})
}
fn manifest() -> Value {
    json!({"schema":"aevotum-scan-manifest-v1","source_id":"public-synthetic","observed_height":"31","capabilities":{"knowledge":"known","environment_id":"local-runtime","suites":[1,2]},"subjects":[{"id":"subject-a","payment":policy(&[&[1]],1,1)}]})
}
fn scan(v: &Value) -> Value {
    serde_json::from_str(
        &scan_manifest(&serde_json::to_vec(v).unwrap())
            .unwrap()
            .to_json(),
    )
    .unwrap()
}
fn finding<'a>(v: &'a Value, rule: &str, purpose: &str) -> &'a Value {
    v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["rule_id"] == rule && f["purpose"] == purpose)
        .unwrap()
}
fn groups(key: u8, device: &str, backup: &str, seed: &str) -> Value {
    json!({"key_id":id(key),"device":device,"backup":backup,"seed_group":seed})
}
#[test]
fn missing_recovery_observation_is_not_an_absent_configuration() {
    let mut m = manifest();
    let unknown = scan(&m);
    assert_eq!(
        finding(&unknown, "RECOVERY-MISSING", "recovery")["observation"],
        "unknown"
    );
    m["subjects"][0]["recovery"] = json!({"knowledge":"absent"});
    let absent = scan(&m);
    assert_eq!(
        finding(&absent, "RECOVERY-MISSING", "recovery")["observation"],
        "observed"
    );
    m["subjects"][0]["recovery"] = policy(&[&[1, 2], &[1, 2], &[1, 2]], 2, 10);
    let configured = scan(&m);
    assert_eq!(
        finding(&configured, "RECOVERY-MISSING", "recovery")["observation"],
        "not_observed_in_scope"
    );
}
#[test]
fn single_family_checks_threshold_subsets_and_member_and() {
    for (patterns, threshold, expected) in [
        (vec![vec![1], vec![2]], 1, "observed"),
        (vec![vec![1], vec![2]], 2, "not_observed_in_scope"),
        (vec![vec![1, 2]], 1, "not_observed_in_scope"),
        (vec![vec![1], vec![1], vec![1, 2]], 2, "observed"),
        (vec![vec![99]], 1, "unknown"),
        (vec![vec![1, 99]], 1, "unknown"),
        (vec![vec![1], vec![99]], 1, "observed"),
        (vec![vec![1, 2], vec![99]], 2, "not_observed_in_scope"),
    ] {
        let mut m = manifest();
        let slices = patterns.iter().map(Vec::as_slice).collect::<Vec<_>>();
        m["subjects"][0]["payment"] = policy(&slices, threshold, 1);
        assert_eq!(
            finding(&scan(&m), "SINGLE-FAMILY", "payment")["observation"],
            expected,
            "{patterns:?} / {threshold}"
        );
    }
}
#[test]
fn different_algorithms_with_a_registered_shared_backup_are_colocated() {
    let mut m = manifest();
    m["subjects"][0]["recovery"] = policy(&[&[2]], 1, 10);
    m["subjects"][0]["custody"] = json!([
        groups(1, "device-a", "backup-shared", "seed-a"),
        groups(10, "device-b", "backup-shared", "seed-b")
    ]);
    assert_eq!(
        finding(&scan(&m), "RECOVERY-COLOCATED", "cross_role")["observation"],
        "observed"
    );
    m["subjects"][0]["custody"][1]["backup"] = "backup-b".into();
    assert_eq!(
        finding(&scan(&m), "RECOVERY-COLOCATED", "cross_role")["observation"],
        "not_observed_in_scope"
    );
    m["subjects"][0]["custody"][1]["backup"] = Value::Null;
    assert_eq!(
        finding(&scan(&m), "RECOVERY-COLOCATED", "cross_role")["observation"],
        "unknown"
    );
    m["subjects"][0]["custody"][1]["device"] = "device-a".into();
    assert_eq!(
        finding(&scan(&m), "RECOVERY-COLOCATED", "cross_role")["observation"],
        "observed"
    );
}
#[test]
fn capability_absence_and_unknown_are_distinct_and_never_relax_and() {
    let mut m = manifest();
    m["subjects"][0]["payment"] = policy(&[&[1, 2]], 1, 1);
    m["capabilities"]["suites"] = json!([1]);
    let r = scan(&m);
    assert_eq!(
        finding(&r, "SUITE-UNAVAILABLE", "payment")["observation"],
        "observed"
    );
    assert_eq!(
        finding(&r, "SUITE-UNAVAILABLE", "payment")["details"]["suites"],
        json!([2])
    );
    assert_eq!(
        r["subjects"][0]["payment"]["members"][0]["all_of"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    m["capabilities"] = json!({"knowledge":"unknown"});
    assert_eq!(
        finding(&scan(&m), "SUITE-UNAVAILABLE", "payment")["observation"],
        "unknown"
    );
}
#[test]
fn secret_keys_stop_before_values_and_errors_never_echo_them() {
    const CANARY: &str = "SYNTHETIC_CANARY_NEVER_ECHO_763";
    for key in [
        "private_key",
        "Private-Key",
        "secret_key",
        "mnemonic",
        "seed",
        "password",
        "passphrase",
        "xprv",
        "tprv",
        "extended private key",
        "sk",
    ] {
        let raw = format!("{{\"{key}\":\"{CANARY}");
        let e = scan_manifest(raw.as_bytes()).unwrap_err();
        assert_eq!(e.code(), "SECRET_FIELD");
        for output in [e.to_string(), e.to_json(), format!("{e:?}")] {
            assert!(!output.contains(CANARY));
            assert!(!output.contains(key));
            assert!(output.contains("line:"));
        }
    }
    let raw = br#"{"subjects":[{"pri\u0076ate_key":"SYNTHETIC_CANARY_NEVER_ECHO_763"}]}"#;
    assert_eq!(scan_manifest(raw).unwrap_err().code(), "SECRET_FIELD");
    let raw = format!("{{\"{CANARY}\":1}}");
    assert!(
        !scan_manifest(raw.as_bytes())
            .unwrap_err()
            .to_json()
            .contains(CANARY)
    );
}
#[test]
fn parser_limits_duplicate_keys_and_invalid_values_are_rejected() {
    for (bytes, code) in [
        (
            br#"{"source_id":"a","source_id":"b"}"#.to_vec(),
            "DUPLICATE_FIELD",
        ),
        (b"1.5".to_vec(), "JSON_NUMBER"),
        (b"-1".to_vec(), "JSON_NUMBER"),
        (vec![0xff], "JSON_INVALID"),
        (vec![0; scanner::MAX_MANIFEST_BYTES + 1], "INPUT_LIMIT"),
        (
            format!("{}0{}", "[".repeat(17), "]".repeat(17)).into_bytes(),
            "JSON_LIMIT",
        ),
        (
            format!("\"{}\"", "a".repeat(513)).into_bytes(),
            "JSON_LIMIT",
        ),
        (
            format!("[{}]", vec!["0"; 257].join(",")).into_bytes(),
            "JSON_LIMIT",
        ),
        (
            format!(
                "[{}]",
                vec![format!("[{}]", vec!["0"; 200].join(",")); 100].join(",")
            )
            .into_bytes(),
            "JSON_LIMIT",
        ),
    ] {
        assert_eq!(scan_manifest(&bytes).unwrap_err().code(), code);
    }
    let mut bytes = serde_json::to_vec(&manifest()).unwrap();
    bytes.extend(b" true");
    assert_eq!(scan_manifest(&bytes).unwrap_err().code(), "JSON_INVALID");
}
#[test]
fn schema_rejects_ambiguous_or_dangling_observations() {
    let mut m = manifest();
    m["subjects"][0]["payment"]["threshold"] = 0.into();
    assert_eq!(
        scan_manifest(&serde_json::to_vec(&m).unwrap())
            .unwrap_err()
            .code(),
        "THRESHOLD"
    );
    let mut m = manifest();
    m["verified"] = true.into();
    assert_eq!(
        scan_manifest(&serde_json::to_vec(&m).unwrap())
            .unwrap_err()
            .code(),
        "UNKNOWN_FIELD"
    );
    let mut m = manifest();
    m["subjects"][0]["recovery"] = json!({"knowledge":"absent"});
    m["subjects"][0]["custody"] = json!([groups(99, "d", "b", "s")]);
    assert_eq!(
        scan_manifest(&serde_json::to_vec(&m).unwrap())
            .unwrap_err()
            .code(),
        "UNKNOWN_KEY"
    );
    let mut m = manifest();
    m["observed_height"] = "18446744073709551616".into();
    assert_eq!(
        scan_manifest(&serde_json::to_vec(&m).unwrap())
            .unwrap_err()
            .code(),
        "HEIGHT"
    );
}
#[test]
fn reports_are_repeatable_and_time_is_not_part_of_the_inventory() {
    let raw = serde_json::to_vec(&manifest()).unwrap();
    let a = scan_manifest(&raw).unwrap();
    let b = scan_manifest(&raw).unwrap();
    assert_eq!(a.to_json(), b.to_json());
    assert_eq!(a.digest(), b.digest());
    assert_eq!(a.report_markdown(), b.report_markdown());
    let v: Value = serde_json::from_str(&a.to_json()).unwrap();
    assert_eq!(v["observed_height"], "31");
    assert_eq!(v["source"]["kind"], "declared_manifest");
    assert!(v.get("generated_at").is_none());
    assert_eq!(v["coverage"]["latest_state"], "not_established");
}
#[test]
fn diff_tracks_unknown_to_absent_without_calling_scope_removal_a_fix() {
    let m = manifest();
    let before = scan_manifest(&serde_json::to_vec(&m).unwrap()).unwrap();
    let mut n = m.clone();
    n["subjects"][0]["recovery"] = json!({"knowledge":"absent"});
    n["observed_height"] = "32".into();
    let after = scan_manifest(&serde_json::to_vec(&n).unwrap()).unwrap();
    let d = scanner::diff(before.to_json().as_bytes(), after.to_json().as_bytes()).unwrap();
    let v: Value = serde_json::from_str(&d.to_json()).unwrap();
    assert_eq!(v["before"]["observed_height"], "31");
    assert_eq!(v["after"]["observed_height"], "32");
    assert!(!v["changed"].as_array().unwrap().is_empty());
    assert_eq!(v["source_validation"], "source_claims_not_reverified");
    n["subjects"] = json!([]);
    let removed = scan_manifest(&serde_json::to_vec(&n).unwrap()).unwrap();
    let d = scanner::diff(before.to_json().as_bytes(), removed.to_json().as_bytes()).unwrap();
    let v: Value = serde_json::from_str(&d.to_json()).unwrap();
    assert_eq!(v["removed"].as_array().unwrap().len(), 6);
    assert!(d.report_markdown().contains("Removed from scope"));
}
#[test]
fn diff_recomputes_findings_even_if_an_attacker_updates_the_checksum() {
    use sha3::{Digest, Sha3_384};
    let good = scan(&manifest());
    let raw = serde_json::to_vec(&good).unwrap();
    let mut bad = good.clone();
    bad["findings"][0]["observation"] = "observed".into();
    bad["findings"][0]["reason_code"] = "FORGED".into();
    bad.as_object_mut().unwrap().remove("inventory_digest");
    let mut h = Sha3_384::new();
    h.update(b"AEVOTUM/INVENTORY/v1\0");
    h.update(serde_json::to_vec(&bad).unwrap());
    bad["inventory_digest"] = h
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>()
        .into();
    assert_eq!(
        scanner::diff(&raw, &serde_json::to_vec(&bad).unwrap())
            .unwrap_err()
            .code(),
        "REPORT_MISMATCH"
    );
}
#[test]
fn source_or_height_change_alone_is_reported_as_context_change() {
    let m = manifest();
    let a = scan(&m);
    let mut n = m.clone();
    n["observed_height"] = "32".into();
    let b = scan(&n);
    let d = scanner::diff(
        &serde_json::to_vec(&a).unwrap(),
        &serde_json::to_vec(&b).unwrap(),
    )
    .unwrap();
    let v: Value = serde_json::from_str(&d.to_json()).unwrap();
    assert_eq!(v["context_changed"], true);
    assert_eq!(v["changed"], json!([]));
}
#[test]
fn maximum_subject_scope_is_bounded_and_round_trips_through_diff() {
    let mut m = manifest();
    m["subjects"] = json!(
        (0..64)
            .map(|i| json!({"id":format!("subject-{i:02}")}))
            .collect::<Vec<_>>()
    );
    let inventory = scan_manifest(&serde_json::to_vec(&m).unwrap()).unwrap();
    let d = scanner::diff(
        inventory.to_json().as_bytes(),
        inventory.to_json().as_bytes(),
    )
    .unwrap();
    let v: Value = serde_json::from_str(&d.to_json()).unwrap();
    assert_eq!(v["context_changed"], false);
    assert_eq!(v["changed"], json!([]));
    m["subjects"]
        .as_array_mut()
        .unwrap()
        .push(json!({"id":"excess"}));
    assert_eq!(
        scan_manifest(&serde_json::to_vec(&m).unwrap())
            .unwrap_err()
            .code(),
        "OBJECT_LIMIT"
    );
}
#[test]
fn authenticated_state_requires_real_evidence_and_preserves_metadata_provenance() {
    use aevotum_sdk::{
        core::*,
        evidence,
        policy::{self, execution::ExecutionState, local_log},
    };
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../policy/tests/fixtures");
    let load = |name| std::fs::read(root.join(name)).unwrap();
    let carrier = decode_intent(&load("bootstrap.cbor")).unwrap();
    let Payload::Create(create) = &carrier.intent().payload else {
        panic!()
    };
    let config = GenesisConfig {
        chain_id: carrier.intent().context.chain_id,
        bootstrap: *create.clone(),
    };
    let trusted=scanner::parse_genesis("23a499137752ee08769112a3bec5ebb5451079be32c5c24ce80ab9008ab3f10907d8db0714f270666bf8829f14a258a8").unwrap();
    let proofs = load("genesis-witnesses.cbor");
    let genesis = policy::verify_genesis(
        &config,
        trusted,
        &decode_witnesses(&proofs).unwrap(),
        MAX_WITNESSES,
    )
    .unwrap();
    let state =
        ExecutionState::from_genesis(&genesis, &policy::Registry::n0_v1().unwrap()).unwrap();
    let log = local_log::encode(
        &encode_genesis(&config).unwrap(),
        &proofs,
        &[],
        state.summary().unwrap(),
    )
    .unwrap();
    let bundle = evidence::export(&log, trusted).unwrap();
    let context = evidence::VerificationContext {
        trusted_genesis: trusted,
        expected_endpoint: bundle.endpoint(),
    };
    let mut m = manifest();
    m["subjects"] = json!([]);
    m["observed_height"] = "0".into();
    let bytes = serde_json::to_vec(&m).unwrap();
    let result = scanner::scan_evidence(&bytes, bundle.bytes(), context).unwrap();
    let v: Value = serde_json::from_str(&result.to_json()).unwrap();
    assert_eq!(v["source"]["kind"], "verified_local_replay");
    assert_eq!(v["subjects"].as_array().unwrap().len(), 1);
    assert_eq!(
        v["findings"][0]["source_scope"]["custody"],
        "declared_manifest"
    );
    m["observed_height"] = "1".into();
    assert_eq!(
        scanner::scan_evidence(&serde_json::to_vec(&m).unwrap(), bundle.bytes(), context)
            .unwrap_err()
            .code(),
        "OBSERVATION_HEIGHT_MISMATCH"
    );
    assert_eq!(
        scanner::scan_evidence(&bytes, b"invalid", context)
            .unwrap_err()
            .code(),
        "EVIDENCE_REJECTED"
    );
    assert_eq!(
        scanner::scan_evidence(
            br#"{"private_key":"SYNTHETIC_CANARY"}"#,
            b"invalid",
            context
        )
        .unwrap_err()
        .code(),
        "SECRET_FIELD"
    );
    assert_eq!(
        scanner::scan_evidence(
            &serde_json::to_vec(&manifest()).unwrap(),
            b"invalid",
            context
        )
        .unwrap_err()
        .code(),
        "POLICY_OVERRIDE"
    );
}

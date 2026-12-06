//! PUBLIC SYNTHETIC inputs. All keys and anchors are publicly reproducible.
use aevotum_core::*;
use aevotum_evidence::*;
use aevotum_policy::{
    self as policy,
    execution::{Command, ExecutionState, Submission},
    local_log,
};
use std::{path::Path, sync::OnceLock};
fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../policy/tests/fixtures")
            .join(name),
    )
    .unwrap()
}
fn initial() -> (Vec<u8>, Vec<u8>, ExecutionState, Digest) {
    static INITIAL: OnceLock<(Vec<u8>, Vec<u8>, ExecutionState, Digest)> = OnceLock::new();
    INITIAL.get_or_init(|| {
        let carrier = decode_intent(&fixture("bootstrap.cbor")).unwrap();
        let Payload::Create(create) = &carrier.intent().payload else { panic!() };
        let config = GenesisConfig { chain_id: carrier.intent().context.chain_id, bootstrap: *create.clone() };
        let trusted: ExpectedEndpoint = "0:0:23a499137752ee08769112a3bec5ebb5451079be32c5c24ce80ab9008ab3f10907d8db0714f270666bf8829f14a258a8".parse().unwrap();
        let trusted = trusted.execution_digest;
        let proof = fixture("genesis-witnesses.cbor");
        let genesis = policy::verify_genesis(&config, trusted, &decode_witnesses(&proof).unwrap(), MAX_WITNESSES).unwrap();
        let state = ExecutionState::from_genesis(&genesis, &policy::Registry::n0_v1().unwrap()).unwrap();
        (encode_genesis(&config).unwrap(), proof, state, trusted)
    }).clone()
}
fn operation(name: &str) -> Command {
    let prefix = if name == "create" { "" } else { "transitions/" };
    Command::Submit(Submission::capture(
        &fixture(&format!("{prefix}{name}.cbor")),
        &fixture(&format!("{prefix}{name}-witnesses.cbor")),
    ))
}
fn journal(commands: Vec<Command>) -> (Vec<u8>, VerificationContext) {
    let (genesis, proof, mut state, trusted_genesis) = initial();
    let registry = policy::Registry::n0_v1().unwrap();
    let mut events = Vec::new();
    for command in commands {
        let step = state.execute(command, &registry).unwrap();
        state = step.next;
        events.push(step.receipt);
    }
    let summary = state.summary().unwrap();
    (
        local_log::encode(&genesis, &proof, &events, summary).unwrap(),
        VerificationContext {
            trusted_genesis,
            expected_endpoint: ExpectedEndpoint::from_summary(summary),
        },
    )
}
fn bundle(commands: Vec<Command>) -> (Vec<u8>, VerificationContext) {
    let (log, context) = journal(commands);
    (
        export(&log, context.trusted_genesis)
            .unwrap()
            .bytes()
            .to_vec(),
        context,
    )
}
fn recovery() -> Vec<Command> {
    use Command::AdvanceHeight as H;
    vec![
        H(1),
        operation("create"),
        H(2),
        operation("fund-1000"),
        H(10),
        operation("begin"),
        operation("spend-100"),
        H(11),
        operation("credit-50"),
        H(29),
        operation("complete"),
        H(30),
        operation("complete"),
        operation("complete"),
        H(31),
        operation("spend-stale-epoch"),
        operation("spend-old-key"),
        operation("spend-new-0"),
    ]
}
#[test]
fn full_recovery_reports_accepted_authority_and_reproduced_rejections_separately() {
    let (bytes, context) = bundle(recovery());
    let verified = verify(&bytes, context).unwrap();
    assert_eq!(verified.state().fee_pool(), 8);
    assert_eq!(verified.endpoint(), context.expected_endpoint);
    let report = verified.report().to_json();
    for field in [
        "\"as_of_height\":\"31\"",
        "\"accepted_operations\":\"6\"",
        "\"rejected_operations\":\"5\"",
        "\"height_events\":\"7\"",
        "\"signature_scope\":\"genesis_and_accepted_operations\"",
        "\"latest_state\":\"not_established\"",
        "\"distributed_finality\":\"not_applicable\"",
    ] {
        assert!(report.contains(field), "{field}");
    }
    assert_eq!(verify(&bytes, context).unwrap().report().to_json(), report);
}
#[test]
fn a_valid_old_prefix_requires_its_own_external_endpoint() {
    let mut commands = recovery();
    let (current, latest) = bundle(commands.clone());
    commands.pop();
    let (old, historic) = bundle(commands);
    // Same height does not mean the same history; the final operation matters.
    assert_eq!(
        historic.expected_endpoint.height,
        latest.expected_endpoint.height
    );
    assert!(verify(&old, historic).is_ok());
    let error = verify(&old, latest).unwrap_err();
    assert_eq!(
        (error.stage, error.code),
        ("completeness", "INSUFFICIENT_HISTORY")
    );
    assert!(error.to_json().contains("\"as_of_height\":null"));
    assert!(error.to_json().contains("\"terminal\":null"));
    assert_eq!(
        verify(&current, historic).unwrap_err().code,
        "ENDPOINT_MISMATCH"
    );
}
#[test]
fn genesis_and_expected_endpoint_are_independent_required_inputs() {
    let (bytes, context) = bundle(vec![]);
    assert_eq!(
        verify(&bytes, context)
            .unwrap()
            .report()
            .terminal()
            .event_count,
        0
    );
    let wrong = VerificationContext {
        trusted_genesis: Digest::from_bytes([0; 48]),
        ..context
    };
    assert_eq!(
        verify(&bytes, wrong).unwrap_err().code,
        "TRUST_ANCHOR_MISMATCH"
    );
    for endpoint in [
        ExpectedEndpoint {
            height: 1,
            ..context.expected_endpoint
        },
        ExpectedEndpoint {
            execution_digest: Digest::from_bytes([0; 48]),
            ..context.expected_endpoint
        },
    ] {
        assert_eq!(
            verify(
                &bytes,
                VerificationContext {
                    expected_endpoint: endpoint,
                    ..context
                }
            )
            .unwrap_err()
            .code,
            "ENDPOINT_MISMATCH"
        );
    }
}
#[test]
fn self_consistent_alternate_history_with_the_same_ledger_is_rejected() {
    let empty = encode_witnesses(&WitnessSet::default()).unwrap();
    let (first, context) = bundle(vec![Command::Submit(Submission::capture(&[0], &empty))]);
    let (second, other) = bundle(vec![Command::Submit(Submission::capture(&[1], &empty))]);
    assert_eq!(
        verify(&first, context).unwrap().state(),
        verify(&second, other).unwrap().state()
    );
    assert_eq!(
        verify(&second, context).unwrap_err().code,
        "ENDPOINT_MISMATCH"
    );
}
#[test]
fn envelope_metadata_versions_and_lengths_are_checked() {
    let (bytes, context) = bundle(vec![]);
    let m = MAGIC.len();
    for (offset, code) in [
        (0, "UNSUPPORTED_PROFILE"),
        (m + 1, "UNSUPPORTED_VERSION"),
        (m + 2, "CONTEXT_MISMATCH"),
        (m + 2 + 32 + 3, "CONTEXT_MISMATCH"),
        (m + 2 + 32 + 4, "CONTEXT_MISMATCH"),
        (m + 2 + 32 + 4 + 48, "TRUST_ANCHOR_MISMATCH"),
        (m + 2 + 32 + 4 + 96, "INITIAL_STATE_MISMATCH"),
    ] {
        let mut bad = bytes.clone();
        bad[offset] ^= 2;
        assert_eq!(
            verify(&bad, context).unwrap_err().code,
            code,
            "offset {offset}"
        );
    }
    for cut in [0, MAGIC.len(), HEADER_BYTES - 1, bytes.len() - 1] {
        assert_eq!(
            verify(&bytes[..cut], context).unwrap_err().code,
            "MALFORMED"
        );
    }
    let mut bad = bytes.clone();
    bad.push(0);
    assert_eq!(verify(&bad, context).unwrap_err().code, "MALFORMED");
    let mut bad = bytes.clone();
    bad[HEADER_BYTES - 4..HEADER_BYTES].copy_from_slice(&u32::MAX.to_be_bytes());
    assert_eq!(verify(&bad, context).unwrap_err().code, "LIMIT");
    assert_eq!(
        verify(&vec![0; MAX_BUNDLE_BYTES + 1], context)
            .unwrap_err()
            .code,
        "LIMIT"
    );
}
#[test]
fn complete_genesis_pops_are_required_even_with_a_trusted_digest() {
    let (log, context) = journal(vec![]);
    let original = export(&log, context.trusted_genesis).unwrap();
    let mut parsed = local_log::decode(&log).unwrap();
    *parsed.genesis_witnesses.last_mut().unwrap() ^= 1;
    let bad = local_log::encode(
        &parsed.genesis,
        &parsed.genesis_witnesses,
        &parsed.events,
        parsed.terminal,
    )
    .unwrap();
    assert_eq!(
        export(&bad, context.trusted_genesis).unwrap_err().code,
        "GENESIS_REJECTED"
    );
    let mut bytes = original.bytes()[..HEADER_BYTES].to_vec();
    bytes[HEADER_BYTES - 4..].copy_from_slice(&(bad.len() as u32).to_be_bytes());
    bytes.extend(bad);
    let error = verify(&bytes, context).unwrap_err();
    assert_eq!(error.code, "GENESIS_REJECTED");
    assert_eq!(error.cause.as_deref(), Some("authorization/INVALID_POP"));
}
#[test]
fn valid_receipt_splicing_and_false_terminal_never_return_partial_state() {
    let (log, context) = journal(vec![Command::AdvanceHeight(1), Command::AdvanceHeight(2)]);
    let exported = export(&log, context.trusted_genesis).unwrap();
    let (other, _) = journal(vec![Command::AdvanceHeight(3), Command::AdvanceHeight(4)]);
    let mut parsed = local_log::decode(&log).unwrap();
    parsed.events[1] = local_log::decode(&other).unwrap().events[1].clone();
    let bad = local_log::encode(
        &parsed.genesis,
        &parsed.genesis_witnesses,
        &parsed.events,
        parsed.terminal,
    )
    .unwrap();
    let mut bytes = exported.bytes()[..HEADER_BYTES].to_vec();
    bytes[HEADER_BYTES - 4..].copy_from_slice(&(bad.len() as u32).to_be_bytes());
    bytes.extend(bad);
    let error = verify(&bytes, context).unwrap_err();
    assert_eq!(error.code, "EVENT_MISMATCH");
    assert_eq!(error.event_index, Some(1));
    let mut bytes = exported.bytes().to_vec();
    *bytes.last_mut().unwrap() ^= 1;
    assert_eq!(
        verify(&bytes, context).unwrap_err().code,
        "TERMINAL_MISMATCH"
    );
}
#[test]
fn endpoint_text_is_bounded_canonical_and_exact() {
    let (_, context) = bundle(vec![]);
    let token = context.expected_endpoint.to_string();
    assert_eq!(
        token.parse::<ExpectedEndpoint>().unwrap(),
        context.expected_endpoint
    );
    let digest = context.expected_endpoint.execution_digest;
    for bad in [
        "".into(),
        format!("00:0:{digest}"),
        format!("0:+0:{digest}"),
        format!("1025:0:{digest}"),
        format!("0:18446744073709551616:{digest}"),
        token.to_uppercase(),
        format!("{token}:x"),
        "x".repeat(10000),
    ] {
        assert_eq!(
            bad.parse::<ExpectedEndpoint>().unwrap_err().code,
            "INVALID_EXPECTATION"
        );
    }
}

#[test]
fn preview_binds_exact_input_and_preserves_unsigned_height_precision_on_rejection() {
    let (log, context) = journal(vec![]);
    let data = export(&log, context.trusted_genesis).unwrap();
    let ok = VerificationReport::verify(data.bytes(), context);
    assert_eq!(ok.as_of_height(), Some(0));
    assert!(ok.checks().all(|(_, v)| v == CheckStatus::Passed));
    let expected = ExpectedEndpoint {
        height: u64::MAX,
        ..context.expected_endpoint
    };
    let failed = VerificationReport::from_input(
        ReportInput::Bytes(data.bytes()),
        &context.trusted_genesis.to_string(),
        &expected.to_string(),
    );
    assert_eq!(failed.result().unwrap_err().code, "ENDPOINT_MISMATCH");
    assert_eq!(ok.input_digest(), failed.input_digest());
    assert!(
        failed
            .to_json()
            .contains(r#""height":"18446744073709551615""#)
    );
    assert!(failed.as_of_height().is_none());
    let other = VerificationReport::verify(&data.bytes()[1..], context);
    assert_ne!(other.input_digest(), ok.input_digest());
    assert_eq!(
        other
            .checks()
            .find(|(k, _)| *k == "authorization")
            .unwrap()
            .1,
        CheckStatus::NotEvaluated
    );
}

#[test]
fn preview_rejects_unadmitted_inputs_and_invalid_external_context_without_echo() {
    for (input, code) in [
        (ReportInput::TooLarge, "LIMIT"),
        (ReportInput::Unavailable, "INPUT_UNAVAILABLE"),
    ] {
        let rejected = VerificationReport::from_input(
            input,
            "untrusted private string",
            "untrusted private string",
        );
        assert_eq!(rejected.result().unwrap_err().code, code);
        assert!(rejected.input_digest().is_none());
        assert!(!rejected.to_json().contains("private"));
    }
    let (_, context) = journal(vec![]);
    let admitted = VerificationReport::from_input(
        ReportInput::Bytes(b""),
        "not an anchor",
        &context.expected_endpoint.to_string(),
    );
    assert_eq!(admitted.result().unwrap_err().code, "INVALID_ANCHOR");
    assert!(admitted.input_digest().is_some());
    let invalid = VerificationContext {
        expected_endpoint: ExpectedEndpoint {
            event_count: 1025,
            ..context.expected_endpoint
        },
        ..context
    };
    let failed = VerificationReport::verify(b"bounded", invalid);
    assert_eq!(failed.result().unwrap_err().code, "INVALID_EXPECTATION");
    assert!(failed.to_json().contains(r#""expected_endpoint":null"#));
}

#[test]
fn timeline_uses_observed_epochs_and_withholds_every_event_on_checkpoint_failure() {
    let (bytes, trust) = bundle(recovery());
    let anchor = trust.trusted_genesis.to_string();
    let result = inspect(
        ReportInput::Bytes(&bytes),
        &anchor,
        &trust.expected_endpoint.to_string(),
    );
    assert_eq!(
        result.report().to_json(),
        VerificationReport::verify(&bytes, trust).to_json()
    );
    let events = result.history().unwrap();
    assert_eq!(events.len(), 18);
    assert_eq!(
        (
            events[1].action(),
            events[1].epoch_before,
            events[1].epoch_after
        ),
        ("create", None, Some(0))
    );
    assert_eq!(
        events[5].authority_after,
        Some(policy::AuthorityStatus::RecoveryPending)
    );
    assert_eq!(events[6].rejection(), Some(("state", "ACCOUNT_FROZEN")));
    assert_eq!(
        (events[10].epoch_before, events[10].epoch_after),
        (Some(0), Some(0))
    );
    assert_eq!(
        (
            events[12].action(),
            events[12].epoch_before,
            events[12].epoch_after
        ),
        ("recovery_complete", Some(0), Some(1))
    );
    assert_eq!(
        (events[15].epoch_before, events[15].epoch_after),
        (Some(1), Some(1))
    );
    assert!(events[15].rejection().is_some());
    let wrong = ExpectedEndpoint {
        height: 32,
        ..trust.expected_endpoint
    };
    let rejected = inspect(ReportInput::Bytes(&bytes), &anchor, &wrong.to_string());
    assert_eq!(
        rejected.report().result().unwrap_err().code,
        "ENDPOINT_MISMATCH"
    );
    assert!(rejected.history().is_none());
}
#[test]
fn verified_empty_history_is_distinct_from_unavailable_history() {
    let (bytes, trust) = bundle(vec![]);
    let valid = inspect(
        ReportInput::Bytes(&bytes),
        &trust.trusted_genesis.to_string(),
        &trust.expected_endpoint.to_string(),
    );
    assert_eq!(valid.history().map(<[_]>::len), Some(0));
    let missing = inspect(ReportInput::Unavailable, "", "");
    assert!(missing.history().is_none());
}

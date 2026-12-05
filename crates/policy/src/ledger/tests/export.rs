use super::*;
fn q(s: &str) -> String {
    format!("{s:?}")
} // Fixed ASCII diagnostic strings.
fn n(value: impl std::fmt::Display) -> String {
    format!("\"{value}\"")
}
fn object(fields: &[(&str, String)]) -> String {
    format!(
        "{{{}}}",
        fields
            .iter()
            .map(|(k, v)| format!("{}:{v}", q(k)))
            .collect::<Vec<_>>()
            .join(",")
    )
}
fn array(values: impl Iterator<Item = String>) -> String {
    format!("[{}]", values.collect::<Vec<_>>().join(","))
}
fn bytes(value: &[u8]) -> String {
    q(&value.iter().map(|b| format!("{b:02x}")).collect::<String>())
}
fn policy(value: &Policy) -> String {
    bytes(&encode_policy(value).unwrap())
}
fn recovery(r: &RecoveryDescriptor) -> String {
    object(&[
        ("recovery_version", n(r.recovery_version)),
        ("policy_cbor", policy(&r.recovery_policy)),
        ("delay_blocks", n(r.delay_blocks)),
        ("registration_salt", bytes(&r.registration_salt)),
        ("target_constraint", n(r.target_constraint)),
    ])
}
fn state(s: &LedgerState) -> String {
    object(&[
        ("chain_id", bytes(&s.chain.chain_id)),
        ("genesis_digest", q(&s.chain.genesis_digest.to_string())),
        ("registry_version", n(s.chain.registry_version)),
        ("registry_digest", q(&s.chain.registry_digest.to_string())),
        ("height", n(s.height)),
        ("fee_pool", n(s.fee_pool)),
        (
            "accounts",
            array(s.accounts.iter().map(|(id, a)| {
                let auth = &a.authority;
                object(&[
                    ("subject_id", q(&id.to_string())),
                    ("authority_subject_id", q(&auth.subject_id.to_string())),
                    ("auth_epoch", n(auth.auth_epoch)),
                    ("spend_nonce", n(auth.spend_nonce)),
                    ("recovery_seq", n(auth.recovery_seq)),
                    (
                        "status",
                        q(match auth.status {
                            AuthorityStatus::Active => "ACTIVE",
                            AuthorityStatus::RecoveryPending => "RECOVERY_PENDING",
                        }),
                    ),
                    ("payment_policy_cbor", policy(&auth.payment_policy)),
                    ("recovery_descriptor", recovery(&auth.recovery_descriptor)),
                    (
                        "recovery_commitment",
                        q(&auth.recovery_commitment.to_string()),
                    ),
                    ("balance", n(a.balance)),
                    ("reserved_fee", n(a.reserved_fee)),
                    (
                        "last_authority_event_id",
                        q(&a.last_authority_event_id.to_string()),
                    ),
                    (
                        "pending",
                        a.pending.as_ref().map_or("null".into(), |p| {
                            object(&[
                                ("begin_intent_id", q(&p.begin_intent_id.to_string())),
                                ("old_auth_epoch", n(p.old_auth_epoch)),
                                ("consumed_recovery_seq", n(p.consumed_recovery_seq)),
                                ("target_digest", q(&p.target_digest.to_string())),
                                ("next_payment_policy_cbor", policy(&p.next_payment_policy)),
                                (
                                    "next_recovery_descriptor",
                                    recovery(&p.next_recovery_descriptor),
                                ),
                                (
                                    "next_recovery_commitment",
                                    q(&p.next_recovery_commitment.to_string()),
                                ),
                                ("start_height", n(p.start_height)),
                                ("ready_height", n(p.ready_height)),
                                ("completion_fee", n(p.completion_fee)),
                                ("fee_destination", q("FEE_POOL")),
                            ])
                        }),
                    ),
                ])
            })),
        ),
    ])
}
fn outcome(result: &Result<LedgerState, Error>, before: &LedgerState) -> String {
    match result {
        Ok(next) => object(&[
            ("outcome", q("accept")),
            ("code", q("OK")),
            ("state", state(next)),
        ]),
        Err(e) => object(&[
            ("outcome", q("reject")),
            ("stage", q(e.stage())),
            ("code", q(e.code())),
            ("state", state(before)),
        ]),
    }
}
fn directory(id: &str) -> Option<std::path::PathBuf> {
    let path = std::env::var_os("AEVOTUM_TRANSITION_VECTOR_DIR")?;
    let path = std::path::Path::new(&path).join(id);
    std::fs::create_dir_all(&path).unwrap();
    Some(path)
}
#[allow(clippy::too_many_arguments)] // A diagnostic adapter for the complete invocation and oracle.
pub(super) fn apply_case(
    id: &str,
    before: &LedgerState,
    op: &Operation,
    height: u64,
    registry: &Registry,
    expected: &Result<LedgerState, Error>,
    actual: &Result<LedgerState, Error>,
    checks: Option<usize>,
    fault: bool,
) {
    let Some(path) = directory(id) else { return };
    std::fs::write(path.join("intent.cbor"), &op.intent).unwrap();
    std::fs::write(path.join("witnesses.cbor"), &op.witnesses).unwrap();
    let value = object(&[
        ("schema_version", "1".into()),
        ("id", q(id)),
        ("kind", q("apply_encoded")),
        ("synthetic_public_inputs", "true".into()),
        ("synthetic_boundary_state", fault.to_string()),
        ("input_state", state(before)),
        ("height", n(height)),
        (
            "registry",
            object(&[
                ("version", n(registry.version)),
                ("digest", q(&registry.digest.to_string())),
            ]),
        ),
        ("intent_file", q("intent.cbor")),
        ("witness_file", q("witnesses.cbor")),
        ("expected", outcome(expected, before)),
        ("actual", outcome(actual, before)),
        ("signature_checks", checks.map_or("null".into(), n)),
    ]);
    std::fs::write(path.join("case.json"), value + "\n").unwrap();
}
pub(super) fn height_case(
    id: &str,
    before: &LedgerState,
    to: u128,
    expected: &Result<LedgerState, Error>,
    actual: &Result<LedgerState, Error>,
) {
    let Some(path) = directory(id) else { return };
    let value = object(&[
        ("schema_version", "1".into()),
        ("id", q(id)),
        ("kind", q("advance_height")),
        ("synthetic_public_inputs", "true".into()),
        ("synthetic_boundary_state", "false".into()),
        ("input_state", state(before)),
        ("to_height", n(to)),
        ("expected", outcome(expected, before)),
        ("actual", outcome(actual, before)),
    ]);
    std::fs::write(path.join("case.json"), value + "\n").unwrap();
}

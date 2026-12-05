//! Optional local research export; the public regression tests need no local data.
use super::Scenario;
use aevotum_core::*;
use aevotum_policy::{AuthoritySnapshot, AuthorityStatus, Error};

fn q(value: &str) -> String {
    format!("{value:?}")
} // Fixed ASCII labels only.
fn n(value: impl std::fmt::Display) -> String {
    format!("\"{value}\"")
}
fn bytes(value: &[u8]) -> String {
    if value.len() > 65_536 && value.iter().all(|v| *v == value[0]) {
        return object(&[("repeat_byte", n(value[0])), ("length", n(value.len()))]);
    }
    let hex = value.iter().map(|b| format!("{b:02x}")).collect::<String>();
    object(&[("hex", q(&hex))])
}
fn object(fields: &[(&str, String)]) -> String {
    format!(
        "{{{}}}",
        fields
            .iter()
            .map(|(key, value)| format!("{}:{value}", q(key)))
            .collect::<Vec<_>>()
            .join(",")
    )
}
fn array(values: impl Iterator<Item = String>) -> String {
    format!("[{}]", values.collect::<Vec<_>>().join(","))
}
fn chain(c: &ChainContext) -> String {
    object(&[
        ("chain_id", bytes(&c.chain_id)),
        ("genesis_digest", bytes(c.genesis_digest.as_bytes())),
        ("registry_version", n(c.registry_version)),
        ("registry_digest", bytes(c.registry_digest.as_bytes())),
    ])
}
fn policy(p: &Policy) -> String {
    object(&[
        ("policy_version", n(p.policy_version)),
        ("purpose", n(p.purpose as u8)),
        ("threshold", n(p.threshold)),
        (
            "participants",
            array(p.participants.iter().map(|p| {
                object(&[
                    ("participant_id", bytes(&p.participant_id)),
                    (
                        "all_of",
                        array(p.all_of.iter().map(|k| {
                            object(&[
                                ("suite", n(k.suite as u16)),
                                ("key_id", bytes(k.key_id.as_bytes())),
                                ("public_key", bytes(&k.public_key)),
                            ])
                        })),
                    ),
                ])
            })),
        ),
    ])
}
fn recovery(r: &RecoveryDescriptor) -> String {
    object(&[
        ("recovery_version", n(r.recovery_version)),
        ("recovery_policy", policy(&r.recovery_policy)),
        ("delay_blocks", n(r.delay_blocks)),
        ("registration_salt", bytes(&r.registration_salt)),
        ("target_constraint", n(r.target_constraint)),
    ])
}
fn reference(r: &AuthorizationRef) -> String {
    object(&[
        ("subject_id", bytes(r.subject_id.as_bytes())),
        ("purpose", n(r.purpose as u8)),
        ("auth_epoch", n(r.auth_epoch)),
        ("sequence_kind", n(r.sequence_kind as u8)),
        ("sequence", n(r.sequence)),
        ("policy_digest", bytes(r.policy_digest.as_bytes())),
    ])
}
fn payload(p: &Payload) -> String {
    match p {
        Payload::Create(c) => object(&[
            ("kind", n(1)),
            ("subject_id", bytes(c.subject_id.as_bytes())),
            ("creation_salt", bytes(&c.creation_salt)),
            ("payment_policy", policy(&c.payment_policy)),
            ("recovery_descriptor", recovery(&c.recovery_descriptor)),
            (
                "recovery_commitment",
                bytes(c.recovery_commitment.as_bytes()),
            ),
        ]),
        Payload::Spend(s) => object(&[
            ("kind", n(2)),
            ("from_subject", bytes(s.from_subject.as_bytes())),
            ("to_subject", bytes(s.to_subject.as_bytes())),
            ("asset_id", n(s.asset_id)),
            ("amount", n(s.amount)),
        ]),
        Payload::RecoveryBegin(b) => object(&[
            ("kind", n(3)),
            ("subject_id", bytes(b.subject_id.as_bytes())),
            (
                "current_recovery_commitment",
                bytes(b.current_recovery_commitment.as_bytes()),
            ),
            ("next_payment_policy", policy(&b.next_payment_policy)),
            (
                "next_recovery_descriptor",
                recovery(&b.next_recovery_descriptor),
            ),
            (
                "next_recovery_commitment",
                bytes(b.next_recovery_commitment.as_bytes()),
            ),
            ("completion_fee", n(b.completion_fee)),
            ("target_digest", bytes(b.target_digest.as_bytes())),
        ]),
        Payload::RecoveryComplete(c) => object(&[
            ("kind", n(4)),
            ("subject_id", bytes(c.subject_id.as_bytes())),
            ("begin_intent_id", bytes(c.begin_intent_id.as_bytes())),
            ("old_auth_epoch", n(c.old_auth_epoch)),
            ("consumed_recovery_seq", n(c.consumed_recovery_seq)),
            ("target_digest", bytes(c.target_digest.as_bytes())),
        ]),
    }
}
fn intent(i: &Intent) -> String {
    object(&[
        ("protocol_version", n(i.protocol_version)),
        ("purpose", n(i.purpose as u8)),
        ("context", chain(&i.context)),
        (
            "authorization_refs",
            array(i.authorization_refs.iter().map(reference)),
        ),
        ("valid_from_height", n(i.valid_from_height)),
        ("expires_at_height", n(i.expires_at_height)),
        (
            "fee_payer",
            i.fee_payer.map_or("null".into(), |s| bytes(s.as_bytes())),
        ),
        ("exact_fee", n(i.exact_fee)),
        ("payload", payload(&i.payload)),
    ])
}
fn snapshot(s: &AuthoritySnapshot) -> String {
    object(&[
        ("subject_id", bytes(s.subject_id.as_bytes())),
        ("auth_epoch", n(s.auth_epoch)),
        ("payment_policy", policy(&s.payment_policy)),
        ("recovery_descriptor", recovery(&s.recovery_descriptor)),
        (
            "recovery_commitment",
            bytes(s.recovery_commitment.as_bytes()),
        ),
        ("spend_nonce", n(s.spend_nonce)),
        ("recovery_seq", n(s.recovery_seq)),
        (
            "status",
            q(match s.status {
                AuthorityStatus::Active => "ACTIVE",
                AuthorityStatus::RecoveryPending => "RECOVERY_PENDING",
            }),
        ),
    ])
}
fn witnesses(items: &[Witness]) -> String {
    array(items.iter().map(|w| {
        object(&[
            ("role", n(w.role as u8)),
            ("participant_id", bytes(&w.participant_id)),
            ("suite", n(w.suite as u16)),
            ("key_id", bytes(w.key_id.as_bytes())),
            ("signature", bytes(&w.signature)),
        ])
    }))
}
fn result(r: Result<usize, Error>) -> String {
    match r {
        Ok(count) => object(&[
            ("outcome", q("accept")),
            ("scope", q("authorization_against_caller_trusted_snapshot")),
            ("signature_checks", n(count)),
        ]),
        Err(e) => object(&[
            ("outcome", q("reject")),
            ("stage", q(e.stage())),
            ("code", q(e.code())),
        ]),
    }
}
pub fn save(id: &str, s: &Scenario, expected: Result<usize, Error>, actual: Result<usize, Error>) {
    let Some(directory) = std::env::var_os("AEVOTUM_POLICY_VECTOR_DIR") else {
        return;
    };
    let directory = std::path::Path::new(&directory);
    std::fs::create_dir_all(directory).unwrap();
    let encoded = encode_intent(&s.intent).ok();
    let value = object(&[
        ("schema_version", "1".into()),
        ("id", q(id)),
        ("synthetic_public_inputs", "true".into()),
        ("intent", intent(&s.intent)),
        (
            "canonical_intent",
            encoded
                .as_ref()
                .map_or("null".into(), |i| bytes(i.as_bytes())),
        ),
        (
            "witnesses",
            object(&[
                ("authorization", witnesses(&s.witnesses.authorization)),
                ("key_pop", witnesses(&s.witnesses.key_pop)),
            ]),
        ),
        (
            "current",
            s.current.as_ref().map_or("null".into(), snapshot),
        ),
        (
            "trusted_context",
            object(&[
                ("chain", chain(&s.context.chain)),
                ("height", n(s.context.height)),
                (
                    "registered_subjects",
                    array(
                        s.context
                            .registered_subjects
                            .iter()
                            .map(|s| bytes(s.as_bytes())),
                    ),
                ),
                (
                    "remaining_signature_checks",
                    n(s.context.remaining_signature_checks),
                ),
            ]),
        ),
        ("expected", result(expected)),
        ("actual", result(actual)),
    ]);
    std::fs::write(directory.join(format!("{id}.json")), value + "\n").unwrap();
}

//! Diagnostic JSON formatting; all protocol encoding uses the shared SDK.
use aevotum_sdk::{
    core::*,
    policy::{AuthorityStatus, LedgerState},
};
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
pub fn state(s: &LedgerState) -> String {
    object(&[
        ("chain_id", bytes(&s.chain().chain_id)),
        ("genesis_digest", q(&s.chain().genesis_digest.to_string())),
        ("registry_version", n(s.chain().registry_version)),
        ("registry_digest", q(&s.chain().registry_digest.to_string())),
        ("height", n(s.height())),
        ("fee_pool", n(s.fee_pool())),
        (
            "accounts",
            array(s.accounts().map(|(id, a)| {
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

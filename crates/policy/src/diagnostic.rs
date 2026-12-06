use crate::{AuthorityStatus, Error, LedgerState};
use aevotum_core::*;
fn q(s: &str) -> String {
    format!("{s:?}")
} // Only fixed ASCII labels and hex.
fn n(value: impl std::fmt::Display) -> String {
    format!("\"{value}\"")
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
fn array(values: impl IntoIterator<Item = String>) -> String {
    format!("[{}]", values.into_iter().collect::<Vec<_>>().join(","))
}
fn bytes(value: &[u8]) -> String {
    q(&value.iter().map(|b| format!("{b:02x}")).collect::<String>())
}
fn policy(value: &Policy) -> Result<String, Error> {
    Ok(bytes(&encode_policy(value)?))
}
fn recovery(r: &RecoveryDescriptor) -> Result<String, Error> {
    Ok(object(&[
        ("recovery_version", n(r.recovery_version)),
        ("policy_cbor", policy(&r.recovery_policy)?),
        ("delay_blocks", n(r.delay_blocks)),
        ("registration_salt", bytes(&r.registration_salt)),
        ("target_constraint", n(r.target_constraint)),
    ]))
}
pub(crate) fn state(s: &LedgerState) -> Result<String, Error> {
    s.check_invariants()?;
    let accounts = s
        .accounts()
        .map(|(id, account)| -> Result<String, Error> {
            let a = &account.authority;
            let pending = if let Some(p) = &account.pending {
                object(&[
                    ("begin_intent_id", q(&p.begin_intent_id.to_string())),
                    ("old_auth_epoch", n(p.old_auth_epoch)),
                    ("consumed_recovery_seq", n(p.consumed_recovery_seq)),
                    ("target_digest", q(&p.target_digest.to_string())),
                    ("next_payment_policy_cbor", policy(&p.next_payment_policy)?),
                    (
                        "next_recovery_descriptor",
                        recovery(&p.next_recovery_descriptor)?,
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
            } else {
                "null".into()
            };
            Ok(object(&[
                ("subject_id", q(&id.to_string())),
                ("authority_subject_id", q(&a.subject_id.to_string())),
                ("auth_epoch", n(a.auth_epoch)),
                ("spend_nonce", n(a.spend_nonce)),
                ("recovery_seq", n(a.recovery_seq)),
                (
                    "status",
                    q(match a.status {
                        AuthorityStatus::Active => "ACTIVE",
                        AuthorityStatus::RecoveryPending => "RECOVERY_PENDING",
                    }),
                ),
                ("payment_policy_cbor", policy(&a.payment_policy)?),
                ("recovery_descriptor", recovery(&a.recovery_descriptor)?),
                ("recovery_commitment", q(&a.recovery_commitment.to_string())),
                ("balance", n(account.balance)),
                ("reserved_fee", n(account.reserved_fee)),
                (
                    "last_authority_event_id",
                    q(&account.last_authority_event_id.to_string()),
                ),
                ("pending", pending),
            ]))
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(object(&[
        ("chain_id", bytes(&s.chain().chain_id)),
        ("genesis_digest", q(&s.chain().genesis_digest.to_string())),
        ("registry_version", n(s.chain().registry_version)),
        ("registry_digest", q(&s.chain().registry_digest.to_string())),
        ("height", n(s.height())),
        ("fee_pool", n(s.fee_pool())),
        ("accounts", array(accounts)),
    ]))
}

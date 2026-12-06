use crate::workspace::Result;
use aevotum_sdk::core::{Payload, Policy, Suite, policy_digest};
use aevotum_vault::request::{ReviewedRequest, hex};
use serde::Serialize;

#[derive(Serialize)]
pub struct RequestDetails {
    exchange_id: String,
    intent_id: String,
    review: String,
    subject: String,
    purpose: &'static str,
    epoch: String,
    sequence: String,
    fee: String,
    chain_id: String,
    genesis: String,
    registry_version: String,
    registry_digest: String,
    as_of_height: String,
    verified_endpoint: String,
    valid_from: String,
    expires_at: String,
    fee_payer: String,
    policy_digest: String,
    recovery_fingerprint: String,
    signing_policy: Members,
    target: Target,
}
#[derive(Serialize)]
struct Members {
    threshold: String,
    members: Vec<Member>,
}
#[derive(Serialize)]
struct Member {
    id: String,
    all_of: Vec<Key>,
}
#[derive(Serialize)]
struct Key {
    suite: &'static str,
    key_id: String,
}
impl From<&Policy> for Members {
    fn from(p: &Policy) -> Self {
        Self {
            threshold: p.threshold.to_string(),
            members: p
                .participants
                .iter()
                .map(|m| Member {
                    id: hex(&m.participant_id),
                    all_of: m
                        .all_of
                        .iter()
                        .map(|k| Key {
                            suite: match k.suite {
                                Suite::MlDsa65 => "ML-DSA-65",
                                Suite::SlhDsaSha2_192s => "SLH-DSA-SHA2-192s",
                            },
                            key_id: k.key_id.to_string(),
                        })
                        .collect(),
                })
                .collect(),
        }
    }
}
#[derive(Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum Target {
    Payment {
        recipient: String,
        amount: String,
        asset_id: String,
    },
    Recovery {
        digest: String,
        next_epoch: String,
        next_payment_policy: String,
        next_recovery_commitment: String,
        delay: String,
        reserved_fee: String,
        payment: Members,
        recovery: Members,
    },
}

impl RequestDetails {
    pub fn from_review(r: &ReviewedRequest) -> Result<Self> {
        let intent = r.intent().intent();
        let reference = intent.authorization_refs.first().ok_or("INTENT_REJECTED")?;
        let account = r
            .snapshot()
            .state()
            .account(reference.subject_id)
            .ok_or("INTENT_REJECTED")?;
        let (purpose, target) = match &intent.payload {
            Payload::Spend(s) => (
                "spend",
                Target::Payment {
                    recipient: s.to_subject.to_string(),
                    amount: s.amount.to_string(),
                    asset_id: s.asset_id.to_string(),
                },
            ),
            Payload::RecoveryBegin(b) => (
                "recovery",
                Target::Recovery {
                    digest: b.target_digest.to_string(),
                    next_epoch: reference
                        .auth_epoch
                        .checked_add(1)
                        .ok_or("INTENT_REJECTED")?
                        .to_string(),
                    next_payment_policy: policy_digest(&b.next_payment_policy)
                        .map_err(|_| "INTENT_REJECTED")?
                        .to_string(),
                    next_recovery_commitment: b.next_recovery_commitment.to_string(),
                    delay: account
                        .authority
                        .recovery_descriptor
                        .delay_blocks
                        .to_string(),
                    reserved_fee: b.completion_fee.to_string(),
                    payment: (&b.next_payment_policy).into(),
                    recovery: (&b.next_recovery_descriptor.recovery_policy).into(),
                },
            ),
            _ => return Err("UNSUPPORTED_PROFILE"),
        };
        let endpoint = r.snapshot().endpoint();
        Ok(Self {
            exchange_id: r.id().to_string(),
            intent_id: r.intent().id().to_string(),
            review: r.review(),
            subject: reference.subject_id.to_string(),
            purpose,
            epoch: reference.auth_epoch.to_string(),
            sequence: reference.sequence.to_string(),
            fee: intent.exact_fee.to_string(),
            chain_id: hex(&intent.context.chain_id),
            genesis: intent.context.genesis_digest.to_string(),
            registry_version: intent.context.registry_version.to_string(),
            registry_digest: intent.context.registry_digest.to_string(),
            as_of_height: endpoint.height.to_string(),
            verified_endpoint: endpoint.to_string(),
            valid_from: intent.valid_from_height.to_string(),
            expires_at: intent.expires_at_height.to_string(),
            fee_payer: intent.fee_payer.ok_or("INTENT_REJECTED")?.to_string(),
            policy_digest: reference.policy_digest.to_string(),
            recovery_fingerprint: account.authority.recovery_commitment.to_string(),
            signing_policy: r.signing_policy().into(),
            target,
        })
    }
}

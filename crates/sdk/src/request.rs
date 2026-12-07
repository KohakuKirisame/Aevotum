//! Offline review of public Vault v1 requests against a caller's trusted checkpoint.
use crate::{
    core::*,
    evidence::{self, VerificationContext, VerifiedEvidence},
    policy,
};
use sha3::{Digest as Hash, Sha3_384};
use std::fmt::{self, Display, Write};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Format,
    Limit,
    Unsupported,
    Evidence,
    Intent,
    Proofs,
    ReviewMismatch,
}
impl Error {
    pub fn code(self) -> &'static str {
        match self {
            Self::Format => "MALFORMED",
            Self::Limit => "RESOURCE_LIMIT",
            Self::Unsupported => "UNSUPPORTED_PROFILE",
            Self::Evidence => "EVIDENCE_REJECTED",
            Self::Intent => "INTENT_REJECTED",
            Self::Proofs => "WITNESSES_REJECTED",
            Self::ReviewMismatch => "REQUEST_MISMATCH",
        }
    }
}
impl Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}
impl std::error::Error for Error {}
type Result<T> = std::result::Result<T, Error>;

const MAGIC: &[u8] = b"AEVOTUM/VAULT_REQUEST/v1\n";
const MAX_REVIEW: usize = 8192;
pub const MAX_REQUEST_BYTES: usize =
    MAGIC.len() + 16 + MAX_OPERATION_BYTES + evidence::MAX_BUNDLE_BYTES + MAX_REVIEW + 48;

/// Read a length-prefixed part without copying or allocating from the file's length.
fn part<'a>(input: &mut &'a [u8], maximum: usize) -> Result<&'a [u8]> {
    let (length, rest) = input.split_first_chunk::<4>().ok_or(Error::Format)?;
    let length = u32::from_be_bytes(*length) as usize;
    if length > maximum {
        return Err(Error::Limit);
    }
    let (value, rest) = rest.split_at_checked(length).ok_or(Error::Format)?;
    *input = rest;
    Ok(value)
}

fn fingerprint(body: &[u8]) -> Digest {
    let mut h = Sha3_384::new();
    h.update(b"AEVOTUM/VAULT_REQUEST_ID/v1\0");
    h.update(body);
    Digest::from_bytes(h.finalize().into())
}
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn field(text: &mut String, label: &str, value: impl Display) {
    writeln!(text, "{label}: {value}").expect("writing to a String");
}

struct Checked {
    intent: CanonicalIntent,
    proofs: WitnessSet,
    snapshot: VerifiedEvidence,
    policy: Policy,
}
impl Checked {
    fn new(
        intent: &[u8],
        proofs: &[u8],
        bundle: &[u8],
        trust: VerificationContext,
    ) -> Result<Self> {
        if intent.len() > MAX_INTENT_BYTES
            || proofs.len() > MAX_OPERATION_BYTES - intent.len()
            || bundle.len() > evidence::MAX_BUNDLE_BYTES
        {
            return Err(Error::Limit);
        }
        let intent = decode_intent(intent).map_err(|_| Error::Intent)?;
        if !matches!(
            intent.intent().purpose,
            Purpose::Spend | Purpose::RecoveryBegin
        ) {
            return Err(Error::Unsupported);
        }
        let proofs = decode_witnesses(proofs).map_err(|_| Error::Proofs)?;
        if !proofs.authorization.is_empty() {
            return Err(Error::Proofs);
        }
        let snapshot = evidence::verify(bundle, trust).map_err(|_| Error::Evidence)?;
        let policy = policy::signing_policy(snapshot.state(), &intent, &proofs)
            .map_err(|_| Error::Intent)?
            .clone();
        Ok(Self {
            intent,
            proofs,
            snapshot,
            policy,
        })
    }

    fn review(&self) -> String {
        let intent = self.intent.intent();
        // signing_policy checked this sole reference against the reconstructed account.
        let reference = &intent.authorization_refs[0];
        let current = &self
            .snapshot
            .state()
            .account(reference.subject_id)
            .expect("checked subject")
            .authority;
        let mut text = String::from("N0 local signing request v1\n");
        field(&mut text, "Chain ID", hex(&intent.context.chain_id));
        field(&mut text, "Trusted genesis", intent.context.genesis_digest);
        field(
            &mut text,
            "Registry",
            format_args!(
                "{} / {}",
                intent.context.registry_version, intent.context.registry_digest
            ),
        );
        field(&mut text, "Verified endpoint", self.snapshot.endpoint());
        field(&mut text, "Subject", reference.subject_id);
        let (purpose, sequence_label) = match reference.purpose {
            AuthorityPurpose::AgreementSign => ("AGREEMENT_SIGN", "Action nonce"),
            AuthorityPurpose::Spend => ("SPEND", "Spend nonce"),
            AuthorityPurpose::Recovery => ("RECOVERY_BEGIN", "Recovery sequence"),
        };
        field(&mut text, "Purpose", purpose);
        field(&mut text, "Current epoch", reference.auth_epoch);
        field(&mut text, sequence_label, reference.sequence);
        field(&mut text, "Current policy", reference.policy_digest);
        field(
            &mut text,
            "Current recovery fingerprint",
            current.recovery_commitment,
        );
        field(
            &mut text,
            "Current member threshold",
            format_args!(
                "{} of {}",
                self.policy.threshold,
                self.policy.participants.len()
            ),
        );
        field(
            &mut text,
            "Validity (local heights)",
            format_args!(
                "{} through {}",
                intent.valid_from_height, intent.expires_at_height
            ),
        );
        field(&mut text, "Fee payer", reference.subject_id);
        field(&mut text, "Exact fee (native units)", intent.exact_fee);
        field(&mut text, "Intent ID", self.intent.id());
        match &intent.payload {
            Payload::Spend(s) => {
                field(&mut text, "Recipient", s.to_subject);
                field(&mut text, "Asset", format_args!("{} (native)", s.asset_id));
                field(&mut text, "Amount", s.amount);
            }
            Payload::RecoveryBegin(b) => {
                let next = &b.next_recovery_descriptor;
                field(&mut text, "Target digest", b.target_digest);
                field(&mut text, "Next epoch", reference.auth_epoch + 1);
                field(
                    &mut text,
                    "Next payment policy",
                    policy_digest(&b.next_payment_policy).expect("checked target policy"),
                );
                field(
                    &mut text,
                    "Next recovery fingerprint",
                    b.next_recovery_commitment,
                );
                field(&mut text, "Next recovery version", next.recovery_version);
                field(
                    &mut text,
                    "Next recovery threshold",
                    format_args!(
                        "{} of {}",
                        next.recovery_policy.threshold,
                        next.recovery_policy.participants.len()
                    ),
                );
                field(
                    &mut text,
                    "Wait (local heights)",
                    current.recovery_descriptor.delay_blocks,
                );
                field(&mut text, "Reserved completion fee", b.completion_fee);
                field(
                    &mut text,
                    "Target proofs checked",
                    self.proofs.key_pop.len(),
                );
                for (name, policy) in [
                    ("payment", &b.next_payment_policy),
                    ("recovery", &next.recovery_policy),
                ] {
                    for member in &policy.participants {
                        for key in &member.all_of {
                            text.push_str(&format!(
                                "Target {name} member {} / suite {} / key {}\n",
                                hex(&member.participant_id),
                                key.suite as u16,
                                key.key_id
                            ));
                        }
                    }
                }
            }
            _ => unreachable!("checked N0 signing purpose"),
        }
        text
    }
}

pub fn export(
    intent: &[u8],
    proofs: &[u8],
    bundle: &[u8],
    trust: VerificationContext,
) -> Result<Vec<u8>> {
    let checked = Checked::new(intent, proofs, bundle, trust)?;
    let review = checked.review();
    if review.len() > MAX_REVIEW {
        return Err(Error::Limit);
    }
    let mut bytes = Vec::with_capacity(
        MAGIC.len() + 16 + intent.len() + proofs.len() + bundle.len() + review.len() + 48,
    );
    bytes.extend_from_slice(MAGIC);
    for field in [intent, proofs, bundle, review.as_bytes()] {
        let length = u32::try_from(field.len()).map_err(|_| Error::Limit)?;
        bytes.extend_from_slice(&length.to_be_bytes());
        bytes.extend_from_slice(field);
    }
    let id = fingerprint(&bytes);
    bytes.extend_from_slice(id.as_bytes());
    Ok(bytes)
}

/// Reconstructed from an explicitly trusted state. The original intent, PoPs
/// and state stay immutable between presentation, signing and assembly.
pub struct ReviewedRequest {
    checked: Checked,
    id: Digest,
}
impl ReviewedRequest {
    pub fn open(bytes: &[u8], trust: VerificationContext) -> Result<Self> {
        Self::open_with_evidence(bytes, trust).map(|(request, _)| request)
    }
    /// Return the exact evidence underlying the reviewed proposal for subsequent local submission.
    pub fn open_with_evidence(bytes: &[u8], trust: VerificationContext) -> Result<(Self, &[u8])> {
        if bytes.len() > MAX_REQUEST_BYTES {
            return Err(Error::Limit);
        }
        let (magic, mut rest) = bytes.split_at_checked(MAGIC.len()).ok_or(Error::Format)?;
        if magic != MAGIC {
            return Err(Error::Unsupported);
        }
        let intent = part(&mut rest, MAX_INTENT_BYTES)?;
        let proofs = part(&mut rest, MAX_OPERATION_BYTES - intent.len())?;
        let evidence = part(&mut rest, evidence::MAX_BUNDLE_BYTES)?;
        let review = part(&mut rest, MAX_REVIEW)?;
        let id = Digest::from_bytes(rest.try_into().map_err(|_| Error::Format)?);
        if fingerprint(&bytes[..bytes.len() - 48]) != id {
            return Err(Error::ReviewMismatch);
        }
        let checked = Checked::new(intent, proofs, evidence, trust)?;
        if checked.review().as_bytes() != review {
            return Err(Error::ReviewMismatch);
        }
        Ok((Self { checked, id }, evidence))
    }
    pub fn review(&self) -> String {
        self.checked.review()
    }
    pub fn id(&self) -> Digest {
        self.id
    }
    /// Policy selected from the verified account, including all required component keys.
    pub fn signing_policy(&self) -> &Policy {
        &self.checked.policy
    }
    pub fn snapshot(&self) -> &VerifiedEvidence {
        &self.checked.snapshot
    }
    /// Public target proofs checked against the proposal. No member authorization is present.
    pub fn target_proofs(&self) -> &WitnessSet {
        &self.checked.proofs
    }
    pub fn intent(&self) -> &CanonicalIntent {
        &self.checked.intent
    }
}

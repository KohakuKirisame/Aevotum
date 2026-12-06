//! Versioned public exchange files. Only canonical intent bytes enter the N0 signature domain.
use crate::{
    Error, Result,
    core::*,
    evidence::{self, VerificationContext, VerifiedEvidence},
    keystore::BoundKey,
    wire::{Reader, write_blob},
};
use aevotum_sdk::policy;
use sha3::{Digest as Hash, Sha3_384};
use std::{
    collections::BTreeSet,
    fmt::{Display, Write},
};

const MAGIC: &[u8] = b"AEVOTUM/VAULT_REQUEST/v1\n";
const RESPONSE_MAGIC: &[u8] = b"AEVOTUM/VAULT_MEMBER/v1\n";
const MAX_REVIEW: usize = 8192;
pub const MAX_REQUEST_BYTES: usize =
    MAGIC.len() + 16 + MAX_OPERATION_BYTES + evidence::MAX_BUNDLE_BYTES + MAX_REVIEW + 48;
pub const MAX_RESPONSE_BYTES: usize = 32 * 1024;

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
        write_blob(&mut bytes, field)?;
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
        if bytes.len() > MAX_REQUEST_BYTES {
            return Err(Error::Limit);
        }
        let mut r = Reader(bytes);
        r.magic(MAGIC)?;
        let intent = r.blob(MAX_INTENT_BYTES)?;
        let proofs = r.blob(MAX_OPERATION_BYTES - intent.len())?;
        let evidence = r.blob(evidence::MAX_BUNDLE_BYTES)?;
        let review = r.blob(MAX_REVIEW)?;
        let id = Digest::from_bytes(r.fixed()?);
        r.end()?;
        if fingerprint(&bytes[..bytes.len() - 48]) != id {
            return Err(Error::ReviewMismatch);
        }
        let checked = Checked::new(intent, proofs, evidence, trust)?;
        if checked.review().as_bytes() != review {
            return Err(Error::ReviewMismatch);
        }
        Ok(Self { checked, id })
    }
    pub fn review(&self) -> String {
        self.checked.review()
    }
    pub fn id(&self) -> Digest {
        self.id
    }
    pub fn intent(&self) -> &CanonicalIntent {
        &self.checked.intent
    }
    pub fn approval_text(&self) -> String {
        format!("SIGN {}", self.id)
    }
    pub fn confirm(&self, answer: &str) -> Result<ConfirmedRequest<'_>> {
        if answer != self.approval_text() {
            return Err(Error::Confirmation);
        }
        Ok(ConfirmedRequest(self))
    }

    fn member(&self, id: [u8; 32]) -> Result<&Participant> {
        self.checked
            .policy
            .participants
            .iter()
            .find(|p| p.participant_id == id)
            .ok_or(Error::Member)
    }
    /// Each file must contain one complete member. The shared reducer then
    /// verifies every ordinary signature, every PoP and the transition at this endpoint.
    pub fn assemble(&self, files: &[&[u8]]) -> Result<Vec<u8>> {
        if files.is_empty() || files.len() > self.checked.policy.participants.len() {
            return Err(Error::Threshold);
        }
        let mut witnesses = self.checked.proofs.clone();
        let mut members = BTreeSet::new();
        for file in files {
            if file.len() > MAX_RESPONSE_BYTES {
                return Err(Error::Limit);
            }
            let mut r = Reader(file);
            r.magic(RESPONSE_MAGIC)?;
            if Digest::from_bytes(r.fixed()?) != self.id {
                return Err(Error::ReviewMismatch);
            }
            let contribution =
                decode_witnesses(r.blob(MAX_RESPONSE_BYTES)?).map_err(|_| Error::Proofs)?;
            r.end()?;
            if !contribution.key_pop.is_empty() {
                return Err(Error::Proofs);
            }
            let group = contribution.authorization;
            let id = group.first().ok_or(Error::Member)?.participant_id;
            let member = self.member(id)?;
            if !members.insert(id)
                || group.len() != member.all_of.len()
                || group.iter().zip(&member.all_of).any(|(w, k)| {
                    w.participant_id != id
                        || w.role != self.checked.policy.purpose
                        || w.suite != k.suite
                        || w.key_id != k.key_id
                })
            {
                return Err(Error::Member);
            }
            witnesses.authorization.extend(group);
        }
        witnesses.authorization.sort_by_key(Witness::sort_key);
        let bytes = encode_witnesses(&witnesses).map_err(|_| Error::Proofs)?;
        let command = policy::execution::Command::Submit(policy::execution::Submission::capture(
            self.intent().as_bytes(),
            &bytes,
        ));
        let registry = policy::Registry::n0_v1().map_err(|_| Error::Intent)?;
        let step = self
            .checked
            .snapshot
            .execution()
            .execute(command, &registry)
            .map_err(|_| Error::Intent)?;
        if !step.receipt.outcome.accepted() {
            return Err(Error::Threshold);
        }
        Ok(bytes)
    }

    /// Check the entire selected member before producing any component.
    pub fn check_keys(&self, keys: &[BoundKey]) -> Result<[u8; 32]> {
        let first = keys.first().ok_or(Error::Member)?.binding();
        let reference = &self.checked.intent.intent().authorization_refs[0];
        let chain = &self.checked.intent.intent().context;
        if first.chain_id != chain.chain_id
            || first.genesis != chain.genesis_digest
            || first.subject != reference.subject_id
            || first.epoch != reference.auth_epoch
            || first.role != reference.purpose
        {
            return Err(Error::KeyMismatch);
        }
        let member = self.member(first.participant)?;
        if keys.len() != member.all_of.len() || keys.iter().any(|key| key.binding() != first) {
            return Err(Error::Member);
        }
        for required in &member.all_of {
            if !keys.iter().any(|k| {
                k.suite() == required.suite
                    && k.id() == required.key_id
                    && k.public_key() == required.public_key
            }) {
                return Err(Error::KeyMismatch);
            }
        }
        Ok(member.participant_id)
    }
}
pub struct ConfirmedRequest<'a>(&'a ReviewedRequest);
impl ConfirmedRequest<'_> {
    pub fn sign(&self, keys: &[BoundKey]) -> Result<Vec<u8>> {
        let request = self.0;
        let participant_id = request.check_keys(keys)?;
        let mut witnesses = WitnessSet::default();
        for key in keys {
            witnesses.authorization.push(Witness {
                role: key.binding().role,
                participant_id,
                suite: key.suite(),
                key_id: key.id(),
                signature: key.sign(request.intent())?,
            });
        }
        witnesses.authorization.sort_by_key(Witness::sort_key);
        let mut out = RESPONSE_MAGIC.to_vec();
        out.extend_from_slice(request.id.as_bytes());
        write_blob(
            &mut out,
            &encode_witnesses(&witnesses).map_err(|_| Error::Proofs)?,
        )?;
        Ok(out)
    }
}

/// Enrollment of one key in a proposed target. The SDK recomputes the signed
/// PoP message from the same canonical configuration the ledger will verify.
pub struct Registration<'a> {
    message: KeyPop,
    key: &'a BoundKey,
    description: String,
    proof_id: Digest,
}
impl<'a> Registration<'a> {
    pub fn review(
        intent: &CanonicalIntent,
        state: &VerifiedEvidence,
        key: &'a BoundKey,
    ) -> Result<Self> {
        let binding = key.binding();
        let message = policy::registration_message(
            state.state(),
            intent,
            binding.role,
            binding.participant,
            key.suite(),
        )
        .map_err(|_| Error::Intent)?;
        let (epoch, descriptor, fingerprint) = match &intent.intent().payload {
            Payload::Create(c) => (0, &c.recovery_descriptor, c.recovery_commitment),
            Payload::RecoveryBegin(b) => (
                intent.intent().authorization_refs[0]
                    .auth_epoch
                    .checked_add(1)
                    .ok_or(Error::Intent)?,
                &b.next_recovery_descriptor,
                b.next_recovery_commitment,
            ),
            _ => return Err(Error::Unsupported),
        };
        if binding.chain_id != message.context.chain_id
            || binding.genesis != message.context.genesis_digest
            || binding.subject != message.subject_id
            || binding.epoch != epoch
            || key.id() != message.key.key_id
            || key.public_key() != message.key.public_key
        {
            return Err(Error::KeyMismatch);
        }
        let mut h = Sha3_384::new();
        h.update(b"AEVOTUM/VAULT_POP_REVIEW/v1\0");
        h.update(state.endpoint().execution_digest.as_bytes());
        h.update(encode_key_pop(&message).map_err(|_| Error::Intent)?);
        let proof_id = Digest::from_bytes(h.finalize().into());
        let description = format!(
            "Target key registration (proof of possession)\nChain ID: {}\nTrusted genesis: {}\nVerified endpoint: {}\nSubject: {}\nOperation: {:?}\nIntent ID: {}\nTarget digest: {}\nTarget epoch: {}\nRecovery fingerprint: {}\nRecovery threshold: {} of {}\nDelay (local heights): {}\nExact fee: {}\nKey purpose: {:?}\nMember: {}\nSuite: {}\nKey fingerprint: {}\nProof ID: {}\n",
            hex(&binding.chain_id),
            binding.genesis,
            state.endpoint(),
            message.subject_id,
            intent.intent().purpose,
            intent.id(),
            message.target_digest,
            epoch,
            fingerprint,
            descriptor.recovery_policy.threshold,
            descriptor.recovery_policy.participants.len(),
            descriptor.delay_blocks,
            intent.intent().exact_fee,
            binding.role,
            hex(&binding.participant),
            key.suite() as u16,
            key.id(),
            proof_id
        );
        Ok(Self {
            message,
            key,
            description,
            proof_id,
        })
    }
    pub fn description(&self) -> &str {
        &self.description
    }
    pub fn confirm_and_prove(self, approval: &str) -> Result<Vec<u8>> {
        if approval != format!("PROVE {}", self.proof_id) {
            return Err(Error::Confirmation);
        }
        let signature = self.key.prove(&self.message)?;
        let proof = Witness {
            role: self.message.target_role,
            participant_id: self.message.participant_id,
            suite: self.message.key.suite,
            key_id: self.key.id(),
            signature,
        };
        encode_witnesses(&WitnessSet {
            authorization: vec![],
            key_pop: vec![proof],
        })
        .map_err(|_| Error::Proofs)
    }
}

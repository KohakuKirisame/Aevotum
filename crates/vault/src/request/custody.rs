use super::{MAX_RESPONSE_BYTES, ReviewedRequest, hex};
use crate::{
    Error, Result,
    core::*,
    evidence::VerifiedEvidence,
    keystore::BoundKey,
    wire::{Reader, write_blob},
};
use aevotum_sdk::policy;
use sha3::{Digest as Hash, Sha3_384};
use std::collections::BTreeSet;

const RESPONSE_MAGIC: &[u8] = b"AEVOTUM/VAULT_MEMBER/v1\n";

impl ReviewedRequest {
    pub fn approval_text(&self) -> String {
        format!("SIGN {}", self.id())
    }
    pub fn confirm(&self, answer: &str) -> Result<ConfirmedRequest<'_>> {
        if answer != self.approval_text() {
            return Err(Error::Confirmation);
        }
        Ok(ConfirmedRequest(self))
    }

    fn member(&self, id: [u8; 32]) -> Result<&Participant> {
        self.signing_policy()
            .participants
            .iter()
            .find(|p| p.participant_id == id)
            .ok_or(Error::Member)
    }
    /// Each file must contain one complete member. The shared reducer then
    /// verifies every ordinary signature, every PoP and the transition at this endpoint.
    pub fn assemble(&self, files: &[&[u8]]) -> Result<Vec<u8>> {
        if files.is_empty() || files.len() > self.signing_policy().participants.len() {
            return Err(Error::Threshold);
        }
        let mut witnesses = self.0.target_proofs().clone();
        let mut members = BTreeSet::new();
        for file in files {
            if file.len() > MAX_RESPONSE_BYTES {
                return Err(Error::Limit);
            }
            let mut r = Reader(file);
            r.magic(RESPONSE_MAGIC)?;
            if Digest::from_bytes(r.fixed()?) != self.id() {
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
                        || w.role != self.signing_policy().purpose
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
            .snapshot()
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
        let reference = &self.intent().intent().authorization_refs[0];
        let chain = &self.intent().intent().context;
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
        out.extend_from_slice(request.id().as_bytes());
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

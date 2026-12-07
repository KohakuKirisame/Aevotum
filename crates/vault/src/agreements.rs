//! Offline document delivery and approval. Private keys never leave a BoundKey.
use crate::{
    Error, Result,
    keystore::{BoundKey, Cost, MIN_NEW_PASSWORD_BYTES, cipher, validate_password},
    wire::Reader,
};
use aes_gcm::AeadInOut;
use aevotum_sdk::{
    agreements::{self as app, Capacity, Opening, Reviewed},
    core::*,
};
use std::fmt::Write;
use zeroize::{Zeroize, Zeroizing};
const MAGIC: &[u8] = b"AEVOTUM/PRIVATE_AGREEMENT_DELIVERY/v1\n";
pub const MAX_DELIVERY_BYTES: usize = app::MAX_OPENING_BYTES + 128;

pub struct PrivateDocuments(Opening);
impl PrivateDocuments {
    pub fn opening(&self) -> &Opening {
        &self.0
    }
}
impl Drop for PrivateDocuments {
    fn drop(&mut self) {
        self.0.blind.zeroize();
        for f in &mut self.0.files {
            f.data.zeroize();
            f.name.zeroize();
            f.media_type.zeroize();
        }
    }
}

pub fn blind_documents(files: Vec<app::Document>) -> Result<PrivateDocuments> {
    let mut blind = [0; 32];
    getrandom::fill(&mut blind).map_err(|_| Error::Entropy)?;
    let private = PrivateDocuments(Opening { blind, files });
    private.0.commitment().map_err(|_| Error::Format)?;
    Ok(private)
}

pub fn seal(doc: &Opening, password: &[u8]) -> Result<Vec<u8>> {
    validate_password(password, MIN_NEW_PASSWORD_BYTES)?;
    let mut buffer = Zeroizing::new(doc.encode().map_err(|_| Error::Format)?);
    let cost = Cost::DEFAULT;
    let mut salt = [0u8; 16];
    let mut nonce = [0u8; 12];
    getrandom::fill(&mut salt).map_err(|_| Error::Entropy)?;
    getrandom::fill(&mut nonce).map_err(|_| Error::Entropy)?;
    let mut out = MAGIC.to_vec();
    out.extend([1, 0x13, 1]);
    for n in [cost.memory_kib, cost.passes, cost.lanes] {
        out.extend(n.to_be_bytes());
    }
    out.extend(salt);
    out.extend(nonce);
    out.extend((buffer.len() as u32).to_be_bytes());
    let tag = cipher(password, &salt, cost.params()?)?
        .encrypt_inout_detached((&nonce).into(), &out, buffer.as_mut_slice().into())
        .map_err(|_| Error::Unlock)?;
    out.extend_from_slice(&buffer);
    out.extend_from_slice(&tag);
    Ok(out)
}
pub fn unseal(input: &[u8], password: &[u8]) -> Result<PrivateDocuments> {
    if input.len() > MAX_DELIVERY_BYTES {
        return Err(Error::Limit);
    }
    let mut r = Reader(input);
    r.magic(MAGIC)?;
    if r.fixed::<3>()? != [1, 0x13, 1] {
        return Err(Error::Unsupported);
    }
    let cost = Cost {
        memory_kib: u32::from_be_bytes(r.fixed()?),
        passes: u32::from_be_bytes(r.fixed()?),
        lanes: u32::from_be_bytes(r.fixed()?),
    };
    let params = cost.params()?;
    let salt = r.fixed()?;
    let nonce: [u8; 12] = r.fixed()?;
    let len = u32::from_be_bytes(r.fixed()?) as usize;
    if len > app::MAX_OPENING_BYTES {
        return Err(Error::Limit);
    }
    let header = input.len() - r.0.len();
    let ciphertext = r.take(len)?;
    let tag: [u8; 16] = r.fixed()?;
    r.end()?;
    validate_password(password, 1)?;
    let mut buffer = Zeroizing::new(ciphertext.to_vec());
    cipher(password, &salt, params)?
        .decrypt_inout_detached(
            (&nonce).into(),
            &input[..header],
            buffer.as_mut_slice().into(),
            (&tag).into(),
        )
        .map_err(|_| Error::Unlock)?;
    Ok(PrivateDocuments(
        Opening::decode(&buffer).map_err(|_| Error::Format)?,
    ))
}
pub fn approval(request: &Reviewed<'_>, id: SubjectId, capacity: Capacity) -> Result<String> {
    request
        .signer(id, capacity)
        .map_err(|_| Error::KeyMismatch)?;
    let mut binding = request
        .intent()
        .id()
        .map_err(|_| Error::Intent)?
        .as_bytes()
        .to_vec();
    binding.extend(id.as_bytes());
    binding.push(capacity as u8);
    Ok(format!(
        "SIGN {}",
        app::tagged_digest(b"AEVOTUM/AGREEMENT_APPROVAL/v1", &binding)
    ))
}
pub fn review(request: &Reviewed<'_>, documents: &Opening) -> Result<String> {
    let i = request.intent();
    if documents.commitment().map_err(|_| Error::Format)? != i.commitment {
        return Err(Error::ReviewMismatch);
    }
    let mut text = format!(
        "Round {} · valid heights {}–{} · exact fee {}\n",
        i.round, i.valid_from, i.expires, i.exact_fee
    );
    for f in &documents.files {
        use sha3::{Digest as Hash, Sha3_384};
        writeln!(
            text,
            "\n{} · {} · {} bytes",
            f.name,
            f.media_type,
            f.data.len()
        )
        .unwrap();
        if f.media_type.starts_with("text/")
            && f.data.len() <= 4096
            && let Ok(s) = std::str::from_utf8(&f.data)
        {
            writeln!(text, "Document text (quoted): {s:?}").unwrap();
        }
        writeln!(
            text,
            "File SHA3-384 {}",
            crate::request::hex(&Sha3_384::digest(&f.data))
        )
        .unwrap();
    }
    writeln!(
        text,
        "\nAgreement {}\nApplication {}\nProposal {}\nPrevious {}\nCommitment {}",
        crate::request::hex(&i.agreement_id),
        crate::request::hex(&i.namespace),
        i.id().map_err(|_| Error::Intent)?,
        i.previous
            .map_or_else(|| "first round".into(), |d| d.to_string()),
        i.commitment
    )
    .unwrap();
    for p in &i.parties {
        writeln!(
            text,
            "Role {} · subject {} · epoch {} · action nonce {} · policy {}",
            p.role,
            p.authority.subject_id,
            p.authority.auth_epoch,
            p.authority.sequence,
            p.authority.policy_digest
        )
        .unwrap();
    }
    writeln!(
        text,
        "Fee payer {} · exact fee {} · spend nonce {}",
        i.payer.subject_id, i.exact_fee, i.payer.sequence
    )
    .unwrap();
    Ok(text)
}
pub fn sign(
    request: &Reviewed<'_>,
    documents: &Opening,
    id: SubjectId,
    capacity: Capacity,
    answer: &str,
    keys: &[BoundKey],
) -> Result<Vec<u8>> {
    review(request, documents)?;
    if answer != approval(request, id, capacity)? {
        return Err(Error::Confirmation);
    }
    let (reference, policy) = request
        .signer(id, capacity)
        .map_err(|_| Error::KeyMismatch)?;
    let state = request.history().state();
    let binding = keys.first().ok_or(Error::Member)?.binding();
    let genesis = if capacity == Capacity::Party {
        app::key_scope(state.ledger().chain().genesis_digest, state.namespace())
    } else {
        state.ledger().chain().genesis_digest
    };
    if binding.chain_id != state.ledger().chain().chain_id
        || binding.genesis != genesis
        || binding.subject != id
        || binding.role != reference.purpose
        || binding.epoch != reference.auth_epoch
        || keys.iter().any(|k| k.binding() != binding)
    {
        return Err(Error::KeyMismatch);
    }
    let member = policy
        .participants
        .iter()
        .find(|m| m.participant_id == binding.participant)
        .ok_or(Error::Member)?;
    if keys.len() != member.all_of.len()
        || member.all_of.iter().any(|k| {
            !keys
                .iter()
                .any(|s| s.suite() == k.suite && s.id() == k.key_id)
        })
    {
        return Err(Error::Member);
    }
    let (message, domain) = match capacity {
        Capacity::Party => (request.intent().encode(), app::RECORD_CONTEXT),
        Capacity::Sponsor => (request.intent().fee_message(), app::FEE_CONTEXT),
    };
    let message = message.map_err(|_| Error::Intent)?;
    let mut votes = Vec::new();
    for key in keys {
        votes.push(Witness {
            role: binding.role,
            participant_id: binding.participant,
            suite: key.suite(),
            key_id: key.id(),
            signature: key.sign_agreement(&message, domain)?,
        });
    }
    votes.sort_by_key(Witness::sort_key);
    request
        .response(id, capacity, &votes)
        .map_err(|_| Error::Proofs)
}

/// Human-reviewed component for establishing or replacing an existing agreement signing policy.
pub struct PolicyApproval<'a> {
    key: &'a BoundKey,
    message: Vec<u8>,
    domain: &'static [u8],
    description: String,
}
impl PolicyApproval<'_> {
    pub fn description(&self) -> &str {
        &self.description
    }
    pub fn phrase(&self) -> String {
        format!("SIGN {}", app::tagged_digest(self.domain, &self.message))
    }
    pub fn confirm(self, answer: &str) -> Result<Witness> {
        if self.phrase() != answer {
            return Err(Error::Confirmation);
        }
        Ok(Witness {
            role: self.key.binding().role,
            participant_id: self.key.binding().participant,
            suite: self.key.suite(),
            key_id: self.key.id(),
            signature: self.key.sign_agreement(&self.message, self.domain)?,
        })
    }
}
fn registered_component<'a>(p: &'a Policy, key: &BoundKey) -> Result<&'a KeyRequirement> {
    p.participants
        .iter()
        .find(|m| m.participant_id == key.binding().participant)
        .and_then(|m| {
            m.all_of.iter().find(|k| {
                k.suite == key.suite() && k.key_id == key.id() && k.public_key == key.public_key()
            })
        })
        .ok_or(Error::KeyMismatch)
}
pub fn opening_approval<'a>(
    g: &app::Genesis,
    root: Digest,
    base: &aevotum_sdk::evidence::VerifiedEvidence,
    key: &'a BoundKey,
) -> Result<PolicyApproval<'a>> {
    let b = key.binding();
    let endpoint = base.endpoint();
    if g.anchor().map_err(|_| Error::Format)? != root
        || base.state().chain().genesis_digest != g.base_genesis
        || (
            endpoint.event_count,
            endpoint.height,
            endpoint.execution_digest,
        ) != (g.base_events, g.base_height, g.base_end)
        || b.genesis != app::key_scope(g.base_genesis, g.namespace)
        || b.chain_id != base.state().chain().chain_id
        || b.role != AuthorityPurpose::AgreementSign
    {
        return Err(Error::KeyMismatch);
    }
    let account = base.state().account(b.subject).ok_or(Error::KeyMismatch)?;
    if account.authority.auth_epoch != b.epoch
        || account.authority.status != aevotum_sdk::policy::AuthorityStatus::Active
    {
        return Err(Error::KeyMismatch);
    }
    let p = &g
        .authorities
        .iter()
        .find(|(id, _)| *id == b.subject)
        .ok_or(Error::Member)?
        .1;
    let digest = policy_digest(p).map_err(|_| Error::Proofs)?;
    let message = app::proof_message(
        root,
        root,
        b.subject,
        digest,
        b.participant,
        registered_component(p, key)?,
    )
    .map_err(|_| Error::Proofs)?;
    Ok(PolicyApproval {
        key,
        message,
        domain: app::POP_CONTEXT,
        description: format!(
            "AGREEMENT_KEY_POP · initial registration\nRoot {root}\nSubject {} · epoch {}\nPolicy {digest} · key {}",
            b.subject,
            b.epoch,
            key.id()
        ),
    })
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum RotationRole {
    Current,
    Recovery,
    NewKey,
}
pub fn rotation_approval<'a>(
    history: &app::History<'_>,
    r: &app::Rotation,
    role: RotationRole,
    key: &'a BoundKey,
) -> Result<PolicyApproval<'a>> {
    let state = history.state();
    state
        .review_rotation(r)
        .map_err(|_| Error::ReviewMismatch)?;
    let subject = r.current.subject_id;
    let b = key.binding();
    let (p, epoch, genesis, domain) = match role {
        RotationRole::Current => (
            state
                .policy(subject, AuthorityPurpose::AgreementSign)
                .map_err(|_| Error::Member)?,
            r.current.auth_epoch,
            app::key_scope(state.ledger().chain().genesis_digest, state.namespace()),
            app::ROTATE_CONTEXT,
        ),
        RotationRole::Recovery => (
            state
                .policy(subject, AuthorityPurpose::Recovery)
                .map_err(|_| Error::Member)?,
            r.recovery.auth_epoch,
            state.ledger().chain().genesis_digest,
            app::RECOVERY_CONTEXT,
        ),
        RotationRole::NewKey => (
            &r.next,
            r.current.auth_epoch.checked_add(1).ok_or(Error::Limit)?,
            app::key_scope(state.ledger().chain().genesis_digest, state.namespace()),
            app::POP_CONTEXT,
        ),
    };
    if b.subject != subject
        || b.epoch != epoch
        || b.genesis != genesis
        || b.role != p.purpose
        || b.chain_id != state.ledger().chain().chain_id
    {
        return Err(Error::KeyMismatch);
    }
    let component = registered_component(p, key)?;
    let target = policy_digest(&r.next).map_err(|_| Error::Format)?;
    let message = if role == RotationRole::NewKey {
        app::proof_message(
            r.root,
            r.id().map_err(|_| Error::Format)?,
            subject,
            target,
            b.participant,
            component,
        )
    } else {
        r.encode()
    }
    .map_err(|_| Error::Format)?;
    Ok(PolicyApproval {
        key,
        message,
        domain,
        description: format!(
            "{}\nSubject {subject} · current epoch {}\nOld policy {} · approved target {target}\nValidity {}–{}",
            std::str::from_utf8(domain).map_err(|_| Error::Format)?,
            r.current.auth_epoch,
            r.current.policy_digest,
            r.valid_from,
            r.expires
        ),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn generation_scope_precedes_enrollment_and_separates_applications() {
        let base = Digest::from_bytes([32; 48]);
        let namespace = [8; 32];
        let scope = app::key_scope(base, namespace);
        assert_ne!(scope, app::key_scope(base, [9; 32]));
        assert_ne!(
            scope,
            app::key_scope(Digest::from_bytes([31; 48]), namespace)
        );
        let binding = crate::keystore::Binding {
            chain_id: [1; 32],
            genesis: scope,
            subject: SubjectId::from_bytes([3; 48]),
            role: AuthorityPurpose::AgreementSign,
            epoch: 0,
            participant: [4; 32],
        };
        let generated = BoundKey::generate(binding, Suite::MlDsa65).unwrap();
        let data = generated.seal(b"public-test-password").unwrap();
        let restored = crate::keystore::LockedKey::parse(&data)
            .unwrap()
            .unlock(b"public-test-password")
            .unwrap();
        assert_eq!(generated.id(), restored.id());
        assert_eq!(binding, restored.binding());
    }
    #[test]
    fn private_delivery_checks_cost_before_unlock_and_authenticates_all_bytes() {
        let open = Opening {
            blind: [7; 32],
            files: vec![app::Document {
                name: "terms.txt".into(),
                media_type: "text/plain".into(),
                data: b"private sample terms".to_vec(),
            }],
        };
        let password = b"public test password";
        let encrypted = seal(&open, password).unwrap();
        assert!(!encrypted.windows(20).any(|s| s == b"private sample terms"));
        assert_ne!(encrypted, seal(&open, password).unwrap());
        assert_eq!(
            unseal(&encrypted, password)
                .unwrap()
                .opening()
                .commitment()
                .unwrap(),
            open.commitment().unwrap()
        );
        let mut bad = encrypted.clone();
        bad[MAGIC.len() + 3..MAGIC.len() + 7].copy_from_slice(&u32::MAX.to_be_bytes());
        assert_eq!(unseal(&bad, b"").err(), Some(Error::KdfLimit));
        let mut bad = encrypted.clone();
        bad[MAGIC.len() + 15] ^= 1;
        assert_eq!(unseal(&bad, password).err(), Some(Error::Unlock));
        assert_eq!(unseal(&encrypted, b"wrong").err(), Some(Error::Unlock));
        assert!(unseal(&encrypted[..encrypted.len() - 1], password).is_err());
    }
}

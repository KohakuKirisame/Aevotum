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
        "Agreement {} · round {}\nApplication {}\nProposal {}\nPrevious {}\nDocument {}\nValid heights {}–{}\n",
        crate::request::hex(&i.agreement_id),
        i.round,
        crate::request::hex(&i.namespace),
        i.id().map_err(|_| Error::Intent)?,
        i.previous
            .map_or_else(|| "first round".into(), |d| d.to_string()),
        i.commitment,
        i.valid_from,
        i.expires
    );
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
    for f in &documents.files {
        use sha3::{Digest as Hash, Sha3_384};
        writeln!(
            text,
            "{} · {} · {} bytes · {}",
            f.name,
            f.media_type,
            f.data.len(),
            crate::request::hex(&Sha3_384::digest(&f.data))
        )
        .unwrap();
        if f.media_type.starts_with("text/")
            && f.data.len() <= 4096
            && let Ok(s) = std::str::from_utf8(&f.data)
        {
            writeln!(text, "Document text (quoted): {s:?}").unwrap();
        }
    }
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
        state.root()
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

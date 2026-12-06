//! PUBLIC SYNTHETIC test inputs for the recovery demo. Only the known test payment key is used.
#[path = "support/input.rs"]
mod input;

use aevotum_sdk::{
    core::*,
    evidence,
    policy::{execution::Outcome, local_log},
    signing::SecretKey,
    verify_signature,
};
use input::read_bounded;
use std::{error::Error, fs, io::Write, path::Path};
type Result<T> = std::result::Result<T, Box<dyn Error>>;

fn write_new(path: &Path, data: &[u8]) -> Result<()> {
    fs::File::create_new(path)?.write_all(data)?;
    Ok(())
}

fn witnesses(begin: &Path, approved: &Path, spend: &Path, dest: &Path) -> Result<()> {
    let begin = decode_intent(&read_bounded(begin, MAX_INTENT_BYTES)?)?;
    let spend = decode_intent(&read_bounded(spend, MAX_INTENT_BYTES)?)?;
    let mut combined = decode_witnesses(&read_bounded(approved, MAX_OPERATION_BYTES)?)?;
    if combined.authorization.len() != 4 || combined.key_pop.len() != 7 {
        return Err("expected a complete synthetic dual-member BEGIN".into());
    }
    // Each retained component is genuine, but they belong to different incomplete members.
    let second = combined.authorization[2].participant_id;
    combined
        .authorization
        .retain(|w| (w.participant_id == second) == (w.suite == Suite::SlhDsaSha2_192s));
    if combined.authorization.len() != 2
        || combined.authorization[0].participant_id == combined.authorization[1].participant_id
    {
        return Err("unexpected synthetic member layout".into());
    }
    fs::create_dir(dest)?;
    write_new(
        &dest.join("split-members.cbor"),
        &encode_witnesses(&combined)?,
    )?;

    // The test holder can sign a spending operation. Possession of this key also
    // produces a genuine signature over BEGIN, without granting a recovery vote.
    let key = SecretKey::from_seed(Suite::MlDsa65, &[11; 32])?;
    let payment = |intent: &CanonicalIntent, domain: &[u8]| -> Result<Witness> {
        let public = key.public_key();
        let signature = key.sign_deterministic(intent.as_bytes(), domain)?;
        verify_signature(
            key.suite() as u16,
            &public,
            intent.as_bytes(),
            domain,
            &signature,
        )?;
        Ok(Witness {
            role: AuthorityPurpose::Spend,
            participant_id: [1; 32],
            suite: key.suite(),
            key_id: key_id(key.suite(), &public)?,
            signature,
        })
    };
    combined.authorization = vec![payment(&begin, SIGNING_CONTEXT)?];
    write_new(
        &dest.join("payment-only.cbor"),
        &encode_witnesses(&combined)?,
    )?;
    let wrong = WitnessSet {
        authorization: vec![payment(&spend, KEY_POP_CONTEXT)?],
        key_pop: vec![],
    };
    write_new(&dest.join("wrong-domain.cbor"), &encode_witnesses(&wrong)?)?;
    Ok(())
}

fn transplant(bundle: &Path, donor: &Path) -> Result<()> {
    // Replace a rejected payment receipt with a genuinely accepted receipt for the
    // identical command and index on another synthetic history. Its record hash is valid.
    let data = read_bounded(bundle, evidence::MAX_BUNDLE_BYTES)?;
    let (header, bytes) = data
        .split_at_checked(evidence::HEADER_BYTES)
        .ok_or("short evidence")?;
    let mut original = local_log::decode(bytes)?;
    let other = local_log::decode(&read_bounded(donor, local_log::MAX_LOG_BYTES)?)?;
    let old = original.events.last_mut().ok_or("empty recipient")?;
    let new = other.events.last().ok_or("empty donor")?;
    if old.index != new.index
        || old.command != new.command
        || !matches!(old.outcome, Outcome::Rejected(_))
        || !new.outcome.accepted()
    {
        return Err("expected opposite outcomes for the same payment and index".into());
    }
    *old = new.clone();
    let journal = local_log::encode(
        &original.genesis,
        &original.genesis_witnesses,
        &original.events,
        original.terminal,
    )?;
    let mut output = std::io::stdout().lock();
    output.write_all(&header[..header.len() - 4])?;
    output.write_all(&u32::try_from(journal.len())?.to_be_bytes())?;
    output.write_all(&journal)?;
    Ok(())
}

fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    match args.as_slice() {
        [cmd, begin, approved, spend, dest] if cmd == "witnesses" => witnesses(
            Path::new(begin),
            Path::new(approved),
            Path::new(spend),
            Path::new(dest),
        ),
        [cmd, bundle, donor] if cmd == "receipt" => transplant(Path::new(bundle), Path::new(donor)),
        _ => Err("expected synthetic witnesses or receipt inputs".into()),
    }
}

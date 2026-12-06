//! File exchange and human approval for the offline signer.
use aevotum_vault::{
    self as vault, Error, Result,
    core::*,
    evidence::{self, ExpectedEndpoint, VerificationContext},
    files::read_keyfile,
    keystore::{Binding, BoundKey, LockedKey},
    request::{self, ReviewedRequest},
    terminal::Terminal,
};
use std::path::Path;

fn read(path: &str, max: usize) -> Result<Vec<u8>> {
    vault::files::read_exchange(Path::new(path), max)
}
fn write_new(path: &str, data: &[u8]) -> Result<()> {
    super::local::publish(Path::new(path), data, None).map_err(|_| Error::Io)
}
fn fixed_hex<const N: usize>(text: &str) -> Result<[u8; N]> {
    if text.len() != N * 2
        || !text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(Error::Format);
    }
    let mut bytes = [0u8; N];
    for (i, b) in bytes.iter_mut().enumerate() {
        *b = u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).map_err(|_| Error::Format)?;
    }
    Ok(bytes)
}
fn trust(anchor: &str, endpoint: &str) -> Result<VerificationContext> {
    Ok(VerificationContext {
        trusted_genesis: Digest::from_bytes(fixed_hex(anchor)?),
        expected_endpoint: endpoint
            .parse::<ExpectedEndpoint>()
            .map_err(|_| Error::Format)?,
    })
}
fn reviewed(path: &str, anchor: &str, endpoint: &str) -> Result<ReviewedRequest> {
    let context = trust(anchor, endpoint)?;
    ReviewedRequest::open(&read(path, request::MAX_REQUEST_BYTES)?, context)
}
pub(super) fn run(args: &[String]) -> Result<()> {
    let args = args.iter().map(String::as_str).collect::<Vec<_>>();
    match args.as_slice() {
        [
            "keygen",
            chain,
            genesis,
            subject,
            role,
            epoch,
            member,
            suite,
            out,
        ] => {
            let role = match *role {
                "spend" => AuthorityPurpose::Spend,
                "recovery" => AuthorityPurpose::Recovery,
                _ => return Err(Error::Unsupported),
            };
            let suite = match *suite {
                "1" => Suite::MlDsa65,
                "2" => Suite::SlhDsaSha2_192s,
                _ => return Err(Error::Unsupported),
            };
            let number = epoch.parse::<u64>().map_err(|_| Error::Format)?;
            if number.to_string() != *epoch {
                return Err(Error::Format);
            }
            let binding = Binding {
                chain_id: fixed_hex(chain)?,
                genesis: Digest::from_bytes(fixed_hex(genesis)?),
                subject: SubjectId::from_bytes(fixed_hex(subject)?),
                role,
                epoch: number,
                participant: fixed_hex(member)?,
            };
            let password = Terminal::open()?.new_password()?;
            let key = BoundKey::generate(binding, suite)?;
            write_new(out, &key.seal(&password)?)?;
            println!("key_id={}", key.id());
        }
        ["import" | "backup", input, out] => {
            let bytes = read_keyfile(Path::new(input))?;
            let locked = LockedKey::parse(&bytes)?;
            let mut tty = Terminal::open()?;
            let key = locked.unlock(&tty.password("Key password: ")?)?;
            let password = tty.new_password()?;
            write_new(out, &key.seal(&password)?)?;
            println!("key_id={}", key.id());
        }
        ["public", input, out] => {
            let bytes = read_keyfile(Path::new(input))?;
            let locked = LockedKey::parse(&bytes)?;
            let key = locked.unlock(&Terminal::open()?.password("Key password: ")?)?;
            write_new(out, &key.public_key())?;
            println!("key_id={}", key.id());
        }
        ["prove", intent, bundle, genesis, endpoint, input, out] => {
            let bytes = read_keyfile(Path::new(input))?;
            let locked = LockedKey::parse(&bytes)?;
            let context = trust(genesis, endpoint)?;
            let canonical =
                decode_intent(&read(intent, MAX_INTENT_BYTES)?).map_err(|_| Error::Intent)?;
            let verified = evidence::verify(&read(bundle, evidence::MAX_BUNDLE_BYTES)?, context)
                .map_err(|_| Error::Evidence)?;
            let mut tty = Terminal::open()?;
            let key = locked.unlock(&tty.password("Key password: ")?)?;
            let proof = request::Registration::review(&canonical, &verified, &key)?;
            tty.display(proof.description())?;
            let answer =
                tty.approval("Type PROVE followed by a space and the full proof ID, or cancel: ")?;
            write_new(out, &proof.confirm_and_prove(&answer)?)?;
            println!("key_proof_written");
        }
        ["merge-pops", out, files @ ..] if (1..=MAX_WITNESSES).contains(&files.len()) => {
            let mut remaining = MAX_OPERATION_BYTES;
            let mut proofs = WitnessSet::default();
            for path in files {
                let bytes = read(path, remaining.min(request::MAX_RESPONSE_BYTES))?;
                remaining -= bytes.len();
                let mut part = decode_witnesses(&bytes).map_err(|_| Error::Proofs)?;
                if !part.authorization.is_empty() || part.key_pop.len() != 1 {
                    return Err(Error::Proofs);
                }
                proofs.key_pop.append(&mut part.key_pop);
            }
            proofs.key_pop.sort_by_key(Witness::sort_key);
            write_new(out, &encode_witnesses(&proofs).map_err(|_| Error::Proofs)?)?;
            println!("target_proofs_collected");
        }
        ["request", intent, proofs, bundle, anchor, endpoint, out] => {
            let context = trust(anchor, endpoint)?;
            let intent = read(intent, MAX_INTENT_BYTES)?;
            let proofs = read(proofs, MAX_OPERATION_BYTES - intent.len())?;
            let bundle = read(bundle, evidence::MAX_BUNDLE_BYTES)?;
            let bytes = request::export(&intent, &proofs, &bundle, context)?;
            write_new(out, &bytes)?;
            println!("request_exported");
        }
        ["inspect", path, anchor, endpoint] => {
            let request = reviewed(path, anchor, endpoint)?;
            println!("{}Request ID: {}", request.review(), request.id());
        }
        ["sign", path, anchor, endpoint, out, packages @ ..]
            if (1..=MAX_KEYS_PER_PARTICIPANT).contains(&packages.len()) =>
        {
            let packages = packages
                .iter()
                .map(|p| read_keyfile(Path::new(p)))
                .collect::<Result<Vec<_>>>()?;
            let locked = packages
                .iter()
                .map(|b| LockedKey::parse(b))
                .collect::<Result<Vec<_>>>()?;
            let request = reviewed(path, anchor, endpoint)?;
            let mut tty = Terminal::open()?;
            tty.display(&request.review())?;
            let mut keys = Vec::new();
            for component in locked {
                keys.push(component.unlock(&tty.password("Key password: ")?)?);
            }
            let member = request.check_keys(&keys)?;
            tty.display(&format!("Signing member: {}\n", request::hex(&member)))?;
            for key in &keys {
                tty.display(&format!(
                    "Suite {} key fingerprint: {}\n",
                    key.suite() as u16,
                    key.id()
                ))?;
            }
            tty.display(&format!("Request ID: {}\n", request.id()))?;
            let approved = request.confirm(&tty.approval(
                "Type SIGN followed by a space and the full request ID, or cancel: ",
            )?)?;
            write_new(out, &approved.sign(&keys)?)?;
            println!("member_response_written");
        }
        ["assemble", path, anchor, endpoint, out, files @ ..]
            if (1..=MAX_PARTICIPANTS).contains(&files.len()) =>
        {
            let responses = files
                .iter()
                .map(|p| read(p, request::MAX_RESPONSE_BYTES))
                .collect::<Result<Vec<_>>>()?;
            let slices = responses.iter().map(Vec::as_slice).collect::<Vec<_>>();
            let request = reviewed(path, anchor, endpoint)?;
            write_new(out, &request.assemble(&slices)?)?;
            println!("witnesses_written intent_id={}", request.intent().id());
        }
        _ => return Err(vault::Error::Unsupported),
    }
    Ok(())
}

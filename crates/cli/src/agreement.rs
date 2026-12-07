use aevotum_sdk::{agreements as app, core::*};
use aevotum_vault::{
    agreements as vault,
    files::{read_agreement_file, read_keyfile},
    keystore::LockedKey,
    terminal::Terminal,
};
use std::path::Path;
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
const USAGE: &str = "agreement history HISTORY ANCHOR END | verify HISTORY ANCHOR END RECORD [PRIVATE.agdoc] | seal OUT.agdoc NAME MIME FILE [...] | propose HISTORY ANCHOR END ID ROLE SUBJECT ROLE SUBJECT PAYER EXPIRY PRIVATE OUT.agreq | review REQUEST ANCHOR END PRIVATE | sign REQUEST ANCHOR END PRIVATE party|sponsor SUBJECT OUT.agsig KEY [KEY] | register REQUEST ANCHOR END OUT.agledger RESPONSE [...]";
fn read(p: &str, cap: usize) -> Result<Vec<u8>> {
    Ok(read_agreement_file(Path::new(p), cap)?)
}
fn write(p: &str, data: &[u8]) -> Result<()> {
    super::local::publish(Path::new(p), data, None).map_err(|_| "OUTPUT_UNAVAILABLE".into())
}
fn hex<const N: usize>(t: &str) -> Result<[u8; N]> {
    decode_lower_hex(t).ok_or("INVALID_IDENTIFIER".into())
}
fn subject(t: &str) -> Result<SubjectId> {
    Ok(SubjectId::from_bytes(hex(t)?))
}
fn u64_value(t: &str) -> Result<u64> {
    let v: u64 = t.parse()?;
    if v.to_string() != t {
        return Err("INVALID_INTEGER".into());
    }
    Ok(v)
}
fn documents(p: &str, tty: &mut Terminal) -> Result<vault::PrivateDocuments> {
    let bytes = read(p, vault::MAX_DELIVERY_BYTES)?;
    Ok(vault::unseal(
        &bytes,
        &tty.password("Document password: ")?,
    )?)
}
fn selected<'a>(history: &'a [u8], anchor: &str, end: &str) -> Result<app::History<'a>> {
    Ok(app::verify(history, app::Trust::from_text(anchor, end)?)?)
}
fn print_trust(trust: app::Trust) {
    println!(
        r#"{{"profile":"agreement-replay-v1","trusted_genesis":"{}","expected_endpoint":"{}"}}"#,
        trust.genesis, trust.endpoint
    );
}
pub fn run(args: &[String]) -> Result<()> {
    let args: Vec<_> = args.iter().map(String::as_str).collect();
    match args.as_slice() {
        ["--help"] | ["-h"] => println!("{USAGE}"),
        ["history", p, anchor, end] => {
            let bytes = read(p, app::MAX_HISTORY_BYTES)?;
            let h = selected(&bytes, anchor, end)?;
            print_trust(h.trust());
            for r in h.state().records() {
                println!("{} {} {}", r.digest, r.intent.round, r.height);
            }
        }
        ["verify", p, anchor, end, record, rest @ ..] if rest.len() <= 1 => {
            let bytes = read(p, app::MAX_HISTORY_BYTES)?;
            let h = selected(&bytes, anchor, end)?;
            let doc = rest
                .first()
                .map(|p| documents(p, &mut Terminal::open()?))
                .transpose()?;
            let report = h.report(
                Digest::from_bytes(hex(record)?),
                doc.as_ref().map(|d| d.opening()),
            )?;
            println!("{}", report.to_json());
            if report.document != "matched" {
                return Err("DOCUMENT_NOT_VERIFIED".into());
            }
        }
        ["seal", out, files @ ..]
            if !files.is_empty() && files.len().is_multiple_of(3) && files.len() <= 48 =>
        {
            let mut docs = vec![];
            let mut remaining = app::MAX_DOCUMENT_BYTES;
            for f in files.as_chunks::<3>().0 {
                let data = read(f[2], remaining)?;
                remaining -= data.len();
                docs.push(app::Document {
                    name: f[0].into(),
                    media_type: f[1].into(),
                    data,
                });
            }
            let doc = vault::blind_documents(docs)?;
            let mut tty = Terminal::open()?;
            let encrypted = vault::seal(doc.opening(), &tty.new_password()?)?;
            write(out, &encrypted)?;
            println!("{}", doc.opening().commitment()?);
        }
        [
            "propose",
            p,
            anchor,
            end,
            id,
            role_a,
            a,
            role_b,
            b,
            payer,
            expires,
            private,
            out,
        ] => {
            let bytes = read(p, app::MAX_HISTORY_BYTES)?;
            let h = selected(&bytes, anchor, end)?;
            let doc = documents(private, &mut Terminal::open()?)?;
            let intent = h.state().propose(
                hex(id)?,
                doc.opening().commitment()?,
                [
                    (u64_value(role_a)?.try_into()?, subject(a)?),
                    (u64_value(role_b)?.try_into()?, subject(b)?),
                ],
                subject(payer)?,
                u64_value(expires)?,
            )?;
            write(out, &app::export_request(&h, &intent)?)?;
            println!("{}", intent.id()?);
        }
        ["review", p, anchor, end, private] => {
            let bytes = read(p, app::MAX_REQUEST_BYTES)?;
            let r = app::review_request(&bytes, app::Trust::from_text(anchor, end)?)?;
            let mut tty = Terminal::open()?;
            let doc = documents(private, &mut tty)?;
            tty.display(&vault::review(&r, doc.opening())?)?;
        }
        ["sign", p, anchor, end, private, role, id, out, paths @ ..]
            if (1..=MAX_KEYS_PER_PARTICIPANT).contains(&paths.len()) =>
        {
            let bytes = read(p, app::MAX_REQUEST_BYTES)?;
            let r = app::review_request(&bytes, app::Trust::from_text(anchor, end)?)?;
            let capacity = match *role {
                "party" => app::Capacity::Party,
                "sponsor" => app::Capacity::Sponsor,
                _ => return Err("INVALID_CAPACITY".into()),
            };
            let id = subject(id)?;
            let mut tty = Terminal::open()?;
            let doc = documents(private, &mut tty)?;
            tty.display(&vault::review(&r, doc.opening())?)?;
            tty.display(&format!("Signing capacity: {capacity:?} · subject {id}\n"))?;
            let confirmation = vault::approval(&r, id, capacity)?;
            let answer = tty.approval(&format!("Type {confirmation} to sign: "))?;
            if answer != confirmation {
                return Err("CONFIRMATION".into());
            }
            let mut keys = Vec::new();
            for path in paths {
                let data = read_keyfile(Path::new(path))?;
                let locked = LockedKey::parse(&data)?;
                keys.push(locked.unlock(&tty.password("Key password: ")?)?);
            }
            write(
                out,
                &vault::sign(&r, doc.opening(), id, capacity, &answer, &keys)?,
            )?;
        }
        ["register", p, anchor, end, out, paths @ ..]
            if !paths.is_empty() && paths.len() <= MAX_WITNESSES =>
        {
            let bytes = read(p, app::MAX_REQUEST_BYTES)?;
            let r = app::review_request(&bytes, app::Trust::from_text(anchor, end)?)?;
            let mut remaining = MAX_OPERATION_BYTES;
            let mut files = vec![];
            for p in paths {
                let f = read(p, remaining)?;
                remaining -= f.len();
                files.push(f);
            }
            let event = r.collect(&files.iter().map(Vec::as_slice).collect::<Vec<_>>())?;
            let (history, trust) = r.history().append(&event)?;
            write(out, &history)?;
            print_trust(trust);
        }
        _ => return Err(USAGE.into()),
    }
    Ok(())
}

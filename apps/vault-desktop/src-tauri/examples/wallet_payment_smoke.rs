//! Public synthetic wallet integration fixture. The known seed and passphrase
//! are for the repository's test identities only.
use aevotum_sdk::{core::*, request::hex, signing::SecretKey};
use aevotum_vault::{
    files::read_exchange,
    keystore::{Binding, BoundKey},
};
use aevotum_vault_desktop::{
    custody::{Action, Custody, Slot, save_new},
    wallet::{Pin, Wallet},
};
use serde_json::{Value, json};
use std::{io::Write, path::Path};
use zeroize::Zeroizing;
type R<T> = Result<T, Box<dyn std::error::Error>>;
const SYNTHETIC_PASSWORD: &str = "public-synthetic-demo-passphrase";

fn bytes(p: &Path, n: usize) -> R<Vec<u8>> {
    Ok(read_exchange(p, n)?)
}
fn create(file: &Path) -> R<(CanonicalIntent, SubjectId)> {
    let c = decode_intent(&bytes(file, MAX_INTENT_BYTES)?)?;
    let Payload::Create(a) = &c.intent().payload else {
        return Err("public test identity required".into());
    };
    let subject = a.subject_id;
    Ok((c, subject))
}
fn subjects(dir: &Path) -> R<Value> {
    Ok(
        json!({"sender":create(&dir.join("create.cbor"))?.1.to_string(),"recipient":create(&dir.join("bootstrap.cbor"))?.1.to_string()}),
    )
}
fn fixtures(raw: &Path, out: &Path) -> R<()> {
    let funded: Value = serde_json::from_slice(&bytes(&raw.join("funded.json"), 8192)?)?;
    let field = |k: &str| funded[k].as_str().ok_or("missing network field");
    let pin = Pin {
        network: field("network")?.to_owned(),
        chain_id: field("chain_id")?.to_owned(),
        genesis: field("genesis")?.to_owned(),
        header_height: funded["header_height"]
            .as_u64()
            .ok_or("missing header height")?
            .to_string(),
        app_hash: field("app_hash")?.to_owned(),
    };
    let save = |name: &str, ext: &str, v: &Value| -> R<()> {
        save_new(&out.join(name), ext, &serde_json::to_vec_pretty(v)?)?;
        Ok(())
    };
    save("wallet-pin.json", "json", &serde_json::to_value(pin)?)?;
    let meta = hex(&bytes(&raw.join("meta-funded.proof"), 26_000)?);
    let public = subjects(raw)?;
    save("subjects.json", "json", &public)?;
    for (name, carrier) in [("sender", "create.cbor"), ("recipient", "bootstrap.cbor")] {
        let proof = bytes(&raw.join(format!("{name}-funded.proof")), 26_000)?;
        let c = bytes(&raw.join(carrier), MAX_INTENT_BYTES)?;
        save(
            &format!("{name}.avproof"),
            "avproof",
            &json!({"meta_proof":meta,"account_proof":hex(&proof),"authority_intent":hex(&c)}),
        )?;
    }
    let (c, subject) = create(&raw.join("create.cbor"))?;
    let key = BoundKey::new(
        Binding {
            chain_id: c.intent().context.chain_id,
            genesis: c.intent().context.genesis_digest,
            subject,
            role: AuthorityPurpose::Spend,
            epoch: 0,
            participant: [1; 32],
        },
        SecretKey::from_seed(Suite::MlDsa65, &[11; 32])?,
    )?;
    let data = key.seal(SYNTHETIC_PASSWORD.as_bytes())?;
    let mut options = std::fs::OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .write(true)
        .create_new(true)
        .open(out.join("sender.avkey"))?;
    file.write_all(&data)?;
    file.sync_all()?;
    Ok(())
}
enum Operation {
    Export,
    InspectExport,
}
fn exercise(dir: &Path, output: &Path, amount: &str, expiry: &str, mode: Operation) -> R<Value> {
    let s: Value = serde_json::from_slice(&bytes(&dir.join("subjects.json"), 1024)?)?;
    let sender = s["sender"].as_str().ok_or("sender")?;
    let recipient = s["recipient"].as_str().ok_or("recipient")?;
    let mut wallet = Wallet::default();
    let pin = wallet.load_pin(&dir.join("wallet-pin.json"))?;
    let account = wallet.verify(sender, &dir.join("sender.avproof"))?;
    wallet.verify(recipient, &dir.join("recipient.avproof"))?;
    let draft = wallet.prepare(sender, recipient, amount, expiry)?;
    let state = match mode {
        Operation::InspectExport => {
            let tx = bytes(output, aevotum_sdk::client::n1::transaction::MAX_BYTES)?;
            let (intent, witnesses) = aevotum_sdk::client::n1::transaction::split(&tx)?;
            if decode_intent(intent)?.id().to_string() != draft.intent_id {
                return Err("export does not match independently prepared intent".into());
            }
            decode_witnesses(witnesses)?;
            "existing_transaction"
        }
        Operation::Export => {
            let mut custody = Custody::default();
            wallet.stage_payment(&mut custody);
            custody.select(Slot::N1Key, &dir.join("sender.avkey"))?;
            let preview = custody.prepare(Action::N1Payment, Zeroizing::default(), "", "")?;
            if !preview.summary.contains(&draft.intent_id) || !preview.summary.contains(recipient) {
                return Err("review mismatch".into());
            }
            let approved = custody.execute(
                &preview.ticket,
                preview.confirmation,
                vec![Zeroizing::new(SYNTHETIC_PASSWORD.to_string())],
                output,
            )?;
            approved.state
        }
    };
    Ok(
        json!({"state":state,"intent":draft.intent_id,"sender":sender,"recipient":recipient,"balance":account.balance,
        "amount":amount,"fee":N0_SPEND_FEE,"nonce":account.spend_nonce,"header_height":pin.header_height,"app_hash":pin.app_hash}),
    )
}
fn run() -> R<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    match args.as_slice() {
        [cmd, pin, bundle, subject] if cmd == "--inspect" => {
            let mut wallet = Wallet::default();
            wallet.load_pin(Path::new(pin))?;
            println!("{}", serde_json::to_string(&wallet.verify(subject, Path::new(bundle))?)?);
        }
        [cmd, raw] if cmd == "--subjects" => println!("{}", subjects(Path::new(raw))?),
        [cmd, raw, out] if cmd == "--fixtures" => fixtures(Path::new(raw), Path::new(out))?,
        [cmd, dir, out, amount, expires] if cmd == "--sign-fixtures" || cmd == "--check-export" => {
            let mode=if cmd=="--check-export" {Operation::InspectExport} else {Operation::Export};
            println!("{}", exercise(Path::new(dir), Path::new(out), amount, expires,mode)?);
        }
        [raw, out, amount, expires] => {
            let temp = tempfile::tempdir()?;
            fixtures(Path::new(raw), temp.path())?;
            println!("{}", exercise(temp.path(), Path::new(out), amount, expires,Operation::Export)?);
        }
        _ => return Err("usage: wallet_payment_smoke DIR OUTPUT.n1tx AMOUNT EXPIRY | --subjects AUTHORITIES | --fixtures RAW OUTPUT | --inspect PIN BUNDLE SUBJECT | --sign-fixtures/--check-export INPUTS TRANSACTION AMOUNT EXPIRY".into())
    }
    Ok(())
}
fn main() {
    if let Err(err) = run() {
        eprintln!("{err}");
        std::process::exit(2);
    }
}

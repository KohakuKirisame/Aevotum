//! PUBLIC SYNTHETIC provisioning for the file-exchange demo. This process
//! builds public intents from the recovery members' exported public keys.
#[allow(dead_code)]
#[path = "../../sdk/examples/generate_policy_fixtures.rs"]
mod synthetic;

use aevotum_sdk::core::*;
use aevotum_vault::{
    keystore::{Binding, BoundKey},
    terminal::Terminal,
};
use std::{
    error::Error,
    fs::{self, OpenOptions},
    io::{Read, Write},
    path::Path,
};
type Result<T> = std::result::Result<T, Box<dyn Error>>;

fn fixture(name: &str) -> Result<Vec<u8>> {
    Ok(fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../policy/tests/fixtures")
            .join(name),
    )?)
}
fn put(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut options = OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}
fn target_proofs(
    intent: &CanonicalIntent,
    target: Digest,
    subject: SubjectId,
    payment: &Policy,
    recovery: &RecoveryDescriptor,
    keys: &synthetic::Keys,
) -> Result<Vec<u8>> {
    let (key_pop, _) = synthetic::pops(
        &intent.intent().context,
        subject,
        Digest::from_bytes(*intent.id().as_bytes()),
        target,
        payment,
        recovery,
        keys,
    );
    Ok(encode_witnesses(&WitnessSet {
        authorization: vec![],
        key_pop,
    })?)
}
fn write_begin(
    dir: &Path,
    template: &Intent,
    account: &Create,
    keys: &synthetic::Keys,
    name: &str,
) -> Result<CanonicalIntent> {
    let mut intent = template.clone();
    intent.authorization_refs[0].policy_digest =
        policy_digest(&account.recovery_descriptor.recovery_policy)?;
    let Payload::RecoveryBegin(b) = &mut intent.payload else {
        return Err("expected BEGIN".into());
    };
    b.current_recovery_commitment = account.recovery_commitment;
    if name == "alternate" {
        b.next_recovery_descriptor.registration_salt[0] ^= 1;
        b.next_recovery_commitment = recovery_commitment(
            &intent.context.chain_id,
            b.subject_id,
            &b.next_recovery_descriptor,
        )?;
    }
    b.target_digest = target_digest(
        b.subject_id,
        1,
        &b.next_payment_policy,
        &b.next_recovery_descriptor,
        b.next_recovery_commitment,
    )?;
    let signed = encode_intent(&intent)?;
    let Payload::RecoveryBegin(b) = &signed.intent().payload else {
        unreachable!()
    };
    let proofs = target_proofs(
        &signed,
        b.target_digest,
        b.subject_id,
        &b.next_payment_policy,
        &b.next_recovery_descriptor,
        keys,
    )?;
    put(&dir.join(format!("{name}.cbor")), signed.as_bytes())?;
    put(&dir.join(format!("{name}-pops.cbor")), &proofs)?;
    Ok(signed)
}

fn main() -> Result<()> {
    let root = std::env::args_os()
        .nth(1)
        .ok_or("expected a new synthetic output directory")?;
    let root = Path::new(&root);
    fs::create_dir(root)?;
    let public = root.join("public");
    fs::create_dir(&public)?;
    let backups = root.join("backups");
    fs::create_dir(&backups)?;
    for name in [
        "bootstrap.cbor",
        "genesis-witnesses.cbor",
        "transitions/fund-1000.cbor",
        "transitions/fund-1000-witnesses.cbor",
        "transitions/spend-new-0.cbor",
    ] {
        put(
            &public.join(Path::new(name).file_name().unwrap()),
            &fixture(name)?,
        )?;
    }
    let mut create = decode_intent(&fixture("create.cbor")?)?.intent().clone();
    let chain = create.context.clone();
    let Payload::Create(account) = &mut create.payload else {
        return Err("expected CREATE".into());
    };
    let public_keys = std::env::args_os()
        .nth(2)
        .ok_or("expected public registration keys directory")?;
    let (_, mut recovery, current_keys) = synthetic::configuration(11, 0);
    for (i, member) in recovery.recovery_policy.participants.iter_mut().enumerate() {
        for required in &mut member.all_of {
            let path = Path::new(&public_keys).join(format!(
                "member-{}-suite-{}.pub",
                i + 1,
                required.suite as u16
            ));
            let size = required.suite.public_key_bytes();
            let mut pk = Vec::new();
            fs::File::open(path)?
                .take(size as u64 + 1)
                .read_to_end(&mut pk)?;
            required.key_id = key_id(required.suite, &pk)?;
            required.public_key = pk;
        }
    }
    account.recovery_commitment =
        recovery_commitment(&chain.chain_id, account.subject_id, &recovery)?;
    account.recovery_descriptor = recovery;
    let subject = account.subject_id;
    let created = encode_intent(&create)?;
    let Payload::Create(account) = &created.intent().payload else {
        unreachable!()
    };
    put(&public.join("create.cbor"), created.as_bytes())?;
    let template = decode_intent(&fixture("transitions/begin.cbor")?)?;
    let (_, _, next_keys) = synthetic::configuration(111, 1);
    let begin = write_begin(&public, template.intent(), account, &next_keys, "begin")?;
    write_begin(&public, template.intent(), account, &next_keys, "alternate")?;
    let mut complete = decode_intent(&fixture("transitions/complete.cbor")?)?
        .intent()
        .clone();
    let Payload::RecoveryComplete(c) = &mut complete.payload else {
        unreachable!()
    };
    c.begin_intent_id = begin.id();
    put(
        &public.join("complete.cbor"),
        encode_intent(&complete)?.as_bytes(),
    )?;
    put(
        &public.join("empty.cbor"),
        &encode_witnesses(&WitnessSet::default())?,
    )?;
    put(&public.join("prefix.steps"),b"height 1\napply create.cbor create-pops.cbor\nheight 2\napply fund-1000.cbor fund-1000-witnesses.cbor\nheight 10\n")?;

    let mut tty = Terminal::open()?;
    // Only the two published synthetic payment seeds are known here. The six
    // freshly generated recovery keys stay in their individual key files.
    for (epoch, keys) in [(0, current_keys), (1, next_keys)] {
        let binding = Binding {
            chain_id: chain.chain_id,
            genesis: chain.genesis_digest,
            subject,
            role: AuthorityPurpose::Spend,
            epoch,
            participant: [1; 32],
        };
        let payment_key = keys
            .into_iter()
            .next()
            .ok_or("missing synthetic payment key")?;
        let key = BoundKey::new(binding, payment_key)?;
        tty.display(&format!("Synthetic package payment-epoch-{epoch}\n"))?;
        put(
            &backups.join(format!("payment-epoch-{epoch}.avkey")),
            &key.seal(&tty.new_password()?)?,
        )?;
    }
    println!("Synthetic public requests and payment fixtures written.");
    Ok(())
}

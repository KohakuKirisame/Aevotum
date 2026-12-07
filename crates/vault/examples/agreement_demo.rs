//! PUBLIC SYNTHETIC testing only. All keys and passwords in this example are predictable.
use aevotum_sdk::{
    agreements as app,
    core::*,
    evidence,
    policy::{
        self, Registry,
        execution::{Command, ExecutionState, Submission},
        local_log,
    },
    signing::{self, SecretKey},
};
use aevotum_vault::{
    agreements as vault,
    keystore::{Binding, BoundKey, LockedKey},
    request,
};
use serde_json::{Value, json};
use std::{
    env, fs,
    io::Write,
    path::{Path, PathBuf},
    time::Instant,
};
type R<T> = Result<T, Box<dyn std::error::Error>>;
const PASSWORD: &[u8] = b"public-synthetic-demo-passphrase";
const ID: [u8; 32] = [77; 32];
const NS: [u8; 32] = [42; 32];
fn public_files() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../policy/tests/fixtures")
}
fn put(dir: &Path, name: &str, data: &[u8]) -> R<()> {
    let mut op = fs::OpenOptions::new();
    op.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        op.mode(0o600);
    }
    let mut f = op.open(dir.join(name))?;
    f.write_all(data)?;
    Ok(())
}
fn save(dir: &Path, name: &str, value: Value) -> R<()> {
    put(dir, name, &serde_json::to_vec_pretty(&value)?)
}
fn cp(t: app::Trust) -> Value {
    json!({"trusted_genesis":t.genesis.to_string(),"expected_endpoint":t.endpoint.to_string()})
}
fn trust(dir: &Path, file: &str) -> R<app::Trust> {
    let v: Value = serde_json::from_slice(&fs::read(dir.join(file))?)?;
    Ok(app::Trust::from_text(
        v["trusted_genesis"].as_str().unwrap(),
        v["expected_endpoint"].as_str().unwrap(),
    )?)
}
fn fixture(name: &str) -> R<Vec<u8>> {
    Ok(fs::read(public_files().join(name))?)
}
#[derive(Clone, Copy)]
struct Group {
    member: u8,
    first: u8,
    dual: bool,
}
impl Group {
    fn keys(self) -> R<Vec<SecretKey>> {
        let mut keys = vec![];
        for (i, s) in [Suite::MlDsa65, Suite::SlhDsaSha2_192s]
            .into_iter()
            .take(if self.dual { 2 } else { 1 })
            .enumerate()
        {
            keys.push(SecretKey::from_seed(
                s,
                &vec![self.first + i as u8; signing::seed_bytes(s)],
            )?);
        }
        Ok(keys)
    }
    fn participant(self) -> R<Participant> {
        Ok(Participant {
            participant_id: [self.member; 32],
            all_of: self
                .keys()?
                .iter()
                .map(|k| {
                    let pk = k.public_key();
                    Ok(KeyRequirement {
                        suite: k.suite(),
                        key_id: key_id(k.suite(), &pk)?,
                        public_key: pk,
                    })
                })
                .collect::<R<_>>()?,
        })
    }
    fn votes(self, role: AuthorityPurpose, msg: &[u8], domain: &[u8]) -> R<Vec<Witness>> {
        self.keys()?
            .iter()
            .map(|k| {
                Ok(Witness {
                    role,
                    participant_id: [self.member; 32],
                    suite: k.suite(),
                    key_id: key_id(k.suite(), &k.public_key())?,
                    signature: k.sign_deterministic(msg, domain)?,
                })
            })
            .collect()
    }
    fn backups(self, dir: &Path, prefix: &str, binding: Binding) -> R<()> {
        for (i, key) in self.keys()?.into_iter().enumerate() {
            put(
                dir,
                &format!("{prefix}-{i}.avkey"),
                &BoundKey::new(binding, key)?.seal(PASSWORD)?,
            )?;
        }
        Ok(())
    }
}
const A: Group = Group {
    member: 8,
    first: 41,
    dual: true,
};
const B: Group = Group {
    member: 9,
    first: 51,
    dual: false,
};
const NEXT: Group = Group {
    member: 10,
    first: 61,
    dual: true,
};
const PAY: Group = Group {
    member: 1,
    first: 11,
    dual: false,
};
const COLD: [Group; 2] = [
    Group {
        member: 2,
        first: 12,
        dual: true,
    },
    Group {
        member: 3,
        first: 14,
        dual: true,
    },
];
fn app_policy(group: Group) -> R<Policy> {
    Ok(Policy {
        policy_version: 1,
        purpose: AuthorityPurpose::AgreementSign,
        threshold: 1,
        participants: vec![group.participant()?],
    })
}
fn pops(group: Group, subject: SubjectId, p: &Policy, root: Digest, op: Digest) -> R<Vec<Witness>> {
    group
        .keys()?
        .iter()
        .zip(&p.participants[0].all_of)
        .map(|(key, k)| {
            let member = [group.member; 32];
            let msg = app::proof_message(root, op, subject, policy_digest(p)?, member, k)?;
            Ok(Witness {
                role: AuthorityPurpose::AgreementSign,
                participant_id: member,
                suite: k.suite,
                key_id: k.key_id,
                signature: key.sign_deterministic(&msg, app::POP_CONTEXT)?,
            })
        })
        .collect()
}
fn base() -> R<(Vec<u8>, evidence::VerificationContext, SubjectId, SubjectId)> {
    let bootstrap = decode_intent(&fixture("bootstrap.cbor")?)?;
    let Payload::Create(create) = &bootstrap.intent().payload else {
        return Err("invalid synthetic bootstrap".into());
    };
    let genesis = encode_genesis(&GenesisConfig {
        chain_id: bootstrap.intent().context.chain_id,
        bootstrap: (**create).clone(),
    })?;
    let witnesses = fixture("genesis-witnesses.cbor")?;
    let g = decode_genesis(&genesis)?;
    let anchor = genesis_digest(&g)?;
    assert_eq!(
        anchor.to_string(),
        "23a499137752ee08769112a3bec5ebb5451079be32c5c24ce80ab9008ab3f10907d8db0714f270666bf8829f14a258a8"
    );
    let verified =
        policy::verify_genesis(&g, anchor, &decode_witnesses(&witnesses)?, MAX_WITNESSES)?;
    let registry = Registry::n0_v1()?;
    let mut state = ExecutionState::from_genesis(&verified, &registry)?;
    let mut events = vec![];
    let create = fixture("create.cbor")?;
    let c = decode_intent(&create)?;
    let Payload::Create(created) = &c.intent().payload else {
        unreachable!()
    };
    for cmd in [
        Command::AdvanceHeight(1),
        Command::Submit(Submission::capture(
            &create,
            &fixture("create-witnesses.cbor")?,
        )),
        Command::AdvanceHeight(2),
        Command::Submit(Submission::capture(
            &fixture("transitions/fund-1000.cbor")?,
            &fixture("transitions/fund-1000-witnesses.cbor")?,
        )),
        Command::AdvanceHeight(10),
    ] {
        let s = state.execute(cmd, &registry)?;
        assert!(s.receipt.outcome.accepted());
        events.push(s.receipt);
        state = s.next;
    }
    let log = local_log::encode(&genesis, &witnesses, &events, state.summary()?)?;
    let e = evidence::export(&log, anchor)?;
    Ok((
        e.bytes().to_vec(),
        evidence::VerificationContext {
            trusted_genesis: anchor,
            expected_endpoint: e.endpoint(),
        },
        created.subject_id,
        g.bootstrap.subject_id,
    ))
}
fn doc(revision: u8) -> app::Opening {
    app::Opening{blind:[90+revision;32],files:vec![
    app::Document{name:"agreement.txt".into(),media_type:"text/plain".into(),data:format!("Synthetic delivery agreement, version {revision}. Both parties approve this exact text.").into_bytes()},
    app::Document{name:"schedule.txt".into(),media_type:"text/plain".into(),data:format!("Delivery batch {revision}").into_bytes()}]}
}
const PLAIN_RECEIPT: &[u8] = b"AEVOTUM/COMMITMENT_ARCHIVE/v1\n";
fn plain_receipt(commitment: Digest, height: u64) -> R<Vec<u8>> {
    Ok(app::frame(
        PLAIN_RECEIPT,
        &[
            &NS,
            &ID,
            &1u64.to_be_bytes(),
            &height.to_be_bytes(),
            commitment.as_bytes(),
        ],
        MAX_INTENT_BYTES,
    )?)
}
fn verify_plain(record: &[u8], pin: Digest, opening: Option<&app::Opening>) -> R<&'static str> {
    if app::tagged_digest(PLAIN_RECEIPT, record) != pin {
        return Err("ANCHOR_MISMATCH".into());
    }
    let fields = app::unframe(PLAIN_RECEIPT, record, MAX_INTENT_BYTES, 5)?;
    let [ns, id, round, height, commitment] = fields.as_slice() else {
        return Err("invalid plain receipt".into());
    };
    if *ns != NS
        || *id != ID
        || *round != 1u64.to_be_bytes()
        || height.len() != 8
        || commitment.len() != 48
    {
        return Err("invalid plain receipt".into());
    }
    Ok(match opening {
        None => "missing",
        Some(open) if open.commitment()?.as_bytes() == *commitment => "matched",
        Some(_) => "mismatch",
    })
}
fn prepare(dir: &Path) -> R<()> {
    fs::create_dir(dir)?;
    let (base, ctx, a, b) = base()?;
    let pa = app_policy(A)?;
    let pb = app_policy(B)?;
    let mut authorities = [(a, pa.clone()), (b, pb.clone())];
    authorities.sort_by_key(|r| r.0);
    let g = app::Genesis {
        base_genesis: ctx.trusted_genesis,
        base_events: ctx.expected_endpoint.event_count,
        base_height: ctx.expected_endpoint.height,
        base_end: ctx.expected_endpoint.execution_digest,
        namespace: NS,
        authorities,
    };
    let root = g.anchor()?;
    let mut proof = [vec![], vec![]];
    for (i, (id, p)) in g.authorities.iter().enumerate() {
        proof[i] = pops(if *id == a { A } else { B }, *id, p, root, root)?;
    }
    let (history, t) = app::opening(&g, &base, &proof)?;
    let checked = app::verify(&history, t)?;
    let state = checked.state();
    let chain = state.ledger().chain();
    let scope = app::key_scope(ctx.trusted_genesis, NS);
    for (group, name, subject, role, epoch, genesis) in [
        (A, "party-a", a, AuthorityPurpose::AgreementSign, 0, scope),
        (B, "party-b", b, AuthorityPurpose::AgreementSign, 0, scope),
        (NEXT, "a-next", a, AuthorityPurpose::AgreementSign, 1, scope),
        (
            PAY,
            "sponsor",
            b,
            AuthorityPurpose::Spend,
            0,
            ctx.trusted_genesis,
        ),
        (
            COLD[0],
            "cold-a",
            a,
            AuthorityPurpose::Recovery,
            0,
            ctx.trusted_genesis,
        ),
        (
            COLD[1],
            "cold-b",
            a,
            AuthorityPurpose::Recovery,
            0,
            ctx.trusted_genesis,
        ),
    ] {
        group.backups(
            dir,
            name,
            Binding {
                chain_id: chain.chain_id,
                genesis,
                subject,
                role,
                epoch,
                participant: [group.member; 32],
            },
        )?;
    }
    put(dir, "opening.aggen", &g.encode()?)?;
    let authenticated = evidence::verify(&base, ctx)?;
    for prefix in ["party-a-0", "party-a-1", "party-b-0"] {
        let keys = read_keys(dir, &[prefix])?;
        let review = vault::opening_approval(&g, root, &authenticated, &keys[0])?;
        let phrase = review.phrase();
        let proof = review.confirm(&phrase)?;
        put(
            dir,
            &format!("enroll-{prefix}.agproof"),
            &app::encode_votes(&[proof])?,
        )?;
    }
    let first = doc(1);
    let second = doc(2);
    let plain = plain_receipt(first.commitment()?, state.ledger().height())?;
    put(dir, "plain-commitment.receipt", &plain)?;
    put(
        dir,
        "plain-anchor.pin",
        app::tagged_digest(PLAIN_RECEIPT, &plain).as_bytes(),
    )?;
    let intent = state.propose(ID, first.commitment()?, [(1, a), (2, b)], b, 40)?;
    put(dir, "opening.agledger", &history)?;
    save(dir, "agreement-checkpoint.json", cp(t))?;
    put(
        dir,
        "round-1.agreq",
        &app::export_request(&checked, &intent)?,
    )?;
    put(dir, "round-1.agdoc", &vault::seal(&first, PASSWORD)?)?;
    put(dir, "round-2.agdoc", &vault::seal(&second, PASSWORD)?)?;
    put(dir, "base.evidence", &base)?;
    save(
        dir,
        "n0-checkpoint.json",
        json!({"trusted_genesis":ctx.trusted_genesis.to_string(),"expected_endpoint":ctx.expected_endpoint.to_string()}),
    )?;
    let spend = fixture("transitions/spend-10.cbor")?;
    let payment_request = request::export(
        &spend,
        &encode_witnesses(&WitnessSet::default())?,
        &base,
        ctx,
    )?;
    put(dir, "payment.avreq", &payment_request)?;
    PAY.backups(
        dir,
        "spend",
        Binding {
            chain_id: chain.chain_id,
            genesis: ctx.trusted_genesis,
            subject: a,
            role: AuthorityPurpose::Spend,
            epoch: 0,
            participant: [1; 32],
        },
    )?;
    let begin = fixture("begin.cbor")?;
    let mut witnesses = decode_witnesses(&fixture("begin-witnesses.cbor")?)?;
    witnesses.authorization.clear();
    let req = request::export(&begin, &encode_witnesses(&witnesses)?, &base, ctx)?;
    put(dir, "recovery.avreq", &req)?;
    let r = request::ReviewedRequest::open(&req, ctx)?;
    let mut responses = vec![];
    for name in ["cold-a", "cold-b"] {
        let keys = read_keys(dir, &[&format!("{name}-0"), &format!("{name}-1")])?;
        let sig = r.confirm(&r.approval_text())?.sign(&keys)?;
        put(dir, &format!("{name}.avsig"), &sig)?;
        responses.push(sig);
    }
    let assembled = r.assemble(&responses.iter().map(Vec::as_slice).collect::<Vec<_>>())?;
    let pending = app::extend_recovery(
        &base,
        ctx,
        &[Command::Submit(Submission::capture(&begin, &assembled))],
    )?;
    put(dir, "fixture-pending.evidence", pending.bytes())?;
    let pending_ctx = evidence::VerificationContext {
        trusted_genesis: ctx.trusted_genesis,
        expected_endpoint: pending.endpoint(),
    };
    save(
        dir,
        "fixture-pending.json",
        json!({"trusted_genesis":ctx.trusted_genesis.to_string(),"expected_endpoint":pending.endpoint().to_string()}),
    )?;
    assert!(app::complete_recovery(pending.bytes(), pending_ctx, a, 29).is_err());
    let completed = app::complete_recovery(pending.bytes(), pending_ctx, a, 30)?;
    assert_eq!(
        evidence::verify(
            completed.bytes(),
            evidence::VerificationContext {
                trusted_genesis: ctx.trusted_genesis,
                expected_endpoint: completed.endpoint()
            }
        )?
        .state()
        .account(a)
        .unwrap()
        .authority
        .auth_epoch,
        1
    );
    save(
        dir,
        "subjects.json",
        json!({"a":a.to_string(),"b":b.to_string(),"first_intent":intent.id()?.to_string(),"recovery_request":r.id().to_string(),"base_height":"10","ready_height":"30"}),
    )?;
    Ok(())
}
fn read_keys(dir: &Path, names: &[&str]) -> R<Vec<BoundKey>> {
    names
        .iter()
        .map(|n| {
            Ok(LockedKey::parse(&fs::read(dir.join(format!("{n}.avkey")))?)?.unlock(PASSWORD)?)
        })
        .collect()
}
fn member(dir: &Path, who: &str, out: &Path) -> R<()> {
    let bytes = fs::read(dir.join("round-1.agreq"))?;
    let r = app::review_request(&bytes, trust(dir, "agreement-checkpoint.json")?)?;
    let documents = vault::unseal(&fs::read(dir.join("round-1.agdoc"))?, PASSWORD)?;
    let parties = &r.intent().parties;
    let (id, cap, keys) = match who {
        "a" => (
            parties[0].authority.subject_id,
            app::Capacity::Party,
            read_keys(dir, &["party-a-0", "party-a-1"])?,
        ),
        "b" => (
            parties[1].authority.subject_id,
            app::Capacity::Party,
            read_keys(dir, &["party-b-0"])?,
        ),
        "sponsor" => (
            r.intent().payer.subject_id,
            app::Capacity::Sponsor,
            read_keys(dir, &["sponsor-0"])?,
        ),
        _ => return Err("unknown synthetic signer".into()),
    };
    let sig = vault::sign(
        &r,
        documents.opening(),
        id,
        cap,
        &vault::approval(&r, id, cap)?,
        &keys,
    )?;
    let mut f = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(out)?;
    f.write_all(&sig)?;
    Ok(())
}
fn signed(i: &app::AgreementIntent, group: Group) -> R<app::Event> {
    let bytes = i.encode()?;
    Ok(app::Event::Record {
        intent: Box::new(i.clone()),
        approvals: [
            group.votes(AuthorityPurpose::AgreementSign, &bytes, app::RECORD_CONTEXT)?,
            B.votes(AuthorityPurpose::AgreementSign, &bytes, app::RECORD_CONTEXT)?,
        ],
        sponsor: PAY.votes(AuthorityPurpose::Spend, &i.fee_message()?, app::FEE_CONTEXT)?,
    })
}
fn rejected<T>(
    rows: &mut Vec<Value>,
    name: &str,
    result: std::result::Result<T, app::Failure>,
    code: &str,
) -> R<()> {
    let Err(error) = result else {
        return Err(format!("unexpected acceptance: {name}").into());
    };
    if error.code != code {
        return Err(format!("{name}: expected {code}, got {error}").into());
    }
    rows.push(json!({"case":name,"stage":error.stage,"code":error.code}));
    Ok(())
}
fn finish(dir: &Path, first_path: &Path, anchor: &str, end: &str) -> R<()> {
    let op = fs::read(dir.join("opening.agledger"))?;
    let start = trust(dir, "agreement-checkpoint.json")?;
    let base = app::verify(&op, start)?;
    let req_bytes = fs::read(dir.join("round-1.agreq"))?;
    let req = app::review_request(&req_bytes, start)?;
    let bytes = fs::read(first_path)?;
    let first_trust = app::Trust::from_text(anchor, end)?;
    let first = app::verify(&bytes, first_trust)?;
    let id = first.state().records()[0].digest;
    let i = req.intent();
    let a = i.parties[0].authority.subject_id;
    let b = i.parties[1].authority.subject_id;
    let initial = base.state();
    let next = first.state();
    let mut controls = vec![];
    let docs = doc(1);
    let amended = doc(2);
    assert_eq!(first.report(id, Some(&docs))?.document, "matched");
    assert_eq!(first.report(id, None)?.document, "missing");
    assert_eq!(first.report(id, Some(&amended))?.document, "mismatch");
    let keys = read_keys(dir, &["party-a-0", "party-a-1"])?;
    let approval = vault::approval(&req, a, app::Capacity::Party)?;
    for (name, result, code) in [
        (
            "wrong-human-confirmation",
            vault::sign(&req, &docs, a, app::Capacity::Party, "SIGN", &keys),
            "CONFIRMATION_REQUIRED",
        ),
        (
            "wrong-private-opening",
            vault::sign(&req, &amended, a, app::Capacity::Party, &approval, &keys),
            "REQUEST_MISMATCH",
        ),
        (
            "partial-key-bundle",
            vault::sign(&req, &docs, a, app::Capacity::Party, &approval, &keys[..1]),
            "MEMBER_MISMATCH",
        ),
        (
            "other-subject-key",
            vault::sign(
                &req,
                &docs,
                b,
                app::Capacity::Party,
                &vault::approval(&req, b, app::Capacity::Party)?,
                &keys,
            ),
            "KEY_MISMATCH",
        ),
    ] {
        let error = result.err().ok_or("unexpected signature")?;
        assert_eq!(error.code(), code, "{name}");
        controls.push(json!({"case":name,"stage":"custody","code":code}));
    }
    let verified_event = signed(i, A)?;
    for (name, code) in [
        ("missing-party", "POLICY_UNSATISFIED"),
        ("missing-component", "POLICY_UNSATISFIED"),
        ("duplicate-member", "DUPLICATE_WITNESS"),
        ("no-fee-consent", "POLICY_UNSATISFIED"),
        ("business-vote-as-fee", "UNEXPECTED_WITNESS"),
        ("wrong-signature", "SIGNATURE_INVALID"),
        ("wrong-fee", "FEE_MISMATCH"),
        ("changed-role", "SIGNATURE_INVALID"),
        ("foreign-namespace", "WRONG_APPLICATION"),
        ("duplicate-subject", "INVALID_POLICY"),
        ("expired", "OUTSIDE_WINDOW"),
    ] {
        let mut e = verified_event.clone();
        let app::Event::Record {
            intent,
            approvals,
            sponsor,
        } = &mut e
        else {
            unreachable!()
        };
        match name {
            "missing-party" => approvals[1].clear(),
            "missing-component" => {
                approvals[0].pop();
            }
            "duplicate-member" => {
                let v = approvals[0][0].clone();
                approvals[0].insert(0, v);
            }
            "no-fee-consent" => sponsor.clear(),
            "business-vote-as-fee" => *sponsor = approvals[1].clone(),
            "wrong-signature" => approvals[0][0].signature[0] ^= 1,
            "wrong-fee" => intent.exact_fee += 1,
            "changed-role" => intent.parties[1].role = 3,
            "foreign-namespace" => intent.namespace[0] ^= 1,
            "duplicate-subject" => intent.parties[1].authority.subject_id = a,
            "expired" => {
                intent.valid_from = 1;
                intent.expires = 2;
            }
            _ => unreachable!(),
        }
        rejected(&mut controls, name, initial.apply(&e), code)?;
    }
    for name in ["native-payment-domain", "native-fee-domain"] {
        let mut event = verified_event.clone();
        let app::Event::Record {
            intent,
            approvals,
            sponsor,
        } = &mut event
        else {
            unreachable!()
        };
        if name == "native-payment-domain" {
            approvals[0] = A.votes(
                AuthorityPurpose::AgreementSign,
                &intent.encode()?,
                SIGNING_CONTEXT,
            )?;
        } else {
            *sponsor = PAY.votes(
                AuthorityPurpose::Spend,
                &intent.fee_message()?,
                SIGNING_CONTEXT,
            )?;
        }
        rejected(
            &mut controls,
            name,
            initial.apply(&event),
            "SIGNATURE_INVALID",
        )?;
    }
    rejected(
        &mut controls,
        "duplicate-record",
        next.apply(&verified_event),
        "REVISION_MISMATCH",
    )?;
    assert_eq!(
        initial.ledger().account(b).unwrap().balance - next.ledger().account(b).unwrap().balance,
        1
    );
    let mut bounded = initial.clone();
    for h in 1..=app::MAX_EVENTS {
        bounded = bounded.apply(&app::Event::Height(initial.ledger().height() + h as u64))?;
    }
    rejected(
        &mut controls,
        "history-event-limit",
        bounded.apply(&app::Event::Height(bounded.ledger().height() + 1)),
        "EVENT_LIMIT",
    )?;
    let orig = next.ledger().account(a).unwrap().authority.clone();
    let propose =
        |state: &app::State| state.propose(ID, amended.commitment()?, [(1, a), (2, b)], b, 50);
    let stale = signed(&propose(next)?, A)?;
    let new_policy = app_policy(NEXT)?;
    let rotate = app::Rotation {
        root: start.genesis,
        current: next.reference(a, AuthorityPurpose::AgreementSign)?,
        recovery: next.reference(a, AuthorityPurpose::Recovery)?,
        next: new_policy.clone(),
        valid_from: 10,
        expires: 40,
    };
    put(dir, "rotate.agrot", &rotate.encode()?)?;
    let mut groups = [vec![], vec![], vec![]];
    for (index, role, names) in [
        (
            0,
            vault::RotationRole::Current,
            &["party-a-0", "party-a-1"][..],
        ),
        (
            1,
            vault::RotationRole::Recovery,
            &["cold-a-0", "cold-a-1", "cold-b-0", "cold-b-1"][..],
        ),
        (
            2,
            vault::RotationRole::NewKey,
            &["a-next-0", "a-next-1"][..],
        ),
    ] {
        for name in names {
            let keys = read_keys(dir, &[name])?;
            let auth = vault::rotation_approval(&first, &rotate, role, &keys[0])?;
            let phrase = auth.phrase();
            let vote = auth.confirm(&phrase)?;
            put(
                dir,
                &format!("rotate-{name}.agvote"),
                &app::encode_votes(std::slice::from_ref(&vote))?,
            )?;
            groups[index].push(vote);
        }
    }
    let [current, recovery, proofs] = groups;
    let rotation_id = rotate.id()?;
    let rotation = app::Event::Rotate {
        intent: Box::new(rotate),
        current,
        recovery,
        proofs,
    };
    for (name, code) in [
        ("rotate-without-recovery", "POLICY_UNSATISFIED"),
        ("rotate-without-old-policy", "POLICY_UNSATISFIED"),
        ("rotate-invalid-pop", "INVALID_KEY_POP"),
    ] {
        let mut e = rotation.clone();
        let app::Event::Rotate {
            current,
            recovery,
            proofs,
            ..
        } = &mut e
        else {
            unreachable!()
        };
        match name {
            "rotate-without-recovery" => recovery.truncate(2),
            "rotate-without-old-policy" => current.clear(),
            _ => proofs[0].signature[0] ^= 1,
        };
        rejected(&mut controls, name, next.apply(&e), code)?;
    }
    let (rotated, t) = first.append(&rotation)?;
    put(dir, "rotated.agledger", &rotated)?;
    save(dir, "rotated-checkpoint.json", cp(t))?;
    let rotated = app::verify(&rotated, t)?;
    assert_eq!(
        rotated
            .state()
            .ledger()
            .account(a)
            .unwrap()
            .last_authority_event_id,
        rotation_id
    );
    assert_eq!(
        rotated
            .state()
            .ledger()
            .account(a)
            .unwrap()
            .authority
            .recovery_commitment,
        orig.recovery_commitment
    );
    rejected(
        &mut controls,
        "collected-before-rotation",
        rotated.state().apply(&stale),
        "STALE_AUTHORIZATION",
    )?;
    let (advanced, t) = rotated.append(&app::Event::Height(11))?;
    let advanced = app::verify(&advanced, t)?;
    // A real N0 payment consumes the same account balance/nonce as sponsorship but leaves the business nonce alone.
    let before = advanced.state();
    let acc = before.ledger().account(b).unwrap();
    let intent = Intent {
        protocol_version: 1,
        purpose: Purpose::Spend,
        context: before.ledger().chain().clone(),
        authorization_refs: vec![before.reference(b, AuthorityPurpose::Spend)?],
        valid_from_height: 11,
        expires_at_height: 40,
        fee_payer: Some(b),
        exact_fee: N0_SPEND_FEE,
        payload: Payload::Spend(Spend {
            from_subject: b,
            to_subject: a,
            asset_id: 0,
            amount: 3,
        }),
    };
    let native = encode_intent(&intent)?;
    let w = PAY.votes(AuthorityPurpose::Spend, native.as_bytes(), SIGNING_CONTEXT)?;
    let (paid, t) = advanced.append(&app::Event::Spend {
        intent: native.as_bytes().to_vec(),
        witnesses: encode_witnesses(&WitnessSet {
            authorization: w,
            key_pop: vec![],
        })?,
    })?;
    let paid_history = app::verify(&paid, t)?;
    assert_eq!(
        paid_history.state().ledger().account(b).unwrap().balance + 4,
        acc.balance
    );
    assert_eq!(
        before
            .reference(b, AuthorityPurpose::AgreementSign)?
            .sequence,
        paid_history
            .state()
            .reference(b, AuthorityPurpose::AgreementSign)?
            .sequence
    );
    let round2 = propose(paid_history.state())?;
    assert_eq!(round2.previous, Some(id));
    let event = signed(&round2, NEXT)?;
    let mut wrong = round2.clone();
    wrong.previous = Some(Digest::from_bytes([0; 48]));
    rejected(
        &mut controls,
        "wrong-previous",
        paid_history.state().apply(&signed(&wrong, NEXT)?),
        "REVISION_MISMATCH",
    )?;
    rejected(
        &mut controls,
        "old-keys-on-new-intent",
        paid_history.state().apply(&signed(&round2, A)?),
        "UNEXPECTED_WITNESS",
    )?;
    put(
        dir,
        "revision.agreq",
        &app::export_request(&paid_history, &round2)?,
    )?;
    let (final_bytes, t) = paid_history.append(&event)?;
    put(dir, "final.agledger", &final_bytes)?;
    save(dir, "final-checkpoint.json", cp(t))?;
    let timed = Instant::now();
    let full = app::verify(&final_bytes, t)?;
    let historical = full.report(id, Some(&docs))?;
    let history_ns = timed.elapsed().as_nanos() as u64;
    let latest = full.state().records().last().unwrap().digest;
    let now = full.report(latest, Some(&amended))?;
    assert_eq!(
        (
            historical.record.intent.round,
            historical.latest_round,
            historical.current_epochs[0],
            historical.record.intent.parties[0].authority.auth_epoch
        ),
        (1, 2, 1, 0)
    );
    assert_eq!((now.record.intent.round, now.document), (2, "matched"));
    put(dir, "original-report.json", historical.to_json().as_bytes())?;
    put(dir, "revision-report.json", now.to_json().as_bytes())?;
    rejected(
        &mut controls,
        "missing-history",
        app::verify(&bytes, t),
        "EVENT_COUNT_MISMATCH",
    )?;
    let mut bad = t;
    bad.genesis = Digest::from_bytes([0; 48]);
    rejected(
        &mut controls,
        "wrong-anchor",
        app::verify(&final_bytes, bad),
        "WRONG_GENESIS",
    )?;
    bad = t;
    bad.endpoint.execution_digest = Digest::from_bytes([0; 48]);
    rejected(
        &mut controls,
        "wrong-endpoint",
        app::verify(&final_bytes, bad),
        "ENDPOINT_MISMATCH",
    )?;
    let plain = fs::read(dir.join("plain-commitment.receipt"))?;
    let pin = Digest::from_bytes(
        fs::read(dir.join("plain-anchor.pin"))?
            .try_into()
            .map_err(|_| "invalid anchor pin")?,
    );
    let timed = Instant::now();
    assert_eq!(verify_plain(&plain, pin, Some(&docs))?, "matched");
    let commitment_ns = timed.elapsed().as_nanos() as u64;
    let app::Event::Record {
        intent: stale_intent,
        approvals,
        ..
    } = &stale
    else {
        unreachable!()
    };
    let policies = [
        initial.policy(a, AuthorityPurpose::AgreementSign)?,
        initial.policy(b, AuthorityPurpose::AgreementSign)?,
    ];
    let stale_checks = app::verify_claimed_signatures(stale_intent, policies, approvals)?;
    let app::Event::Record {
        intent: original,
        approvals: original_votes,
        ..
    } = first.event(0)?
    else {
        unreachable!()
    };
    let static_bundle = app::frame(
        b"AEVOTUM/STATIC_SIGNATURES/v1\n",
        &[
            &original.encode()?,
            &encode_policy(policies[0])?,
            &encode_policy(policies[1])?,
            &app::encode_votes(&original_votes[0])?,
            &app::encode_votes(&original_votes[1])?,
        ],
        MAX_OPERATION_BYTES,
    )?;
    let timed = Instant::now();
    let parts = app::unframe(
        b"AEVOTUM/STATIC_SIGNATURES/v1\n",
        &static_bundle,
        MAX_OPERATION_BYTES,
        5,
    )?;
    let message = app::AgreementIntent::decode(parts[0])?;
    let static_policies = [
        app::decode_business_policy(parts[1])?,
        app::decode_business_policy(parts[2])?,
    ];
    let static_votes = [app::decode_votes(parts[3])?, app::decode_votes(parts[4])?];
    assert_eq!(docs.commitment()?, message.commitment);
    let checks = app::verify_claimed_signatures(
        &message,
        [&static_policies[0], &static_policies[1]],
        &static_votes,
    )?;
    let static_ns = timed.elapsed().as_nanos() as u64;
    assert_eq!(checks, stale_checks);
    let mut invalid_votes = static_votes.clone();
    invalid_votes[1][0].signature[0] ^= 1;
    rejected(
        &mut controls,
        "static-altered-signature",
        app::verify_claimed_signatures(&message, policies, &invalid_votes),
        "SIGNATURE_INVALID",
    )?;
    let mut changed_event = first.event(0)?;
    let app::Event::Record { approvals, .. } = &mut changed_event else {
        unreachable!()
    };
    approvals[1][0].signature[0] ^= 1;
    let mut raw = app::unframe(
        b"AEVOTUM/EVIDENCE/agreement-replay-v1\n",
        &bytes,
        app::MAX_HISTORY_BYTES,
        4 + app::MAX_EVENTS,
    )?;
    let changed_wire = changed_event.encode()?;
    *raw.last_mut().unwrap() = &changed_wire;
    let altered_history = app::frame(
        b"AEVOTUM/EVIDENCE/agreement-replay-v1\n",
        &raw,
        app::MAX_HISTORY_BYTES,
    )?;
    rejected(
        &mut controls,
        "imported-altered-party",
        app::verify(&altered_history, first_trust),
        "SIGNATURE_INVALID",
    )?;
    rejected(
        &mut controls,
        "truncated-evidence",
        app::verify(&final_bytes[..final_bytes.len() - 1], t),
        "MALFORMED_ENCODING",
    )?;
    let mut wrong_nonce = round2.clone();
    wrong_nonce.payer.sequence -= 1;
    rejected(
        &mut controls,
        "stale-sponsor-nonce",
        paid_history.state().apply(&signed(&wrong_nonce, NEXT)?),
        "STALE_AUTHORIZATION",
    )?;
    wrong_nonce = round2.clone();
    wrong_nonce.parties[1].authority.sequence -= 1;
    rejected(
        &mut controls,
        "stale-party-nonce",
        paid_history.state().apply(&signed(&wrong_nonce, NEXT)?),
        "STALE_AUTHORIZATION",
    )?;
    let mut drain = intent.clone();
    if let Payload::Spend(s) = &mut drain.payload {
        s.amount = acc.balance - N0_SPEND_FEE;
    }
    let drain = encode_intent(&drain)?;
    let w = PAY.votes(AuthorityPurpose::Spend, drain.as_bytes(), SIGNING_CONTEXT)?;
    let empty = before.apply(&app::Event::Spend {
        intent: drain.as_bytes().to_vec(),
        witnesses: encode_witnesses(&WitnessSet {
            authorization: w,
            key_pop: vec![],
        })?,
    })?;
    let attempt = propose(&empty)?;
    let nonce = empty.reference(a, AuthorityPurpose::AgreementSign)?;
    rejected(
        &mut controls,
        "insufficient-sponsor-balance",
        empty.apply(&signed(&attempt, NEXT)?),
        "INSUFFICIENT_BALANCE",
    )?;
    assert_eq!(empty.reference(a, AuthorityPurpose::AgreementSign)?, nonce);
    assert_eq!(empty.ledger().account(b).unwrap().balance, 0);
    assert_eq!(verify_plain(&plain, pin, None)?, "missing");
    assert_eq!(verify_plain(&plain, pin, Some(&amended))?, "mismatch");
    assert!(verify_plain(&plain, Digest::from_bytes([0; 48]), Some(&docs)).is_err());
    controls.push(json!({"case":"incorrect-ordinary-anchor","checked":true}));
    let mut changed = doc(1);
    changed.files[1].data.push(0);
    assert_ne!(changed.commitment()?, i.commitment);
    let mut reordered = doc(1);
    reordered.files.swap(0, 1);
    assert_ne!(reordered.commitment()?, i.commitment);
    let mut reblind = doc(1);
    reblind.blind[1] ^= 1;
    assert_ne!(reblind.commitment()?, i.commitment);
    let encrypted = fs::read(dir.join("round-1.agdoc"))?;
    assert!(vault::unseal(&encrypted, b"wrong password").is_err());
    let mut corrupt = encrypted.clone();
    *corrupt.last_mut().unwrap() ^= 1;
    assert!(vault::unseal(&corrupt, PASSWORD).is_err());
    for name in [
        "document-byte",
        "attachment-order",
        "blind",
        "missing-opening",
        "private-password",
        "private-tag",
    ] {
        controls.push(json!({"case":name,"checked":true}));
    }
    save(
        dir,
        "e5.json",
        json!({"profile":app::PROFILE,"first_record":id.to_string(),"revision_record":latest.to_string(),"history":cp(t),"controls":controls,"false_full_accepts":0,
      "comparison":[
          {"claim":"original after rotation","commitment":"matched","static":"signatures_valid","history":historical.document},
          {"claim":"changed attachment","commitment":"mismatch","static":"signatures_only","history":full.report(id,Some(&changed))?.document},
          {"claim":"missing private opening","commitment":"unknown","static":"signatures_only","history":full.report(id,None)?.document},
          {"claim":"precollected before rotation","commitment":"matched","static":"signatures_valid","history":"STALE_AUTHORIZATION"},
          {"claim":"missing history","commitment":"matched","static":"signatures_valid","history":"EVENT_COUNT_MISMATCH"}
      ],
      "commitment_only":{"bytes":plain.len(),"commitment_bytes":48,"trusted_pin_bytes":48,"anchor":"independent_local_receipt","elapsed_ns":commitment_ns,"document":"matched","historical_authority":"unknown"},
      "static_signatures":{"bytes":static_bundle.len(),"elapsed_ns":static_ns,"checks":checks,"stale_signatures":"valid","historical_authority":"unknown"},
      "authorized_history":{"bytes":final_bytes.len(),"elapsed_ns":history_ns,"stale_submission":"rejected","old_record":"verified","rounds":2},
      "opening_bytes":docs.encode()?.len(),"encrypted_delivery_bytes":encrypted.len(),"supply":full.state().ledger().total_supply().to_string()}),
    )?;
    Ok(())
}
fn main() -> R<()> {
    let a: Vec<_> = env::args().skip(1).collect();
    let args = a.iter().map(String::as_str).collect::<Vec<_>>();
    match args.as_slice() {
        ["key-access", file] => {
            let contents = aevotum_vault::files::read_keyfile(Path::new(file))?;
            LockedKey::parse(&contents)?;
            Ok(())
        }
        ["disclose-synthetic", n @ ("1" | "2")] => {
            std::io::stdout().write_all(&doc(n.parse()?).encode()?)?;
            Ok(())
        }
        ["recovery-state", path, anchor, end, id] => {
            let bytes = fs::read(path)?;
            let c = evidence::VerificationContext::from_text(anchor, end)?;
            let h = evidence::verify(&bytes, c)?;
            let subject = SubjectId::from_bytes(decode_lower_hex(id).ok_or("invalid subject")?);
            let a = h.state().account(subject).ok_or("unknown subject")?;
            println!(
                "{}",
                json!({"subject":id,"epoch":a.authority.auth_epoch.to_string(),"height":h.state().height().to_string(),"recovery_seq":a.authority.recovery_seq.to_string(),
                "pending":a.pending.as_ref().map(|p|json!({"target":p.target_digest.to_string(),"ready":p.ready_height.to_string(),"next_payment":policy_digest(&p.next_payment_policy).unwrap().to_string()})),
                "payment":policy_digest(&a.authority.payment_policy)?.to_string(),"balance":a.balance.to_string(),"reserved_fee":a.reserved_fee.to_string()})
            );
            Ok(())
        }

        ["prepare", d] => prepare(Path::new(d)),
        ["member", d, who, out] => member(Path::new(d), who, Path::new(out)),
        ["finish", d, first, anchor, end] => finish(Path::new(d), Path::new(first), anchor, end),
        _ => Err(
            "agreement_demo prepare DIR | member DIR a|b|sponsor OUT | finish DIR FIRST ANCHOR END"
                .into(),
        ),
    }
}

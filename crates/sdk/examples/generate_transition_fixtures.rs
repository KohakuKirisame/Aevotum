//! PUBLIC SYNTHETIC transition regression inputs. All seeds are known test data.
//! Never use these keys for assets, real identities, or secrets.
#[allow(dead_code)]
#[path = "generate_policy_fixtures.rs"]
mod synthetic;

use aevotum_sdk::core::*;
use std::path::Path;
use synthetic::{Keys, configuration, ordinary, pops, save};

fn write_operation(directory: &Path, name: &str, intent: &Intent, witnesses: &WitnessSet) {
    save(
        directory,
        &format!("{name}.cbor"),
        encode_intent(intent).unwrap().as_bytes(),
    );
    save(
        directory,
        &format!("{name}-witnesses.cbor"),
        &encode_witnesses(witnesses).unwrap(),
    );
}

fn begin_witnesses(
    intent: &Intent,
    current_policy: &Policy,
    current_keys: &Keys,
    target_keys: &Keys,
) -> WitnessSet {
    let canonical = encode_intent(intent).unwrap();
    let Payload::RecoveryBegin(b) = &intent.payload else {
        panic!()
    };
    let mut authorization = ordinary(&canonical, current_policy, current_keys);
    authorization.truncate(4); // Two complete participants; never partial components.
    let (key_pop, _) = pops(
        &intent.context,
        b.subject_id,
        Digest::from_bytes(*canonical.id().as_bytes()),
        b.target_digest,
        &b.next_payment_policy,
        &b.next_recovery_descriptor,
        target_keys,
    );
    WitnessSet {
        authorization,
        key_pop,
    }
}

fn complete(begin: &Intent, start_height: u64) -> Intent {
    let canonical = encode_intent(begin).unwrap();
    let Payload::RecoveryBegin(b) = &begin.payload else {
        panic!()
    };
    Intent {
        protocol_version: 1,
        purpose: Purpose::RecoveryComplete,
        context: begin.context.clone(),
        authorization_refs: vec![],
        valid_from_height: start_height + N0_RECOVERY_DELAY_BLOCKS,
        expires_at_height: u64::MAX,
        fee_payer: Some(b.subject_id),
        exact_fee: N0_RECOVERY_COMPLETE_FEE,
        payload: Payload::RecoveryComplete(RecoveryComplete {
            subject_id: b.subject_id,
            begin_intent_id: canonical.id(),
            old_auth_epoch: begin.authorization_refs[0].auth_epoch,
            consumed_recovery_seq: begin.authorization_refs[0].sequence,
            target_digest: b.target_digest,
        }),
    }
}

fn generate(directory: &Path, inputs: &Path) {
    let load = |name: &str| std::fs::read(inputs.join(name)).unwrap();
    std::fs::create_dir_all(directory).unwrap();
    let initial = decode_intent(&load("create.cbor")).unwrap();
    let bootstrap = decode_intent(&load("bootstrap.cbor")).unwrap();
    let Payload::Create(a) = &initial.intent().payload else {
        panic!()
    };
    let Payload::Create(b) = &bootstrap.intent().payload else {
        panic!()
    };
    let (payment0, recovery0, keys0) = configuration(11, 0);
    let (payment1, recovery1, keys1) = configuration(111, 1);
    let (payment2, recovery2, keys2) = configuration(211, 2);
    let chain = initial.intent().context.clone();

    for (name, from, to, epoch, nonce, amount, policy, keys) in [
        (
            "fund-1000",
            b.subject_id,
            a.subject_id,
            0,
            0,
            1000,
            &payment0,
            &keys0,
        ),
        (
            "fund-3",
            b.subject_id,
            a.subject_id,
            0,
            0,
            3,
            &payment0,
            &keys0,
        ),
        (
            "fund-4",
            b.subject_id,
            a.subject_id,
            0,
            0,
            4,
            &payment0,
            &keys0,
        ),
        (
            "fund-5",
            b.subject_id,
            a.subject_id,
            0,
            0,
            5,
            &payment0,
            &keys0,
        ),
        (
            "credit-50",
            b.subject_id,
            a.subject_id,
            0,
            1,
            50,
            &payment0,
            &keys0,
        ),
        (
            "credit-7",
            b.subject_id,
            a.subject_id,
            0,
            1,
            7,
            &payment0,
            &keys0,
        ),
        (
            "credit-2",
            b.subject_id,
            a.subject_id,
            0,
            1,
            2,
            &payment0,
            &keys0,
        ),
        (
            "spend-100",
            a.subject_id,
            b.subject_id,
            0,
            0,
            100,
            &payment0,
            &keys0,
        ),
        (
            "spend-10",
            a.subject_id,
            b.subject_id,
            0,
            0,
            10,
            &payment0,
            &keys0,
        ),
        (
            "spend-950",
            a.subject_id,
            b.subject_id,
            0,
            0,
            950,
            &payment0,
            &keys0,
        ),
        (
            "spend-995",
            a.subject_id,
            b.subject_id,
            0,
            0,
            995,
            &payment0,
            &keys0,
        ),
        (
            "spend-996",
            a.subject_id,
            b.subject_id,
            0,
            0,
            996,
            &payment0,
            &keys0,
        ),
        (
            "spend-new-0",
            a.subject_id,
            b.subject_id,
            1,
            0,
            100,
            &payment1,
            &keys1,
        ),
        (
            "spend-new-1",
            a.subject_id,
            b.subject_id,
            1,
            1,
            100,
            &payment1,
            &keys1,
        ),
        (
            "spend-stale-epoch",
            a.subject_id,
            b.subject_id,
            0,
            0,
            100,
            &payment1,
            &keys1,
        ),
        (
            "spend-generation2",
            a.subject_id,
            b.subject_id,
            2,
            1,
            1,
            &payment2,
            &keys2,
        ),
        (
            "spend-future",
            a.subject_id,
            b.subject_id,
            0,
            1,
            10,
            &payment0,
            &keys0,
        ),
        (
            "spend-nonce-max",
            a.subject_id,
            b.subject_id,
            0,
            u64::MAX,
            10,
            &payment0,
            &keys0,
        ),
        (
            "spend-amount-max",
            a.subject_id,
            b.subject_id,
            0,
            0,
            u64::MAX,
            &payment0,
            &keys0,
        ),
        (
            "spend-zero",
            a.subject_id,
            b.subject_id,
            0,
            0,
            0,
            &payment0,
            &keys0,
        ),
        (
            "spend-self",
            a.subject_id,
            a.subject_id,
            0,
            0,
            10,
            &payment0,
            &keys0,
        ),
    ] {
        let intent = Intent {
            protocol_version: 1,
            purpose: Purpose::Spend,
            context: chain.clone(),
            authorization_refs: vec![AuthorizationRef {
                subject_id: from,
                purpose: AuthorityPurpose::Spend,
                auth_epoch: epoch,
                sequence_kind: SequenceKind::SpendNonce,
                sequence: nonce,
                policy_digest: policy_digest(policy).unwrap(),
            }],
            valid_from_height: 0,
            expires_at_height: 100,
            fee_payer: Some(from),
            exact_fee: N0_SPEND_FEE,
            payload: Payload::Spend(Spend {
                from_subject: from,
                to_subject: to,
                asset_id: 0,
                amount,
            }),
        };
        let witnesses = WitnessSet {
            authorization: ordinary(&encode_intent(&intent).unwrap(), policy, keys),
            key_pop: vec![],
        };
        write_operation(directory, name, &intent, &witnesses);
        if name == "spend-10" {
            let mut window = intent.clone();
            window.valid_from_height = 3;
            window.expires_at_height = 40;
            write_operation(
                directory,
                "spend-window",
                &window,
                &WitnessSet {
                    authorization: ordinary(&encode_intent(&window).unwrap(), policy, keys),
                    key_pop: vec![],
                },
            );
        }
        if name == "spend-new-0" {
            let mut wrong = witnesses.clone();
            wrong.authorization[0].signature = keys0[0]
                .sign_intent_deterministic(&encode_intent(&intent).unwrap())
                .unwrap();
            write_operation(directory, "spend-old-key", &intent, &wrong);
        }
    }

    let begin = decode_intent(&load("begin.cbor")).unwrap().intent().clone();
    let witnesses = begin_witnesses(&begin, &recovery0.recovery_policy, &keys0, &keys1);
    write_operation(directory, "begin", &begin, &witnesses);
    write_operation(
        directory,
        "complete",
        &complete(&begin, 10),
        &WitnessSet::default(),
    );
    for (name, epoch, sequence, expires) in [
        ("begin-window", 0, 0, 40),
        ("begin-height-max", 0, 0, u64::MAX),
        ("begin-epoch-max", u64::MAX, 0, 100),
        ("begin-sequence-max", 0, u64::MAX, 100),
        ("begin-future", 0, 1, 100),
    ] {
        let mut candidate = begin.clone();
        candidate.authorization_refs[0].auth_epoch = epoch;
        candidate.authorization_refs[0].sequence = sequence;
        candidate.expires_at_height = expires;
        if name == "begin-window" {
            candidate.valid_from_height = 3;
        }
        write_operation(
            directory,
            name,
            &candidate,
            &begin_witnesses(&candidate, &recovery0.recovery_policy, &keys0, &keys1),
        );
        if name == "begin-window" {
            write_operation(
                directory,
                "complete-window",
                &complete(&candidate, 10),
                &WitnessSet::default(),
            );
        }
    }
    let mut bad = witnesses.clone();
    bad.authorization = ordinary(&encode_intent(&begin).unwrap(), &payment0, &keys0);
    write_operation(directory, "begin-payment-only", &begin, &bad);
    let mut forged = witnesses.clone();
    for witness in &mut forged.authorization {
        let attacker = keys2.iter().find(|k| k.suite() == witness.suite).unwrap();
        witness.signature = attacker
            .sign_intent_deterministic(&encode_intent(&begin).unwrap())
            .unwrap();
    }
    write_operation(directory, "begin-attacker-signatures", &begin, &forged);

    let mut second = begin.clone();
    second.authorization_refs[0].auth_epoch = 1;
    second.authorization_refs[0].sequence = 1;
    second.authorization_refs[0].policy_digest = policy_digest(&recovery1.recovery_policy).unwrap();
    let Payload::RecoveryBegin(target) = &mut second.payload else {
        panic!()
    };
    target.current_recovery_commitment =
        recovery_commitment(&chain.chain_id, a.subject_id, &recovery1).unwrap();
    target.next_payment_policy = payment2.clone();
    target.next_recovery_descriptor = recovery2.clone();
    target.next_recovery_commitment =
        recovery_commitment(&chain.chain_id, a.subject_id, &recovery2).unwrap();
    target.target_digest = target_digest(
        a.subject_id,
        2,
        &payment2,
        &recovery2,
        target.next_recovery_commitment,
    )
    .unwrap();
    write_operation(
        directory,
        "begin2",
        &second,
        &begin_witnesses(&second, &recovery1.recovery_policy, &keys1, &keys2),
    );
    write_operation(
        directory,
        "complete2",
        &complete(&second, 31),
        &WitnessSet::default(),
    );
    second.authorization_refs[0].sequence = 0;
    write_operation(
        directory,
        "begin2-replay",
        &second,
        &begin_witnesses(&second, &recovery1.recovery_policy, &keys1, &keys2),
    );

    let mut alternative = begin.clone();
    let Payload::RecoveryBegin(target) = &mut alternative.payload else {
        panic!()
    };
    target.next_payment_policy = payment2.clone();
    target.next_recovery_descriptor = recovery2.clone();
    target.next_recovery_descriptor.recovery_version = 1;
    target.next_recovery_commitment = recovery_commitment(
        &chain.chain_id,
        a.subject_id,
        &target.next_recovery_descriptor,
    )
    .unwrap();
    target.target_digest = target_digest(
        a.subject_id,
        1,
        &target.next_payment_policy,
        &target.next_recovery_descriptor,
        target.next_recovery_commitment,
    )
    .unwrap();
    write_operation(
        directory,
        "begin-alternative",
        &alternative,
        &begin_witnesses(&alternative, &recovery0.recovery_policy, &keys0, &keys2),
    );

    let mut boundary = begin.clone();
    let Payload::RecoveryBegin(target) = &mut boundary.payload else {
        panic!()
    };
    let mut current = recovery0.clone();
    current.recovery_version = u64::MAX;
    target.current_recovery_commitment =
        recovery_commitment(&chain.chain_id, a.subject_id, &current).unwrap();
    write_operation(
        directory,
        "begin-version-max",
        &boundary,
        &begin_witnesses(&boundary, &recovery0.recovery_policy, &keys0, &keys1),
    );
    println!("Generated public synthetic transition operations; no secret material was written.");
}

fn main() {
    let directory = std::env::args_os()
        .nth(1)
        .expect("an empty output directory is required");
    let inputs = std::env::args_os()
        .nth(2)
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| Path::new(env!("CARGO_MANIFEST_DIR")).join("../policy/tests/fixtures"));
    std::thread::Builder::new()
        .stack_size(8 * 1024 * 1024)
        .spawn(move || generate(Path::new(&directory), &inputs))
        .unwrap()
        .join()
        .unwrap();
}

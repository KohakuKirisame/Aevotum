//! Reproducible, PUBLIC SYNTHETIC software regression inputs only.
//! The predictable seeds below are public test data. Never use these keys for assets.
use aevotum_sdk::{core::*, signing::SecretKey};
use std::{fs, io::Write, path::Path};

pub(crate) type Keys = Vec<SecretKey>;

pub(crate) fn configuration(base: u8, version: u64) -> (Policy, RecoveryDescriptor, Keys) {
    let mut keys = Vec::new();
    let mut make = |suite: Suite, label: u8| {
        // PUBLIC SYNTHETIC seed; no generated or user secret is written to disk.
        let key = SecretKey::from_seed(
            suite,
            &vec![base + label; aevotum_sdk::signing::seed_bytes(suite)],
        )
        .unwrap();
        let public_key = key.public_key();
        let requirement = KeyRequirement {
            suite,
            key_id: key_id(suite, &public_key).unwrap(),
            public_key,
        };
        keys.push(key);
        requirement
    };
    let payment = Policy {
        policy_version: 1,
        purpose: AuthorityPurpose::Spend,
        threshold: 1,
        participants: vec![Participant {
            participant_id: [1; 32],
            all_of: vec![make(Suite::MlDsa65, 0)],
        }],
    };
    let participants = (0..3)
        .map(|i| Participant {
            participant_id: [i + 2; 32],
            all_of: vec![
                make(Suite::MlDsa65, i * 2 + 1),
                make(Suite::SlhDsaSha2_192s, i * 2 + 2),
            ],
        })
        .collect();
    let recovery = RecoveryDescriptor {
        recovery_version: version,
        recovery_policy: Policy {
            policy_version: 1,
            purpose: AuthorityPurpose::Recovery,
            threshold: 2,
            participants,
        },
        delay_blocks: 20,
        registration_salt: [base; 32],
        target_constraint: 1,
    };
    (payment, recovery, keys)
}

pub(crate) fn create(
    chain: &[u8; 32],
    salt: u8,
    payment: &Policy,
    recovery: &RecoveryDescriptor,
) -> Create {
    let subject_id = subject_id(chain, &[salt; 32], payment).unwrap();
    Create {
        subject_id,
        creation_salt: [salt; 32],
        payment_policy: payment.clone(),
        recovery_descriptor: recovery.clone(),
        recovery_commitment: recovery_commitment(chain, subject_id, recovery).unwrap(),
    }
}

pub(crate) fn pops(
    chain: &ChainContext,
    subject: SubjectId,
    operation: Digest,
    target: Digest,
    payment: &Policy,
    recovery: &RecoveryDescriptor,
    keys: &Keys,
) -> (Vec<Witness>, KeyPop) {
    let mut result = Vec::new();
    let mut first = None;
    for policy in [payment, &recovery.recovery_policy] {
        for participant in &policy.participants {
            for requirement in &participant.all_of {
                let key = keys
                    .iter()
                    .find(|k| {
                        k.suite() == requirement.suite && k.public_key() == requirement.public_key
                    })
                    .unwrap();
                let pop = KeyPop {
                    context: chain.clone(),
                    subject_id: subject,
                    operation_id: operation,
                    target_digest: target,
                    target_role: policy.purpose,
                    participant_id: participant.participant_id,
                    key: requirement.clone(),
                };
                let signature = key.sign_key_pop_deterministic(&pop).unwrap();
                result.push(Witness {
                    role: policy.purpose,
                    participant_id: participant.participant_id,
                    suite: requirement.suite,
                    key_id: requirement.key_id,
                    signature,
                });
                first.get_or_insert(pop);
            }
        }
    }
    (result, first.unwrap())
}

pub(crate) fn ordinary(canonical: &CanonicalIntent, policy: &Policy, keys: &Keys) -> Vec<Witness> {
    policy
        .participants
        .iter()
        .flat_map(|p| {
            p.all_of.iter().map(|requirement| {
                let key = keys
                    .iter()
                    .find(|k| {
                        k.suite() == requirement.suite && k.public_key() == requirement.public_key
                    })
                    .unwrap();
                Witness {
                    role: policy.purpose,
                    participant_id: p.participant_id,
                    suite: requirement.suite,
                    key_id: requirement.key_id,
                    signature: key.sign_intent_deterministic(canonical).unwrap(),
                }
            })
        })
        .collect()
}

pub(crate) fn save(directory: &Path, name: &str, data: &[u8]) {
    fs::File::create_new(directory.join(name))
        .unwrap()
        .write_all(data)
        .unwrap();
}

fn generate(directory: &Path, chain_id: [u8; 32]) {
    fs::create_dir_all(directory).unwrap();
    let (payment, recovery, keys) = configuration(11, 0);
    let (next_payment, next_recovery, next_keys) = configuration(111, 1);
    let bootstrap = create(&chain_id, 2, &payment, &recovery);
    let config = GenesisConfig {
        chain_id,
        bootstrap: bootstrap.clone(),
    };
    let chain = ChainContext {
        chain_id,
        genesis_digest: genesis_digest(&config).unwrap(),
        registry_version: 1,
        registry_digest: registry_digest().unwrap(),
    };
    let initial = create(&chain_id, 1, &payment, &recovery);
    let mut intent = Intent {
        protocol_version: 1,
        purpose: Purpose::Create,
        context: chain.clone(),
        authorization_refs: vec![],
        valid_from_height: 0,
        expires_at_height: 100,
        fee_payer: None,
        exact_fee: 0,
        payload: Payload::Create(Box::new(initial.clone())),
    };
    let canonical = encode_intent(&intent).unwrap();
    let target = target_digest(
        initial.subject_id,
        0,
        &payment,
        &recovery,
        initial.recovery_commitment,
    )
    .unwrap();
    let (create_pops, first_pop) = pops(
        &chain,
        initial.subject_id,
        Digest::from_bytes(*canonical.id().as_bytes()),
        target,
        &payment,
        &recovery,
        &keys,
    );
    save(directory, "create.cbor", canonical.as_bytes());
    save(
        directory,
        "create-witnesses.cbor",
        &encode_witnesses(&WitnessSet {
            authorization: vec![],
            key_pop: create_pops,
        })
        .unwrap(),
    );
    for name in [
        "operation",
        "target",
        "key",
        "role",
        "subject",
        "context",
        "ordinary-domain",
    ] {
        let mut wrong = first_pop.clone();
        match name {
            "operation" => wrong.operation_id = Digest::from_bytes([91; 48]),
            "target" => wrong.target_digest = Digest::from_bytes([92; 48]),
            "key" => wrong.key.public_key[0] ^= 1,
            "role" => wrong.target_role = AuthorityPurpose::Recovery,
            "subject" => wrong.subject_id = bootstrap.subject_id,
            "context" => wrong.context.chain_id[0] ^= 1,
            _ => {}
        }
        let context = if name == "ordinary-domain" {
            SIGNING_CONTEXT
        } else {
            KEY_POP_CONTEXT
        };
        let signature = keys[0]
            .sign_deterministic(&encode_key_pop(&wrong).unwrap(), context)
            .unwrap();
        save(directory, &format!("pop-wrong-{name}.bin"), &signature);
    }
    intent.payload = Payload::Create(Box::new(bootstrap.clone()));
    save(
        directory,
        "bootstrap.cbor",
        encode_intent(&intent).unwrap().as_bytes(),
    );
    let target = target_digest(
        bootstrap.subject_id,
        0,
        &payment,
        &recovery,
        bootstrap.recovery_commitment,
    )
    .unwrap();
    let (genesis_pops, _) = pops(
        &chain,
        bootstrap.subject_id,
        chain.genesis_digest,
        target,
        &payment,
        &recovery,
        &keys,
    );
    save(
        directory,
        "genesis-witnesses.cbor",
        &encode_witnesses(&WitnessSet {
            authorization: vec![],
            key_pop: genesis_pops,
        })
        .unwrap(),
    );
    intent.purpose = Purpose::Spend;
    intent.authorization_refs = vec![AuthorizationRef {
        subject_id: initial.subject_id,
        purpose: AuthorityPurpose::Spend,
        auth_epoch: 0,
        sequence_kind: SequenceKind::SpendNonce,
        sequence: 4,
        policy_digest: policy_digest(&payment).unwrap(),
    }];
    intent.fee_payer = Some(initial.subject_id);
    intent.exact_fee = 1;
    intent.payload = Payload::Spend(Spend {
        from_subject: initial.subject_id,
        to_subject: bootstrap.subject_id,
        asset_id: 0,
        amount: 10,
    });
    let spend = encode_intent(&intent).unwrap();
    save(directory, "spend.cbor", spend.as_bytes());
    save(
        directory,
        "spend-witnesses.cbor",
        &encode_witnesses(&WitnessSet {
            authorization: ordinary(&spend, &payment, &keys),
            key_pop: vec![],
        })
        .unwrap(),
    );
    intent.purpose = Purpose::RecoveryBegin;
    intent.exact_fee = 2;
    intent.authorization_refs[0] = AuthorizationRef {
        subject_id: initial.subject_id,
        purpose: AuthorityPurpose::Recovery,
        auth_epoch: 0,
        sequence_kind: SequenceKind::RecoverySeq,
        sequence: 0,
        policy_digest: policy_digest(&recovery.recovery_policy).unwrap(),
    };
    let commitment = recovery_commitment(&chain_id, initial.subject_id, &next_recovery).unwrap();
    let target = target_digest(
        initial.subject_id,
        1,
        &next_payment,
        &next_recovery,
        commitment,
    )
    .unwrap();
    intent.payload = Payload::RecoveryBegin(Box::new(RecoveryBegin {
        subject_id: initial.subject_id,
        current_recovery_commitment: initial.recovery_commitment,
        next_payment_policy: next_payment.clone(),
        next_recovery_descriptor: next_recovery.clone(),
        next_recovery_commitment: commitment,
        completion_fee: 3,
        target_digest: target,
    }));
    let begin = encode_intent(&intent).unwrap();
    let (target_pops, _) = pops(
        &chain,
        initial.subject_id,
        Digest::from_bytes(*begin.id().as_bytes()),
        target,
        &next_payment,
        &next_recovery,
        &next_keys,
    );
    save(directory, "begin.cbor", begin.as_bytes());
    save(
        directory,
        "begin-witnesses.cbor",
        &encode_witnesses(&WitnessSet {
            authorization: ordinary(&begin, &recovery.recovery_policy, &keys),
            key_pop: target_pops,
        })
        .unwrap(),
    );
    save(
        directory,
        "payment-for-begin.bin",
        &keys[0].sign_intent_deterministic(&begin).unwrap(),
    );
    println!("Generated public synthetic CREATE, SPEND, BEGIN, genesis and PoP regression inputs.");
}

fn main() {
    let directory = std::env::args_os()
        .nth(1)
        .expect("output directory is required; existing files are never replaced");
    let chain_id = std::env::args()
        .nth(2)
        .map(|s| {
            decode_lower_hex::<32>(&s).expect("expected 32-byte lowercase hex application chain")
        })
        .unwrap_or([42; 32]);
    std::thread::Builder::new()
        .stack_size(8 * 1024 * 1024)
        .spawn(move || generate(Path::new(&directory), chain_id))
        .unwrap()
        .join()
        .unwrap();
}

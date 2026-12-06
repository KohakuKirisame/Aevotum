//! Self-contained synthetic regression tests. No secret keys or research files.
use aevotum_core::*;
use sha3::{Digest as HashDigest, Sha3_384};

fn key(suite: Suite, fill: u8) -> KeyRequirement {
    let public_key = vec![fill; suite.public_key_bytes()];
    KeyRequirement {
        suite,
        key_id: key_id(suite, &public_key).unwrap(),
        public_key,
    }
}

fn payment(fill: u8) -> Policy {
    Policy {
        policy_version: 1,
        purpose: AuthorityPurpose::Spend,
        threshold: 1,
        participants: vec![Participant {
            participant_id: [fill; 32],
            all_of: vec![key(Suite::MlDsa65, fill + 1)],
        }],
    }
}

fn recovery(version: u64) -> RecoveryDescriptor {
    RecoveryDescriptor {
        recovery_version: version,
        recovery_policy: Policy {
            policy_version: 1,
            purpose: AuthorityPurpose::Recovery,
            threshold: 2,
            participants: [20, 30, 40]
                .into_iter()
                .map(|fill| Participant {
                    participant_id: [fill; 32],
                    all_of: vec![
                        key(Suite::MlDsa65, fill + 1),
                        key(Suite::SlhDsaSha2_192s, fill + 2),
                    ],
                })
                .collect(),
        },
        delay_blocks: 20,
        registration_salt: [7 + version as u8; 32],
        target_constraint: 1,
    }
}

fn fixtures() -> [Intent; 4] {
    let chain = [3; 32];
    let policy = payment(10);
    let descriptor = recovery(0);
    let subject = subject_id(&chain, &[6; 32], &policy).unwrap();
    let commitment = recovery_commitment(&chain, subject, &descriptor).unwrap();
    let create = Create {
        subject_id: subject,
        creation_salt: [6; 32],
        payment_policy: policy.clone(),
        recovery_descriptor: descriptor.clone(),
        recovery_commitment: commitment,
    };
    let context = ChainContext {
        chain_id: chain,
        genesis_digest: genesis_digest(&GenesisConfig {
            chain_id: chain,
            bootstrap: create.clone(),
        })
        .unwrap(),
        registry_version: 1,
        registry_digest: registry_digest().unwrap(),
    };
    let make = |payload: Payload, refs, fee_payer, exact_fee| Intent {
        protocol_version: 1,
        purpose: payload.purpose(),
        context: context.clone(),
        authorization_refs: refs,
        valid_from_height: 0,
        expires_at_height: u64::MAX,
        fee_payer,
        exact_fee,
        payload,
    };
    let spend_ref = AuthorizationRef {
        subject_id: subject,
        purpose: AuthorityPurpose::Spend,
        auth_epoch: 0,
        sequence_kind: SequenceKind::SpendNonce,
        sequence: 0,
        policy_digest: policy_digest(&policy).unwrap(),
    };
    let recovery_ref = AuthorizationRef {
        subject_id: subject,
        purpose: AuthorityPurpose::Recovery,
        auth_epoch: 0,
        sequence_kind: SequenceKind::RecoverySeq,
        sequence: 0,
        policy_digest: policy_digest(&descriptor.recovery_policy).unwrap(),
    };
    let next_policy = payment(11);
    let next_recovery = recovery(1);
    let next_commitment = recovery_commitment(&chain, subject, &next_recovery).unwrap();
    let target = target_digest(subject, 1, &next_policy, &next_recovery, next_commitment).unwrap();
    let begin = make(
        Payload::RecoveryBegin(Box::new(RecoveryBegin {
            subject_id: subject,
            current_recovery_commitment: commitment,
            next_payment_policy: next_policy,
            next_recovery_descriptor: next_recovery,
            next_recovery_commitment: next_commitment,
            completion_fee: 3,
            target_digest: target,
        })),
        vec![recovery_ref],
        Some(subject),
        2,
    );
    let mut complete = make(
        Payload::RecoveryComplete(RecoveryComplete {
            subject_id: subject,
            begin_intent_id: encode_intent(&begin).unwrap().id(),
            old_auth_epoch: 0,
            consumed_recovery_seq: 0,
            target_digest: target,
        }),
        vec![],
        Some(subject),
        3,
    );
    complete.valid_from_height = 20;
    [
        make(Payload::Create(Box::new(create)), vec![], None, 0),
        make(
            Payload::Spend(Spend {
                from_subject: subject,
                to_subject: SubjectId::from_bytes([2; 48]),
                asset_id: 0,
                amount: 100,
            }),
            vec![spend_ref],
            Some(subject),
            1,
        ),
        begin,
        complete,
    ]
}

fn hex(input: &[u8]) -> String {
    input.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[test]
fn four_operations_match_independently_computed_ids_and_roundtrip() {
    // Expected values were computed with an independent Python CBOR encoder
    // and hashlib.sha3_384, using the public synthetic patterns above.
    let expected = [
        "f16b601eee9aac808f96326c3f1d6d7162f4c30abe4229038c53e85b5cfcdb84cd9f303fc37f5511202577d30188d860",
        "9cd734dbb49ab37574d980f275b2aab4f3376ec5ffbb2f3ba88718e3d408f943899b11c31dc1596d8a7038da6d1b2baa",
        "82dbb1e7c435fe6a6467c950fe289883d65d15050456e840a51fdea5321548c210f6c829c377754dc5b0ae7fb8a11dff",
        "3bc3da3c9b46d47ff9819b1ef88075e729e7e35c8991c425def9ab7b32ec928e4a84cf916c8733c826cbcbcc1f53c9e5",
    ];
    for (intent, id) in fixtures().iter().zip(expected) {
        let encoded = encode_intent(intent).unwrap();
        assert_eq!(encoded.id().to_string(), id);
        assert_eq!(encoded.intent(), intent);
        assert_eq!(decode_intent(encoded.as_bytes()).unwrap(), encoded);
        assert_eq!(
            encode_intent(intent).unwrap().as_bytes(),
            encoded.as_bytes()
        );
        assert_eq!(
            encode_intent(decode_intent(encoded.as_bytes()).unwrap().intent()).unwrap(),
            encoded
        );
    }
}

#[test]
fn all_derivation_domains_match_independent_answers() {
    let [created, _, begin, _] = fixtures();
    let Payload::Create(create) = &created.payload else {
        unreachable!()
    };
    let Payload::RecoveryBegin(begin) = &begin.payload else {
        unreachable!()
    };
    assert_eq!(
        create.payment_policy.participants[0].all_of[0]
            .key_id
            .to_string(),
        "cb2aaf1fb3a9659ed4c3b28a5e70e3fd7f71f54eae24ba23ad635ccf3c4b8ce0bb902787b005cee0e1ae6a65164271a0"
    );
    assert_eq!(
        policy_digest(&create.payment_policy).unwrap().to_string(),
        "697c0654a791228d5e675ea3e191b515ff80ad8d9beae39d4f23f16e69aa1aafcf242b0c0dbf335152bc905681cee49c"
    );
    assert_eq!(
        create.subject_id.to_string(),
        "65392f1b8c7e86babdbda4ff514858911fef0fcbc3f6e9572b90e2cd0e7a888c3089ddf709c1f75247ce9b5261f9b31f"
    );
    assert_eq!(
        create.recovery_commitment.to_string(),
        "927f3ebe8f3ccf91951d6c8f038f5489ad5eff9d1a0d9d9249c8384dea72e0e1c3bc94d7d109c230982c2a9334abbd1d"
    );
    assert_eq!(
        begin.target_digest.to_string(),
        "edbf9fb1293e7e6e63e1a1a0ff651753c0985de1a58880895b9c4fb979a5631ebe1d17b51943018c113d1d4c92a6f54a"
    );
    assert_eq!(
        created.context.registry_digest.to_string(),
        "dc3dd853b0d56352207ff0599905b41a414e865a60302d04fb31b853f81c08f2fe081d531ccc78065df357a15a5cf83d"
    );
    assert_eq!(
        created.context.genesis_digest.to_string(),
        "f375b3ec7d594e0fb3ee5addade7fe0d2d835c62700346b4fb4e91e8be33246336d24050a2ad70e38e6520df909dd92d"
    );
}

#[test]
fn key_pop_is_complete_contextual_message_in_its_own_domain() {
    let created = fixtures()[0].clone();
    let Payload::Create(create) = &created.payload else {
        unreachable!()
    };
    let canonical = encode_intent(&created).unwrap();
    let mut pop = KeyPop {
        context: created.context.clone(),
        subject_id: create.subject_id,
        operation_id: Digest::from_bytes(*canonical.id().as_bytes()),
        target_digest: target_digest(
            create.subject_id,
            0,
            &create.payment_policy,
            &create.recovery_descriptor,
            create.recovery_commitment,
        )
        .unwrap(),
        target_role: AuthorityPurpose::Spend,
        participant_id: [10; 32],
        key: create.payment_policy.participants[0].all_of[0].clone(),
    };
    let message = encode_key_pop(&pop).unwrap();
    assert_eq!(
        hex(&Sha3_384::digest(&message)),
        "61b268fe157c01ce6b384a8d5956fefbeddce75098ba9a9578b59f5b691b84862d4a868de80d4dda2476f8eb31fe7c25"
    );
    assert_ne!(message, canonical.as_bytes());
    assert_ne!(KEY_POP_CONTEXT, SIGNING_CONTEXT);
    pop.target_role = AuthorityPurpose::Recovery;
    assert_ne!(encode_key_pop(&pop).unwrap(), message);
    pop.operation_id = Digest::from_bytes([0; 48]);
    assert_ne!(encode_key_pop(&pop).unwrap(), message);
}

#[test]
fn sha3_384_known_answer_and_registry_bytes_are_standard_cbor() {
    assert_eq!(
        hex(&Sha3_384::digest([])),
        "0c63a75b845e4f7d01107d852e4c2485c51a50aaaa94fc61995e71bbee983a2ac3713831264adb47fb6bd1e058d5f004"
    );
    assert!(validate_cbor(&encode_registry().unwrap()).is_ok());
}

#[test]
fn all_signed_fields_affect_message_and_id() {
    let base = fixtures()[1].clone();
    let original = encode_intent(&base).unwrap();
    let mut changes = Vec::new();
    let mut changed = base.clone();
    changed.context.chain_id[0] ^= 1;
    changes.push(changed);
    let mut changed = base.clone();
    changed.context.genesis_digest = Digest::from_bytes([9; 48]);
    changes.push(changed);
    let mut changed = base.clone();
    changed.context.registry_digest = Digest::from_bytes([9; 48]);
    changes.push(changed);
    let mut changed = base.clone();
    changed.authorization_refs[0].auth_epoch += 1;
    changes.push(changed);
    let mut changed = base.clone();
    changed.authorization_refs[0].sequence += 1;
    changes.push(changed);
    let mut changed = base.clone();
    changed.exact_fee += 1;
    changes.push(changed);
    let mut changed = base.clone();
    changed.valid_from_height += 1;
    changes.push(changed);
    let mut changed = base.clone();
    changed.expires_at_height -= 1;
    changes.push(changed);
    let mut changed = base.clone();
    changed.fee_payer = Some(SubjectId::from_bytes([7; 48]));
    changes.push(changed);
    let mut changed = base.clone();
    if let Payload::Spend(spend) = &mut changed.payload {
        spend.to_subject = SubjectId::from_bytes([8; 48]);
    }
    changes.push(changed);
    for change in changes {
        let canonical = encode_intent(&change).unwrap();
        assert_ne!(canonical.as_bytes(), original.as_bytes());
        assert_ne!(canonical.id(), original.id());
    }
    let mut changed = base;
    changed.purpose = Purpose::RecoveryBegin;
    assert_eq!(encode_intent(&changed), Err(Error::WrongDomain));
}

#[test]
fn recovery_changes_do_not_rederive_subject_but_change_commitment_and_intent() {
    let mut candidate = fixtures()[0].clone();
    let before = encode_intent(&candidate).unwrap();
    if let Payload::Create(create) = &mut candidate.payload {
        create.recovery_descriptor.registration_salt[0] ^= 1;
        let old_commitment = create.recovery_commitment;
        create.recovery_commitment = recovery_commitment(
            &candidate.context.chain_id,
            create.subject_id,
            &create.recovery_descriptor,
        )
        .unwrap();
        assert_ne!(old_commitment, create.recovery_commitment);
        assert_eq!(
            subject_id(
                &candidate.context.chain_id,
                &create.creation_salt,
                &create.payment_policy
            )
            .unwrap(),
            create.subject_id
        );
    }
    assert_ne!(encode_intent(&candidate).unwrap().id(), before.id());
}

#[test]
fn unsigned_boundaries_and_lossless_json_preserve_exact_values() {
    for amount in [
        0,
        23,
        24,
        255,
        256,
        65535,
        65536,
        u32::MAX as u64,
        u32::MAX as u64 + 1,
        u64::MAX,
    ] {
        let mut candidate = fixtures()[1].clone();
        if let Payload::Spend(spend) = &mut candidate.payload {
            spend.amount = amount;
        }
        let message = encode_intent(&candidate).unwrap();
        assert_eq!(
            decode_intent(message.as_bytes()).unwrap().intent(),
            &candidate
        );
        let before = message.as_bytes().to_vec();
        let json = message.to_diagnostic_json().unwrap();
        assert!(json.contains(&format!("\"{amount}\"")));
        assert!(json.contains("\"18446744073709551615\""));
        assert_eq!(message.as_bytes(), before);
    }
}

#[test]
fn rejects_duplicate_unknown_and_nonshort_fields_without_normalizing() {
    let raw = encode_intent(&fixtures()[1]).unwrap().as_bytes().to_vec();
    let mut duplicate = vec![0xaa, 0, 1];
    duplicate.extend_from_slice(&raw[1..]);
    assert_eq!(decode_intent(&duplicate), Err(Error::MalformedEncoding));
    let mut unknown = raw.clone();
    unknown[0] = 0xaa;
    unknown.extend_from_slice(&[9, 0]);
    assert_eq!(decode_intent(&unknown), Err(Error::MalformedEncoding));
    let mut nonshort = vec![0xb8, 9];
    nonshort.extend_from_slice(&raw[1..]);
    assert_eq!(decode_intent(&nonshort), Err(Error::NoncanonicalEncoding));
    let mut nonshort_integer = raw[..2].to_vec();
    nonshort_integer.extend_from_slice(&[0x18, 1]);
    nonshort_integer.extend_from_slice(&raw[3..]);
    assert_eq!(
        decode_intent(&nonshort_integer),
        Err(Error::NoncanonicalEncoding)
    );
    let mut trailing = raw.clone();
    trailing.push(0);
    assert_eq!(decode_intent(&trailing), Err(Error::NoncanonicalEncoding));
    let mut wrong_version = raw.clone();
    wrong_version[2] = 2;
    assert_eq!(
        decode_intent(&wrong_version),
        Err(Error::UnsupportedVersion)
    );
    let mut wrong_domain = raw;
    wrong_domain[4] = 3;
    assert_eq!(decode_intent(&wrong_domain), Err(Error::WrongDomain));
}

#[test]
fn rejects_disallowed_cbor_types_and_map_order() {
    for input in [
        &[0x20][..],
        &[0xf4],
        &[0xf9, 0, 0],
        &[0x61, 0x61],
        &[0xc0, 0],
        &[0x9f, 0xff],
        &[0x5f, 0xff],
        &[0xbf, 0xff],
    ] {
        assert_eq!(validate_cbor(input), Err(Error::MalformedEncoding));
    }
    assert_eq!(
        validate_cbor(&[0xa2, 1, 0, 0, 0]),
        Err(Error::NoncanonicalEncoding)
    );
    assert_eq!(
        validate_cbor(&[0xa2, 0, 0, 0, 0]),
        Err(Error::MalformedEncoding)
    );
    assert_eq!(decode_intent(&[0xf6]), Err(Error::MalformedEncoding));
}

#[test]
fn enum_width_overflow_is_distinct_from_unknown_in_range_values() {
    let candidate = fixtures()[1].clone();
    let raw = encode_intent(&candidate).unwrap().as_bytes().to_vec();
    let reference = &candidate.authorization_refs[0];
    assert!(reference.auth_epoch < 24);
    let mut reference_prefix = vec![0xa6, 0, 0x58, 0x30];
    reference_prefix.extend_from_slice(reference.subject_id.as_bytes());
    reference_prefix.extend([1, 1, 2, reference.auth_epoch as u8, 3, 1]);
    let locate = |needle: &[u8]| {
        let matches: Vec<_> = raw
            .windows(needle.len())
            .enumerate()
            .filter_map(|(index, bytes)| (bytes == needle).then_some(index))
            .collect();
        assert_eq!(matches.len(), 1);
        matches[0]
    };
    let reference_offset = locate(&reference_prefix);
    let payload_kind = locate(&[8, 0xa5, 0, 2, 1, 0x58, 0x30]) + 3;
    for replacement in [
        vec![0x19, 1, 0],
        vec![0x1a, 0, 1, 0, 0],
        [vec![0x1b], vec![0xff; 8]].concat(),
    ] {
        for offset in [
            4,
            payload_kind,
            reference_offset + 53,
            reference_offset + 57,
        ] {
            let mut altered = raw.clone();
            altered.splice(offset..offset + 1, replacement.clone());
            assert_eq!(decode_intent(&altered), Err(Error::MalformedEncoding));
        }
        let create = fixtures()[0].clone();
        let Payload::Create(payload) = &create.payload else {
            panic!()
        };
        let policy = encode_policy(&payload.payment_policy).unwrap();
        let mut encoded = encode_intent(&create).unwrap().as_bytes().to_vec();
        let offset = encoded
            .windows(policy.len())
            .position(|part| part == policy)
            .unwrap();
        encoded.splice(offset + 4..offset + 5, replacement);
        assert_eq!(decode_intent(&encoded), Err(Error::MalformedEncoding));
    }
    assert_eq!(Purpose::try_from(255), Err(Error::UnsupportedOperation));
    assert_eq!(Purpose::try_from(256), Err(Error::MalformedEncoding));
    let mut unknown_role = raw;
    unknown_role.splice(reference_offset + 53..reference_offset + 54, [0x18, 255]);
    assert_eq!(decode_intent(&unknown_role), Err(Error::WrongDomain));
}

#[test]
fn all_truncated_prefixes_fail_and_byte_mutations_do_not_panic() {
    let raw = encode_intent(&fixtures()[1]).unwrap().as_bytes().to_vec();
    for end in 0..raw.len() {
        assert!(decode_intent(&raw[..end]).is_err());
    }
    for first in 0..=u8::MAX {
        let mut changed = raw.clone();
        changed[0] = first;
        let _ = decode_intent(&changed);
    }
}

#[test]
fn bounds_are_checked_before_length_driven_allocation() {
    assert_eq!(
        decode_intent(&vec![0; MAX_INTENT_BYTES + 1]),
        Err(Error::ResourceLimit)
    );
    assert_eq!(validate_cbor(&[0x98, 129]), Err(Error::ResourceLimit));
    assert_eq!(
        validate_cbor(&[0x5a, 0, 2, 0, 1]),
        Err(Error::ResourceLimit)
    );
    let mut depth = vec![0x81; MAX_DEPTH];
    depth.push(0);
    assert!(validate_cbor(&depth).is_ok());
    depth.insert(0, 0x81);
    assert_eq!(validate_cbor(&depth), Err(Error::ResourceLimit));
    let mut items = vec![0x98, 128];
    for _ in 0..128 {
        items.extend_from_slice(&[0x98, 32]);
        items.extend([0; 32]);
    }
    assert_eq!(validate_cbor(&items), Err(Error::ResourceLimit));
}

#[test]
fn malformed_policies_cannot_enter_the_canonical_boundary() {
    let mut policy = recovery(0).recovery_policy;
    policy.participants.reverse();
    assert_eq!(encode_policy(&policy), Err(Error::NoncanonicalEncoding));
    policy.participants.reverse();
    policy.participants[1] = policy.participants[0].clone();
    assert_eq!(encode_policy(&policy), Err(Error::DuplicateParticipant));
    let mut policy = recovery(0).recovery_policy;
    policy.participants[1].all_of[0].key_id = policy.participants[0].all_of[0].key_id;
    assert_eq!(encode_policy(&policy), Err(Error::DuplicateKey));
    let mut policy = payment(10);
    policy.participants[0].all_of[0].public_key.pop();
    assert_eq!(encode_policy(&policy), Err(Error::InvalidKeyLength));
    assert_eq!(Suite::try_from(0), Err(Error::UnknownSuite));
    assert_eq!(Suite::try_from(65536), Err(Error::UnknownSuite));
}

#[test]
fn typed_inputs_enforce_versions_reference_domains_and_size_limits() {
    let mut candidate = fixtures()[1].clone();
    candidate.protocol_version = 2;
    assert_eq!(encode_intent(&candidate), Err(Error::UnsupportedVersion));
    let mut candidate = fixtures()[1].clone();
    candidate.context.registry_version = 2;
    assert_eq!(encode_intent(&candidate), Err(Error::UnsupportedVersion));
    let mut candidate = fixtures()[1].clone();
    candidate.authorization_refs[0].sequence_kind = SequenceKind::RecoverySeq;
    assert_eq!(encode_intent(&candidate), Err(Error::WrongDomain));
    let mut candidate = fixtures()[1].clone();
    candidate
        .authorization_refs
        .push(candidate.authorization_refs[0].clone());
    assert_eq!(encode_intent(&candidate), Err(Error::ResourceLimit));
    let mut policy = payment(10);
    policy.participants = vec![policy.participants[0].clone(); 9];
    assert_eq!(encode_policy(&policy), Err(Error::ResourceLimit));
}

#[test]
fn genesis_decoder_enforces_the_complete_fixed_profile() {
    let create = fixtures()[0].clone();
    let Payload::Create(bootstrap) = create.payload else {
        panic!()
    };
    let config = GenesisConfig {
        chain_id: create.context.chain_id,
        bootstrap: *bootstrap,
    };
    let raw = encode_genesis(&config).unwrap();
    assert_eq!(decode_genesis(&raw), Ok(config));
    let mut version = raw.clone();
    version[2] = 2;
    assert_eq!(decode_genesis(&version), Err(Error::UnsupportedVersion));
    let supply = [0x1a, 0, 0x0f, 0x42, 0x40];
    for offset in raw
        .windows(supply.len())
        .enumerate()
        .filter_map(|(i, part)| (part == supply).then_some(i))
    {
        let mut changed = raw.clone();
        changed[offset + 4] ^= 1;
        assert_eq!(decode_genesis(&changed), Err(Error::MalformedEncoding));
    }
    let mut extra = raw.clone();
    extra.push(0);
    assert_eq!(decode_genesis(&extra), Err(Error::NoncanonicalEncoding));
    assert_eq!(
        decode_genesis(&raw[..raw.len() - 1]),
        Err(Error::MalformedEncoding)
    );
    assert_eq!(
        decode_genesis(&vec![0; MAX_INTENT_BYTES + 1]),
        Err(Error::ResourceLimit)
    );
}

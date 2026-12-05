use aevotum_core::*;
use aevotum_policy::Error;
use aevotum_policy::*;
use std::path::Path;

mod export;

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(name),
    )
    .unwrap()
}

#[derive(Clone, Debug)]
pub(crate) struct Scenario {
    intent: Intent,
    witnesses: WitnessSet,
    context: VerificationContext,
    current: Option<AuthoritySnapshot>,
}

impl Scenario {
    fn new(name: &str) -> Self {
        let initial = decode_intent(&fixture("create.cbor")).unwrap();
        let Payload::Create(create) = &initial.intent().payload else {
            panic!()
        };
        let bootstrap = decode_intent(&fixture("bootstrap.cbor")).unwrap();
        let Payload::Create(bootstrap) = &bootstrap.intent().payload else {
            panic!()
        };
        Self {
            intent: decode_intent(&fixture(&format!("{name}.cbor")))
                .unwrap()
                .intent()
                .clone(),
            witnesses: decode_witnesses(&fixture(&format!("{name}-witnesses.cbor"))).unwrap(),
            context: VerificationContext {
                chain: initial.intent().context.clone(),
                height: 10,
                registered_subjects: if name == "create" {
                    vec![bootstrap.subject_id]
                } else {
                    vec![create.subject_id, bootstrap.subject_id]
                },
                remaining_signature_checks: 1024,
            },
            current: (name != "create").then(|| AuthoritySnapshot {
                subject_id: create.subject_id,
                auth_epoch: 0,
                payment_policy: create.payment_policy.clone(),
                recovery_descriptor: create.recovery_descriptor.clone(),
                recovery_commitment: create.recovery_commitment,
                spend_nonce: 4,
                recovery_seq: 0,
                status: AuthorityStatus::Active,
            }),
        }
    }
    fn create(&mut self) -> &mut Create {
        let Payload::Create(value) = &mut self.intent.payload else {
            panic!()
        };
        value
    }
    fn begin(&mut self) -> &mut RecoveryBegin {
        let Payload::RecoveryBegin(value) = &mut self.intent.payload else {
            panic!()
        };
        value
    }
    fn check(&self) -> Result<usize, Error> {
        let canonical = encode_intent(&self.intent)?;
        verify_authorization(
            &self.context,
            self.current.as_ref(),
            &canonical,
            &self.witnesses,
        )
        .map(|a| {
            assert_eq!(a.id(), canonical.id());
            assert_eq!(a.intent().as_bytes(), canonical.as_bytes());
            assert_eq!(
                a.authorization_ref(),
                canonical.intent().authorization_refs.first()
            );
            a.signature_checks()
        })
    }
}

#[test]
fn n0_policy_attack_vectors() {
    let create = Scenario::new("create");
    let begin = Scenario::new("begin");
    let spend = Scenario::new("spend");
    let mut cases: Vec<(&str, Scenario, Result<usize, Error>)> = Vec::new();
    macro_rules! case {
        ($id:literal, $base:expr, $expected:expr, $change:expr) => {{
            let mut s = $base.clone();
            ($change)(&mut s);
            cases.push(($id, s, $expected));
        }};
    }
    case!("POLICY-001", begin, Ok(11), |s: &mut Scenario| s
        .witnesses
        .authorization
        .truncate(4));
    case!("POLICY-002", begin, Ok(13), |_: &mut Scenario| {});
    case!(
        "POLICY-003",
        begin,
        Err(Error::PolicyUnsatisfied),
        |s: &mut Scenario| {
            s.witnesses.authorization.remove(1);
        }
    );
    case!(
        "POLICY-004",
        begin,
        Err(Error::PolicyUnsatisfied),
        |s: &mut Scenario| {
            s.witnesses.authorization = vec![
                s.witnesses.authorization[0].clone(),
                s.witnesses.authorization[3].clone(),
            ];
        }
    );
    case!(
        "POLICY-005",
        create,
        Err(Error::DuplicateParticipant),
        |s: &mut Scenario| {
            let p = &mut s.create().recovery_descriptor.recovery_policy.participants;
            p[1].participant_id = p[0].participant_id;
        }
    );
    case!(
        "POLICY-006",
        create,
        Err(Error::DuplicateKey),
        |s: &mut Scenario| {
            let p = &mut s.create().recovery_descriptor.recovery_policy.participants;
            p[1].all_of[0] = p[0].all_of[0].clone();
        }
    );
    case!(
        "POLICY-007",
        begin,
        Err(Error::DuplicateWitness),
        |s: &mut Scenario| s
            .witnesses
            .authorization
            .insert(1, s.witnesses.authorization[0].clone())
    );
    case!(
        "POLICY-008-zero",
        create,
        Err(Error::InvalidPolicy),
        |s: &mut Scenario| s.create().payment_policy.threshold = 0
    );
    case!(
        "POLICY-008-excess",
        create,
        Err(Error::InvalidPolicy),
        |s: &mut Scenario| s.create().payment_policy.threshold = 2
    );
    case!(
        "POLICY-008-template",
        create,
        Err(Error::InvalidPolicy),
        |s: &mut Scenario| s.create().recovery_descriptor.recovery_policy.threshold = 1
    );
    case!(
        "POLICY-009",
        begin,
        Err(Error::SignatureInvalid),
        |s: &mut Scenario| s.witnesses.authorization[1].signature[0] ^= 1
    );
    case!(
        "POLICY-010-role",
        begin,
        Err(Error::WrongDomain),
        |s: &mut Scenario| s.intent.authorization_refs[0].purpose = AuthorityPurpose::Spend
    );
    case!(
        "POLICY-010-sequence-kind",
        begin,
        Err(Error::WrongDomain),
        |s: &mut Scenario| s.intent.authorization_refs[0].sequence_kind = SequenceKind::SpendNonce
    );
    case!(
        "POLICY-011",
        begin,
        Err(Error::UnexpectedWitness),
        |s: &mut Scenario| s.witnesses.authorization = spend.witnesses.authorization.clone()
    );
    case!(
        "POLICY-012-create",
        create,
        Err(Error::InvalidPop),
        |s: &mut Scenario| s.witnesses.key_pop.truncate(5)
    );
    case!(
        "POLICY-012-begin",
        begin,
        Err(Error::InvalidPop),
        |s: &mut Scenario| s.witnesses.key_pop.truncate(5)
    );
    for (id, name) in [
        ("POLICY-013-operation", "operation"),
        ("POLICY-013-target", "target"),
        ("POLICY-013-key", "key"),
        ("POLICY-013-role", "role"),
        ("POP-subject", "subject"),
        ("POP-context", "context"),
        ("POP-ordinary-domain", "ordinary-domain"),
    ] {
        let mut s = create.clone();
        s.witnesses.key_pop[0].signature = fixture(&format!("pop-wrong-{name}.bin"));
        cases.push((id, s, Err(Error::InvalidPop)));
    }
    case!(
        "POLICY-014",
        create,
        Err(Error::KeyReuse),
        |s: &mut Scenario| {
            let c = s.create();
            c.payment_policy.participants[0].all_of[0] =
                c.recovery_descriptor.recovery_policy.participants[0].all_of[0].clone();
        }
    );
    case!(
        "POLICY-015",
        begin,
        Err(Error::RecoveryCommitmentMismatch),
        |s: &mut Scenario| s.begin().current_recovery_commitment = Digest::from_bytes([99; 48])
    );
    case!(
        "POLICY-016",
        begin,
        Err(Error::PolicyDigestMismatch),
        |s: &mut Scenario| s.intent.authorization_refs[0].policy_digest =
            Digest::from_bytes([99; 48])
    );
    case!(
        "POLICY-017",
        create,
        Err(Error::InvalidPop),
        |s: &mut Scenario| {
            let chain = s.intent.context.chain_id;
            let c = s.create();
            c.recovery_descriptor.registration_salt[0] ^= 1;
            c.recovery_commitment =
                recovery_commitment(&chain, c.subject_id, &c.recovery_descriptor).unwrap();
        }
    );
    case!(
        "POLICY-018",
        create,
        Err(Error::KeyIdMismatch),
        |s: &mut Scenario| s.create().payment_policy.participants[0].all_of[0].key_id =
            KeyId::from_bytes([99; 48])
    );
    case!(
        "POLICY-019",
        create,
        Err(Error::DuplicateKey),
        |s: &mut Scenario| {
            let p = &mut s.create().recovery_descriptor.recovery_policy.participants;
            p[1].all_of[0].public_key = p[0].all_of[0].public_key.clone();
            p[1].all_of[0].key_id = p[0].all_of[0].key_id;
        }
    );
    case!(
        "POLICY-020",
        begin,
        Err(Error::SignatureInvalid),
        |s: &mut Scenario| s.witnesses.authorization[5].signature[0] ^= 1
    );
    case!(
        "POLICY-021-version",
        begin,
        Err(Error::InvalidPolicy),
        |s: &mut Scenario| s.begin().next_recovery_descriptor.recovery_version = 0
    );
    case!(
        "POLICY-021-delay",
        begin,
        Err(Error::InvalidPolicy),
        |s: &mut Scenario| s.begin().next_recovery_descriptor.delay_blocks = 21
    );
    case!(
        "POLICY-021-constraint",
        begin,
        Err(Error::InvalidPolicy),
        |s: &mut Scenario| s.begin().next_recovery_descriptor.target_constraint = 2
    );
    case!(
        "POLICY-022",
        create,
        Err(Error::SubjectIdMismatch),
        |s: &mut Scenario| s.create().subject_id = SubjectId::from_bytes([99; 48])
    );
    case!(
        "POLICY-023-spend",
        spend,
        Err(Error::AuthorizationRefMismatch),
        |s: &mut Scenario| s.intent.authorization_refs[0].subject_id =
            SubjectId::from_bytes([99; 48])
    );
    case!(
        "POLICY-023-begin",
        begin,
        Err(Error::AuthorizationRefMismatch),
        |s: &mut Scenario| s.intent.authorization_refs[0].subject_id =
            SubjectId::from_bytes([99; 48])
    );
    case!("AND-pair-02", begin, Ok(11), |s: &mut Scenario| {
        s.witnesses.authorization.drain(2..4);
    });
    case!("AND-pair-12", begin, Ok(11), |s: &mut Scenario| {
        s.witnesses.authorization.drain(0..2);
    });
    case!(
        "AND-single-member",
        begin,
        Err(Error::PolicyUnsatisfied),
        |s: &mut Scenario| s.witnesses.authorization.truncate(2)
    );
    case!(
        "AND-empty",
        begin,
        Err(Error::PolicyUnsatisfied),
        |s: &mut Scenario| s.witnesses.authorization.clear()
    );
    case!(
        "AND-partial-extra",
        begin,
        Err(Error::PolicyUnsatisfied),
        |s: &mut Scenario| s.witnesses.authorization.truncate(5)
    );
    case!(
        "AND-moved-component",
        begin,
        Err(Error::SignatureInvalid),
        |s: &mut Scenario| s.witnesses.authorization[1].signature =
            s.witnesses.authorization[3].signature.clone()
    );
    case!(
        "DOMAIN-payment-key",
        begin,
        Err(Error::SignatureInvalid),
        |s: &mut Scenario| s.witnesses.authorization[0].signature =
            fixture("payment-for-begin.bin")
    );
    case!("CREATE-valid", create, Ok(7), |_: &mut Scenario| {});
    case!("SPEND-valid", spend, Ok(1), |_: &mut Scenario| {});
    case!(
        "CREATE-extra-authorization",
        create,
        Err(Error::UnexpectedWitness),
        |s: &mut Scenario| s.witnesses.authorization = spend.witnesses.authorization.clone()
    );
    case!(
        "SPEND-extra-pop",
        spend,
        Err(Error::UnexpectedWitness),
        |s: &mut Scenario| s.witnesses.key_pop = create.witnesses.key_pop.clone()
    );
    case!(
        "POP-duplicate",
        create,
        Err(Error::DuplicateWitness),
        |s: &mut Scenario| s
            .witnesses
            .key_pop
            .insert(0, s.witnesses.key_pop[0].clone())
    );
    case!(
        "POP-unknown-key",
        create,
        Err(Error::UnexpectedWitness),
        |s: &mut Scenario| s.witnesses.key_pop[0].key_id = KeyId::from_bytes([99; 48])
    );
    case!(
        "WITNESS-unknown-member",
        begin,
        Err(Error::UnexpectedWitness),
        |s: &mut Scenario| s.witnesses.authorization[0].participant_id = [0; 32]
    );
    case!(
        "WITNESS-order",
        begin,
        Err(Error::NoncanonicalEncoding),
        |s: &mut Scenario| s.witnesses.authorization.reverse()
    );
    case!(
        "WITNESS-short",
        begin,
        Err(Error::InvalidSignatureLength),
        |s: &mut Scenario| {
            s.witnesses.authorization[0].signature.pop();
        }
    );
    case!(
        "LIMIT-count",
        begin,
        Err(Error::ResourceLimit),
        |s: &mut Scenario| s.witnesses.authorization =
            vec![s.witnesses.authorization[0].clone(); 49]
    );
    case!(
        "LIMIT-bytes",
        begin,
        Err(Error::ResourceLimit),
        |s: &mut Scenario| s.witnesses.authorization[0].signature =
            vec![0; MAX_OPERATION_BYTES + 1]
    );
    case!(
        "LIMIT-budget",
        begin,
        Err(Error::ResourceLimit),
        |s: &mut Scenario| s.context.remaining_signature_checks = 12
    );
    case!("LIMIT-budget-exact", begin, Ok(13), |s: &mut Scenario| s
        .context
        .remaining_signature_checks =
        13);
    case!(
        "CONTEXT-chain",
        spend,
        Err(Error::WrongContext),
        |s: &mut Scenario| s.context.chain.chain_id[0] ^= 1
    );
    case!(
        "CONTEXT-genesis",
        spend,
        Err(Error::WrongContext),
        |s: &mut Scenario| s.context.chain.genesis_digest = Digest::from_bytes([99; 48])
    );
    case!(
        "CONTEXT-registry",
        spend,
        Err(Error::RegistryMismatch),
        |s: &mut Scenario| s.context.chain.registry_digest = Digest::from_bytes([99; 48])
    );
    case!(
        "CONTEXT-common-wrong-registry",
        spend,
        Err(Error::RegistryMismatch),
        |s: &mut Scenario| {
            s.context.chain.registry_digest = Digest::from_bytes([99; 48]);
            s.intent.context.registry_digest = s.context.chain.registry_digest;
        }
    );
    case!(
        "TIME-expired",
        spend,
        Err(Error::Expired),
        |s: &mut Scenario| s.context.height = 101
    );
    case!(
        "TIME-before",
        spend,
        Err(Error::NotYetValid),
        |s: &mut Scenario| s.intent.valid_from_height = 11
    );
    case!(
        "TIME-inverted",
        spend,
        Err(Error::InvalidValidityRange),
        |s: &mut Scenario| s.intent.valid_from_height = 101
    );
    case!("TIME-start", spend, Ok(1), |s: &mut Scenario| s
        .context
        .height =
        0);
    case!("TIME-end", spend, Ok(1), |s: &mut Scenario| s
        .context
        .height =
        100);
    case!(
        "REF-epoch",
        spend,
        Err(Error::StaleEpoch),
        |s: &mut Scenario| s.current.as_mut().unwrap().auth_epoch = 1
    );
    case!(
        "REF-old-nonce",
        spend,
        Err(Error::ReplayedNonce),
        |s: &mut Scenario| s.intent.authorization_refs[0].sequence = 3
    );
    case!(
        "REF-future-nonce",
        spend,
        Err(Error::NonceMismatch),
        |s: &mut Scenario| s.intent.authorization_refs[0].sequence = 5
    );
    case!(
        "REF-old-recovery",
        begin,
        Err(Error::ReplayedNonce),
        |s: &mut Scenario| s.current.as_mut().unwrap().recovery_seq = 1
    );
    case!(
        "REF-future-recovery",
        begin,
        Err(Error::NonceMismatch),
        |s: &mut Scenario| s.intent.authorization_refs[0].sequence = 1
    );
    case!(
        "REF-payment-does-not-invalidate-recovery",
        begin,
        Ok(13),
        |s: &mut Scenario| s.current.as_mut().unwrap().spend_nonce = u64::MAX
    );
    case!(
        "REF-resigned-bytes-required",
        spend,
        Err(Error::SignatureInvalid),
        |s: &mut Scenario| {
            s.current.as_mut().unwrap().spend_nonce = 5;
            s.intent.authorization_refs[0].sequence = 5;
        }
    );
    case!(
        "STATE-unknown",
        spend,
        Err(Error::UnknownSubject),
        |s: &mut Scenario| s.current = None
    );
    case!(
        "STATE-unregistered",
        spend,
        Err(Error::UnknownSubject),
        |s: &mut Scenario| s.context.registered_subjects.clear()
    );
    case!(
        "STATE-frozen",
        spend,
        Err(Error::AccountFrozen),
        |s: &mut Scenario| s.current.as_mut().unwrap().status = AuthorityStatus::RecoveryPending
    );
    case!(
        "STATE-pending",
        begin,
        Err(Error::AlreadyPending),
        |s: &mut Scenario| s.current.as_mut().unwrap().status = AuthorityStatus::RecoveryPending
    );
    case!(
        "CREATE-duplicate-before-capacity",
        create,
        Err(Error::SubjectExists),
        |s: &mut Scenario| {
            let id = s.create().subject_id;
            s.context.registered_subjects.push(id);
        }
    );
    case!(
        "CREATE-capacity",
        create,
        Err(Error::ResourceLimit),
        |s: &mut Scenario| s
            .context
            .registered_subjects
            .push(SubjectId::from_bytes([99; 48]))
    );
    case!(
        "CREATE-root",
        create,
        Err(Error::RecoveryCommitmentMismatch),
        |s: &mut Scenario| s.create().recovery_commitment = Digest::from_bytes([99; 48])
    );
    case!(
        "CREATE-initial-version",
        create,
        Err(Error::InvalidPolicy),
        |s: &mut Scenario| s.create().recovery_descriptor.recovery_version = 1
    );
    case!(
        "TARGET-digest",
        begin,
        Err(Error::RecoveryTargetMismatch),
        |s: &mut Scenario| s.begin().target_digest = Digest::from_bytes([99; 48])
    );
    case!(
        "TARGET-root",
        begin,
        Err(Error::RecoveryCommitmentMismatch),
        |s: &mut Scenario| s.begin().next_recovery_commitment = Digest::from_bytes([99; 48])
    );
    case!(
        "FEE-create",
        create,
        Err(Error::FeeMismatch),
        |s: &mut Scenario| s.intent.exact_fee = 1
    );
    case!(
        "FEE-spend",
        spend,
        Err(Error::FeeMismatch),
        |s: &mut Scenario| s.intent.fee_payer = None
    );
    case!(
        "FEE-completion",
        begin,
        Err(Error::FeeMismatch),
        |s: &mut Scenario| s.begin().completion_fee = 4
    );
    case!(
        "OVERFLOW-nonce",
        spend,
        Err(Error::ArithmeticOverflow),
        |s: &mut Scenario| {
            s.current.as_mut().unwrap().spend_nonce = u64::MAX;
            s.intent.authorization_refs[0].sequence = u64::MAX;
        }
    );
    case!(
        "OVERFLOW-epoch",
        begin,
        Err(Error::ArithmeticOverflow),
        |s: &mut Scenario| {
            s.current.as_mut().unwrap().auth_epoch = u64::MAX;
            s.intent.authorization_refs[0].auth_epoch = u64::MAX;
        }
    );
    case!(
        "LIMIT-members",
        create,
        Err(Error::ResourceLimit),
        |s: &mut Scenario| {
            let p = &mut s.create().payment_policy;
            p.participants = vec![p.participants[0].clone(); 9];
        }
    );
    case!(
        "KEY-false-alias",
        create,
        Err(Error::DuplicateKey),
        |s: &mut Scenario| {
            let p = &mut s.create().recovery_descriptor.recovery_policy.participants;
            p[1].all_of[0].public_key = p[0].all_of[0].public_key.clone();
        }
    );
    case!(
        "KEY-length",
        create,
        Err(Error::InvalidKeyLength),
        |s: &mut Scenario| {
            s.create().payment_policy.participants[0].all_of[0]
                .public_key
                .pop();
        }
    );
    case!(
        "COMPLETE-not-yet-supported",
        spend,
        Err(Error::UnsupportedOperation),
        |s: &mut Scenario| {
            s.intent.purpose = Purpose::RecoveryComplete;
            s.intent.authorization_refs.clear();
            s.witnesses = WitnessSet::default();
            s.intent.payload = Payload::RecoveryComplete(RecoveryComplete {
                subject_id: s.current.as_ref().unwrap().subject_id,
                begin_intent_id: IntentId::from_bytes([0; 48]),
                old_auth_epoch: 0,
                consumed_recovery_seq: 0,
                target_digest: Digest::from_bytes([0; 48]),
            });
        }
    );
    case!(
        "ORDER-asset-before-overflow",
        spend,
        Err(Error::InvalidAsset),
        |s: &mut Scenario| {
            s.current.as_mut().unwrap().spend_nonce = u64::MAX;
            s.intent.authorization_refs[0].sequence = u64::MAX;
            let Payload::Spend(value) = &mut s.intent.payload else {
                panic!()
            };
            value.asset_id = 1;
        }
    );
    case!(
        "ORDER-fee-before-overflow",
        spend,
        Err(Error::FeeMismatch),
        |s: &mut Scenario| {
            s.current.as_mut().unwrap().spend_nonce = u64::MAX;
            s.intent.authorization_refs[0].sequence = u64::MAX;
            s.intent.exact_fee = 2;
        }
    );
    case!(
        "ORDER-recovery-fee-before-overflow",
        begin,
        Err(Error::FeeMismatch),
        |s: &mut Scenario| {
            s.current.as_mut().unwrap().recovery_seq = u64::MAX;
            s.intent.authorization_refs[0].sequence = u64::MAX;
            s.intent.exact_fee = 1;
        }
    );
    for (id, scenario, expected) in &cases {
        let before = scenario.current.clone();
        let actual = scenario.check();
        export::save(id, scenario, *expected, actual);
        assert_eq!(actual, *expected, "{id}");
        assert_eq!(scenario.current, before, "{id}: verifier mutated state");
    }
    println!(
        "Policy vectors passed: {} ({} positive, {} negative).",
        cases.len(),
        cases.iter().filter(|c| c.2.is_ok()).count(),
        cases.iter().filter(|c| c.2.is_err()).count()
    );
}

#[test]
fn authorization_capability_rechecks_current_relevant_state() {
    for name in ["spend", "begin"] {
        let s = Scenario::new(name);
        let canonical = encode_intent(&s.intent).unwrap();
        let authorized =
            verify_authorization(&s.context, s.current.as_ref(), &canonical, &s.witnesses).unwrap();
        let mut current = s.current.clone().unwrap();
        assert_eq!(authorized.recheck(&s.context, Some(&current)), Ok(()));
        current.auth_epoch += 1;
        assert_eq!(
            authorized.recheck(&s.context, Some(&current)),
            Err(Error::StaleEpoch)
        );
        current.auth_epoch -= 1;
        if name == "spend" {
            current.spend_nonce += 1;
        } else {
            current.recovery_seq += 1;
        }
        assert_eq!(
            authorized.recheck(&s.context, Some(&current)),
            Err(Error::ReplayedNonce)
        );
        if name == "begin" {
            current.recovery_seq -= 1;
            current.spend_nonce = u64::MAX;
            assert_eq!(authorized.recheck(&s.context, Some(&current)), Ok(()));
        }
        let mut expired = s.context.clone();
        expired.height = 101;
        assert_eq!(
            authorized.recheck(&expired, s.current.as_ref()),
            Err(Error::Expired)
        );
    }
    let s = Scenario::new("create");
    let canonical = encode_intent(&s.intent).unwrap();
    let authorized = verify_authorization(&s.context, None, &canonical, &s.witnesses).unwrap();
    let Payload::Create(create) = &s.intent.payload else {
        panic!()
    };
    let mut changed = s.context.clone();
    changed.registered_subjects.push(create.subject_id);
    assert_eq!(
        authorized.recheck(&changed, None),
        Err(Error::SubjectExists)
    );
}

#[test]
fn genesis_requires_the_trusted_digest_and_every_bound_pop() {
    let canonical = decode_intent(&fixture("bootstrap.cbor")).unwrap();
    let Payload::Create(create) = &canonical.intent().payload else {
        panic!()
    };
    let config = GenesisConfig {
        chain_id: canonical.intent().context.chain_id,
        bootstrap: *create.clone(),
    };
    let digest = canonical.intent().context.genesis_digest;
    let witnesses = decode_witnesses(&fixture("genesis-witnesses.cbor")).unwrap();
    let verified = verify_genesis(&config, digest, &witnesses, 7).unwrap();
    assert_eq!(verified.configuration(), &config);
    assert_eq!(verified.chain(), &canonical.intent().context);
    assert_eq!(verified.signature_checks(), 7);
    assert_eq!(
        verify_genesis(&config, Digest::from_bytes([0; 48]), &witnesses, 7).unwrap_err(),
        Error::WrongContext
    );
    assert_eq!(
        verify_genesis(&config, digest, &witnesses, 6).unwrap_err(),
        Error::ResourceLimit
    );
    let mut missing = witnesses.clone();
    missing.key_pop.pop();
    assert_eq!(
        verify_genesis(&config, digest, &missing, 7).unwrap_err(),
        Error::InvalidPop
    );
    let transplanted = decode_witnesses(&fixture("create-witnesses.cbor")).unwrap();
    assert_eq!(
        verify_genesis(&config, digest, &transplanted, 7).unwrap_err(),
        Error::InvalidPop
    );
}

#[test]
fn policy_purpose_and_template_are_checked_separately() {
    let mut s = Scenario::new("create");
    let c = s.create();
    assert_eq!(
        validate_policy(&c.payment_policy, AuthorityPurpose::Recovery),
        Err(Error::WrongDomain)
    );
    let mut p = c.recovery_descriptor.recovery_policy.clone();
    p.policy_version = 2;
    assert_eq!(
        validate_policy(&p, AuthorityPurpose::Recovery),
        Err(Error::InvalidPolicy)
    );
    let mut r = c.recovery_descriptor.clone();
    r.recovery_policy.participants.pop();
    assert_eq!(
        validate_configuration(&c.payment_policy, &r),
        Err(Error::InvalidPolicy)
    );
    let mut r = c.recovery_descriptor.clone();
    r.recovery_policy.participants[2].all_of.pop();
    assert_eq!(
        validate_configuration(&c.payment_policy, &r),
        Err(Error::InvalidPolicy)
    );
}

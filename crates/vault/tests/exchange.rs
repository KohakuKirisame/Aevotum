//! PUBLIC SYNTHETIC N0 fixture keys and inputs only.
use aevotum_sdk::{
    core::*,
    evidence::{self, ExpectedEndpoint, VerificationContext},
    policy::{
        self,
        execution::{Command, ExecutionState, Submission},
        local_log,
    },
    signing::SecretKey,
};
use aevotum_vault::{
    Error,
    keystore::{Binding, BoundKey},
    request::{self, ReviewedRequest},
};
use sha3::{Digest as Hash, Sha3_384};
use std::{path::Path, sync::OnceLock};

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../policy/tests/fixtures")
            .join(name),
    )
    .unwrap()
}
struct Context {
    trust: VerificationContext,
    bundle: Vec<u8>,
    genesis_bundle: Vec<u8>,
    genesis_trust: VerificationContext,
}
fn context() -> &'static Context {
    static CONTEXT: OnceLock<Context> = OnceLock::new();
    CONTEXT.get_or_init(|| {
        let carrier = decode_intent(&fixture("bootstrap.cbor")).unwrap();
        let Payload::Create(bootstrap) = &carrier.intent().payload else {
            panic!()
        };
        let config = GenesisConfig {
            chain_id: carrier.intent().context.chain_id,
            bootstrap: *bootstrap.clone(),
        };
        let g = encode_genesis(&config).unwrap();
        // Out-of-band anchor of the repository's public synthetic chain.
        let trusted = Digest::from_bytes([
            35, 164, 153, 19, 119, 82, 238, 8, 118, 145, 18, 163, 190, 197, 235, 181, 69, 16, 121,
            190, 50, 197, 194, 76, 232, 10, 185, 0, 138, 179, 241, 9, 7, 216, 219, 7, 20, 242, 112,
            102, 107, 248, 130, 159, 20, 162, 88, 168,
        ]);
        let proof = fixture("genesis-witnesses.cbor");
        let genesis = policy::verify_genesis(
            &config,
            trusted,
            &decode_witnesses(&proof).unwrap(),
            MAX_WITNESSES,
        )
        .unwrap();
        let registry = policy::Registry::n0_v1().unwrap();
        let mut state = ExecutionState::from_genesis(&genesis, &registry).unwrap();
        let mut events = Vec::new();
        let snapshot = |state: &ExecutionState, events: &[_]| {
            let summary = state.summary().unwrap();
            let log = local_log::encode(&g, &proof, events, summary).unwrap();
            (
                evidence::export(&log, trusted).unwrap().bytes().to_vec(),
                VerificationContext {
                    trusted_genesis: trusted,
                    expected_endpoint: ExpectedEndpoint::from_summary(summary),
                },
            )
        };
        let (genesis_bundle, genesis_trust) = snapshot(&state, &events);
        for command in [
            Command::AdvanceHeight(1),
            Command::Submit(Submission::capture(
                &fixture("create.cbor"),
                &fixture("create-witnesses.cbor"),
            )),
            Command::AdvanceHeight(2),
            Command::Submit(Submission::capture(
                &fixture("transitions/fund-1000.cbor"),
                &fixture("transitions/fund-1000-witnesses.cbor"),
            )),
            Command::AdvanceHeight(10),
        ] {
            let step = state.execute(command, &registry).unwrap();
            state = step.next;
            events.push(step.receipt);
        }
        let (bundle, trust) = snapshot(&state, &events);
        Context {
            trust,
            bundle,
            genesis_bundle,
            genesis_trust,
        }
    })
}
fn inputs(name: &str) -> (Vec<u8>, WitnessSet, Vec<u8>) {
    let raw = fixture(&format!("transitions/{name}.cbor"));
    let witnesses =
        decode_witnesses(&fixture(&format!("transitions/{name}-witnesses.cbor"))).unwrap();
    let proofs = encode_witnesses(&WitnessSet {
        authorization: vec![],
        key_pop: witnesses.key_pop.clone(),
    })
    .unwrap();
    (raw, witnesses, proofs)
}
fn request_for(name: &str) -> (Vec<u8>, ReviewedRequest, WitnessSet) {
    let c = context();
    let (raw, all, proofs) = inputs(name);
    let bytes = request::export(&raw, &proofs, &c.bundle, c.trust).unwrap();
    let review = ReviewedRequest::open(&bytes, c.trust).unwrap();
    (bytes, review, all)
}
fn response(id: Digest, group: &[Witness]) -> Vec<u8> {
    let mut bytes = b"AEVOTUM/VAULT_MEMBER/v1\n".to_vec();
    bytes.extend_from_slice(id.as_bytes());
    let witness = encode_witnesses(&WitnessSet {
        authorization: group.into(),
        key_pop: vec![],
    })
    .unwrap();
    bytes.extend_from_slice(&(witness.len() as u32).to_be_bytes());
    bytes.extend(witness);
    bytes
}
fn spending_key(binding: Binding) -> BoundKey {
    BoundKey::new(
        binding,
        SecretKey::from_seed(Suite::MlDsa65, &[11; 32]).unwrap(),
    )
    .unwrap()
}
fn binding(intent: &CanonicalIntent) -> Binding {
    let i = intent.intent();
    let r = &i.authorization_refs[0];
    Binding {
        chain_id: i.context.chain_id,
        genesis: i.context.genesis_digest,
        subject: r.subject_id,
        role: r.purpose,
        epoch: r.auth_epoch,
        participant: [1; 32],
    }
}

#[test]
fn checked_review_and_snapshot_must_match_even_if_the_file_checksum_is_recomputed() {
    let c = context();
    let (bytes, r, _) = request_for("begin");
    for label in [
        "RECOVERY_BEGIN",
        "Current epoch: 0",
        "Next epoch: 1",
        "Exact fee (native units): 2",
        "Reserved completion fee: 3",
        "Target digest:",
        "Next recovery fingerprint:",
        "Target proofs checked: 7",
        "Next recovery threshold: 2 of 3",
    ] {
        assert!(r.review().contains(label));
    }
    let mut fake = bytes.clone();
    let field = b"Target proofs checked: 7";
    let at = fake.windows(field.len()).position(|v| v == field).unwrap();
    fake[at + field.len() - 1] = b'9';
    let body = fake.len() - 48;
    let mut h = Sha3_384::new();
    h.update(b"AEVOTUM/VAULT_REQUEST_ID/v1\0");
    h.update(&fake[..body]);
    fake[body..].copy_from_slice(&h.finalize());
    assert!(matches!(
        ReviewedRequest::open(&fake, c.trust),
        Err(Error::ReviewMismatch)
    ));
    assert!(matches!(
        ReviewedRequest::open(&bytes, c.genesis_trust),
        Err(Error::Evidence)
    ));
    for cut in [0, 30, bytes.len() - 1] {
        assert!(ReviewedRequest::open(&bytes[..cut], c.trust).is_err());
    }
    let mut extra = bytes;
    extra.push(0);
    assert!(ReviewedRequest::open(&extra, c.trust).is_err());
}
#[test]
fn confirmation_before_signing_and_all_key_metadata_bind_the_spend() {
    let (_, r, _) = request_for("spend-100");
    for no in ["", "yes", "SIGN", "SIGN 00"] {
        assert!(matches!(r.confirm(no), Err(Error::Confirmation)));
    }
    let b = binding(r.intent());
    for wrong in [
        Binding { epoch: 1, ..b },
        Binding {
            chain_id: [0; 32],
            ..b
        },
        Binding {
            subject: SubjectId::from_bytes([0; 48]),
            ..b
        },
        Binding {
            role: AuthorityPurpose::Recovery,
            ..b
        },
        Binding {
            genesis: Digest::from_bytes([0; 48]),
            ..b
        },
        Binding {
            participant: [9; 32],
            ..b
        },
    ] {
        assert!(r.check_keys(&[spending_key(wrong)]).is_err());
    }
    let voted = r
        .confirm(&r.approval_text())
        .unwrap()
        .sign(&[spending_key(b)])
        .unwrap();
    assert_eq!(
        decode_witnesses(&r.assemble(&[&voted]).unwrap())
            .unwrap()
            .authorization
            .len(),
        1
    );
}
#[test]
fn each_return_file_is_one_complete_member_and_all_members_are_verified() {
    let (_, r, w) = request_for("begin");
    let a = response(r.id(), &w.authorization[..2]);
    let b = response(r.id(), &w.authorization[2..]);
    assert_eq!(
        r.assemble(&[&b, &a]).unwrap(),
        encode_witnesses(&w).unwrap()
    );
    assert_eq!(r.assemble(&[&a]).err(), Some(Error::Threshold));
    assert_eq!(r.assemble(&[&a, &a]).err(), Some(Error::Member));
    let half = response(r.id(), &w.authorization[..1]);
    assert_eq!(r.assemble(&[&half, &b]).err(), Some(Error::Member));
    let mut damaged = w.authorization[2..].to_vec();
    damaged[1].signature[0] ^= 1;
    assert_eq!(
        r.assemble(&[&a, &response(r.id(), &damaged)]).err(),
        Some(Error::Threshold)
    );
    let (_, other, _) = request_for("begin-height-max");
    assert_eq!(other.assemble(&[&a, &b]).err(), Some(Error::ReviewMismatch));
    assert_eq!(
        other
            .assemble(&[
                &response(other.id(), &w.authorization[..2]),
                &response(other.id(), &w.authorization[2..])
            ])
            .err(),
        Some(Error::Threshold)
    );
}
#[test]
fn unsigned_request_rejects_bad_target_proofs_fees_stale_epoch_and_preattached_votes() {
    let c = context();
    let (raw, all, proofs) = inputs("begin");
    let wrong = encode_witnesses(&WitnessSet::default()).unwrap();
    assert!(request::export(&raw, &wrong, &c.bundle, c.trust).is_err());
    assert_eq!(
        request::export(&raw, &encode_witnesses(&all).unwrap(), &c.bundle, c.trust).err(),
        Some(Error::Proofs)
    );
    let mut tamper = proofs.clone();
    *tamper.last_mut().unwrap() ^= 1;
    assert!(request::export(&raw, &tamper, &c.bundle, c.trust).is_err());
    for field in 0..3 {
        let mut message = decode_intent(&raw).unwrap().intent().clone();
        match field {
            0 => message.exact_fee += 1,
            1 => message.authorization_refs[0].auth_epoch += 1,
            _ => {
                if let Payload::RecoveryBegin(b) = &mut message.payload {
                    b.target_digest = Digest::from_bytes([0; 48]);
                }
            }
        }
        assert_eq!(
            request::export(
                encode_intent(&message).unwrap().as_bytes(),
                &proofs,
                &c.bundle,
                c.trust
            )
            .err(),
            Some(Error::Intent)
        );
    }
}
#[test]
fn enrollment_is_operation_bound_and_cannot_supply_a_current_authority_vote() {
    let c = context();
    let intent = decode_intent(&fixture("create.cbor")).unwrap();
    let verified = evidence::verify(&c.genesis_bundle, c.genesis_trust).unwrap();
    let Payload::Create(a) = &intent.intent().payload else {
        panic!()
    };
    let binding = Binding {
        chain_id: intent.intent().context.chain_id,
        genesis: c.trust.trusted_genesis,
        subject: a.subject_id,
        role: AuthorityPurpose::Spend,
        epoch: 0,
        participant: [1; 32],
    };
    let key = spending_key(binding);
    let registration = || request::Registration::review(&intent, &verified, &key).unwrap();
    assert!(registration().confirm_and_prove("SIGN 00").is_err());
    let r = registration();
    let challenge = r
        .description()
        .lines()
        .last()
        .unwrap()
        .strip_prefix("Proof ID: ")
        .unwrap()
        .to_string();
    let proof =
        decode_witnesses(&r.confirm_and_prove(&format!("PROVE {challenge}")).unwrap()).unwrap();
    assert!(proof.authorization.is_empty());
    assert_eq!(proof.key_pop.len(), 1);
    let msg = policy::registration_message(
        verified.state(),
        &intent,
        binding.role,
        binding.participant,
        Suite::MlDsa65,
    )
    .unwrap();
    assert!(
        aevotum_sdk::verify_signature(
            1,
            &key.public_key(),
            &encode_key_pop(&msg).unwrap(),
            KEY_POP_CONTEXT,
            &proof.key_pop[0].signature
        )
        .is_ok()
    );
    assert!(
        aevotum_sdk::verify_intent_signature(
            1,
            &key.public_key(),
            &intent,
            &proof.key_pop[0].signature
        )
        .is_err()
    );
}

#[test]
fn assembly_checks_the_attempt_budget_at_the_reviewed_endpoint() {
    let c = context();
    let mut journal = local_log::decode(&c.bundle[evidence::HEADER_BYTES..]).unwrap();
    let verified = evidence::verify(&c.bundle, c.trust).unwrap();
    let mut state = verified.execution().clone();
    let registry = policy::Registry::n0_v1().unwrap();
    let empty = encode_witnesses(&WitnessSet::default()).unwrap();
    for _ in 0..N0_MAX_HEIGHT_OPERATIONS {
        let step = state
            .execute(
                Command::Submit(Submission::capture(&[0], &empty)),
                &registry,
            )
            .unwrap();
        state = step.next;
        journal.events.push(step.receipt);
    }
    let log = local_log::encode(
        &journal.genesis,
        &journal.genesis_witnesses,
        &journal.events,
        state.summary().unwrap(),
    )
    .unwrap();
    let exported = evidence::export(&log, c.trust.trusted_genesis).unwrap();
    let trust = VerificationContext {
        expected_endpoint: exported.endpoint(),
        ..c.trust
    };
    let (intent, valid, proofs) = inputs("spend-100");
    let bytes = request::export(&intent, &proofs, exported.bytes(), trust).unwrap();
    let review = ReviewedRequest::open(&bytes, trust).unwrap();
    let vote = response(review.id(), &valid.authorization);
    assert_eq!(review.assemble(&[&vote]).err(), Some(Error::Threshold));
}

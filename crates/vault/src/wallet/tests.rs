use super::*;
use crate::keystore::Binding;
use aevotum_sdk::signing::{SecretKey, seed_bytes};

const SOURCE: &[u8] = include_bytes!("../../../policy/tests/fixtures/create.cbor");
const DESTINATION: &[u8] = include_bytes!("../../../policy/tests/fixtures/bootstrap.cbor");

fn key(binding: Binding, suite: Suite, label: u8) -> BoundKey {
    let secret = SecretKey::from_seed(suite, &vec![label; seed_bytes(suite)]).unwrap();
    BoundKey::new(binding, secret).unwrap()
}

fn requirement(key: &BoundKey) -> KeyRequirement {
    KeyRequirement {
        public_key: key.public_key(),
        suite: key.suite(),
        key_id: key.id(),
    }
}

#[test]
fn payment_requires_complete_distinct_members_and_bound_current_keys() {
    // These are already-authenticated local test inputs. The integration case
    // exercises the proof parser and node with independently generated leaves.
    let carrier = decode_intent(SOURCE).unwrap();
    let Payload::Create(source) = &carrier.intent().payload else {
        panic!()
    };
    let recipient = decode_intent(DESTINATION).unwrap();
    let Payload::Create(dest) = &recipient.intent().payload else {
        panic!()
    };
    let chain = carrier.intent().context.clone();
    let base = Binding {
        chain_id: chain.chain_id,
        genesis: chain.genesis_digest,
        role: AuthorityPurpose::Spend,
        subject: source.subject_id,
        epoch: 0,
        participant: [1; 32],
    };
    let other = Binding {
        participant: [8; 32],
        ..base
    };
    let keys = || {
        vec![
            key(base, Suite::MlDsa65, 51),
            key(base, Suite::SlhDsaSha2_192s, 52),
            key(other, Suite::MlDsa65, 53),
        ]
    };
    let valid = keys();
    let policy = Policy {
        policy_version: 1,
        purpose: AuthorityPurpose::Spend,
        threshold: 2,
        participants: vec![
            Participant {
                participant_id: base.participant,
                all_of: vec![requirement(&valid[0]), requirement(&valid[1])],
            },
            Participant {
                participant_id: other.participant,
                all_of: vec![requirement(&valid[2])],
            },
        ],
    };
    let auth = AuthoritySnapshot {
        subject_id: source.subject_id,
        auth_epoch: 0,
        spend_nonce: 2,
        recovery_seq: 1,
        payment_policy: policy.clone(),
        status: AuthorityStatus::Active,
        recovery_descriptor: source.recovery_descriptor.clone(),
        recovery_commitment: source.recovery_commitment,
    };
    let account = Account {
        subject: source.subject_id,
        epoch: 0,
        payment_nonce: 2,
        recovery_sequence: 1,
        payment_policy: policy_digest(&policy).unwrap(),
        recovery_commitment: source.recovery_commitment,
        balance: 1000,
        reserved_fee: 0,
        last_authority_event: Digest::from_bytes([0; 48]),
        pending: None,
    };
    let cp = Checkpoint {
        chain_id: base.chain_id,
        genesis: base.genesis,
        header_height: 5,
        app_hash: [1; 32],
    };
    let sender = Observation {
        checkpoint: cp,
        meta: Meta {
            chain,
            height: 4,
            fee_pool: 1,
        },
        account: Some(account.clone()),
        authority: Some(auth),
    };
    let receiver = Observation {
        account: Some(Account {
            subject: dest.subject_id,
            ..account
        }),
        authority: None,
        ..sender.clone()
    };
    let p = Payment::prepare(&sender, &receiver, 100, 10).unwrap();
    assert_eq!(
        p.sign(IntentId::from_bytes([99; 48]), &valid),
        Err("REQUEST_MISMATCH")
    );
    assert_eq!(p.sign(p.id(), &valid[..2]), Err("AUTHORIZATION_REJECTED"));
    assert_eq!(p.sign(p.id(), &valid[1..]), Err("MEMBER_MISMATCH"));
    let mut duplicates = keys();
    duplicates[1] = key(base, Suite::MlDsa65, 51);
    assert_eq!(p.sign(p.id(), &duplicates), Err("KEY_MISMATCH"));
    for binding in [
        Binding {
            chain_id: [99; 32],
            ..other
        },
        Binding {
            genesis: Digest::from_bytes([99; 48]),
            ..other
        },
        Binding {
            role: AuthorityPurpose::Recovery,
            ..other
        },
        Binding { epoch: 1, ..other },
        Binding {
            subject: dest.subject_id,
            ..other
        },
    ] {
        let mut wrong = keys();
        wrong[2] = key(binding, Suite::MlDsa65, 53);
        assert_eq!(p.sign(p.id(), &wrong), Err("KEY_MISMATCH"));
    }
    let frame = p.sign(p.id(), &valid).unwrap();
    let length = u32::from_be_bytes(frame[..4].try_into().unwrap()) as usize;
    let (intent, witnesses) = frame[4..].split_at(length);
    assert_eq!(decode_intent(intent).unwrap().id(), p.id());
    assert_eq!(decode_witnesses(witnesses).unwrap().authorization.len(), 3);
}

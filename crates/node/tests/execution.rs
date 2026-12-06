//! PUBLIC SYNTHETIC fixtures; predictable keys are never suitable for assets.
use aevotum_core::*;
use aevotum_node::{Error, LocalExecutor, StoreLimits};
use aevotum_policy::{
    self as policy,
    execution::{Budget, Command, MAX_RECEIPT_OVERHEAD, Outcome, Submission},
    local_log,
};
use std::{path::Path, sync::OnceLock};

const TRUSTED: Digest = Digest::from_bytes([
    35, 164, 153, 19, 119, 82, 238, 8, 118, 145, 18, 163, 190, 197, 235, 181, 69, 16, 121, 190, 50,
    197, 194, 76, 232, 10, 185, 0, 138, 179, 241, 9, 7, 216, 219, 7, 20, 242, 112, 102, 107, 248,
    130, 159, 20, 162, 88, 168,
]);
fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../policy/tests/fixtures")
            .join(name),
    )
    .unwrap()
}
fn genesis_bytes() -> Vec<u8> {
    let carrier = decode_intent(&fixture("bootstrap.cbor")).unwrap();
    let Payload::Create(bootstrap) = &carrier.intent().payload else {
        panic!()
    };
    encode_genesis(&GenesisConfig {
        chain_id: carrier.intent().context.chain_id,
        bootstrap: *bootstrap.clone(),
    })
    .unwrap()
}
fn initial() -> LocalExecutor {
    static INITIAL: OnceLock<LocalExecutor> = OnceLock::new();
    INITIAL
        .get_or_init(|| {
            LocalExecutor::create(
                &genesis_bytes(),
                &fixture("genesis-witnesses.cbor"),
                TRUSTED,
            )
            .unwrap()
        })
        .clone()
}
fn operation(executor: &mut LocalExecutor, name: &str) -> Outcome {
    let prefix = if name == "create" { "" } else { "transitions/" };
    executor
        .submit(
            &fixture(&format!("{prefix}{name}.cbor")),
            &fixture(&format!("{prefix}{name}-witnesses.cbor")),
        )
        .unwrap()
        .outcome
        .clone()
}
fn subject() -> SubjectId {
    let message = decode_intent(&fixture("create.cbor")).unwrap();
    let Payload::Create(create) = &message.intent().payload else {
        panic!()
    };
    create.subject_id
}
fn funded() -> LocalExecutor {
    let mut node = initial();
    node.advance(1).unwrap();
    assert!(operation(&mut node, "create").accepted());
    node.advance(2).unwrap();
    assert!(operation(&mut node, "fund-1000").accepted());
    node.advance(10).unwrap();
    node
}

#[test]
fn recovery_records_failures_and_replays_every_field() {
    let mut node = funded();
    assert!(operation(&mut node, "begin").accepted());
    let frozen = node.store().state().ledger().clone();
    assert_eq!(
        operation(&mut node, "spend-100"),
        Outcome::Rejected(policy::Error::AccountFrozen)
    );
    assert_eq!(node.store().state().ledger(), &frozen);
    assert_eq!(node.store().state().budget().operations, 2);
    assert_eq!(node.store().state().budget().signature_slots, 12);
    node.advance(11).unwrap();
    assert!(operation(&mut node, "credit-50").accepted());
    node.advance(29).unwrap();
    assert_eq!(
        operation(&mut node, "complete"),
        Outcome::Rejected(policy::Error::RecoveryTooEarly)
    );
    assert_eq!(node.store().state().budget().operations, 1);
    node.advance(30).unwrap();
    assert!(operation(&mut node, "complete").accepted());
    assert_eq!(
        operation(&mut node, "complete"),
        Outcome::Rejected(policy::Error::NoPendingRecovery)
    );
    node.advance(31).unwrap();
    assert_eq!(
        operation(&mut node, "spend-stale-epoch"),
        Outcome::Rejected(policy::Error::StaleEpoch)
    );
    assert_eq!(
        operation(&mut node, "spend-old-key"),
        Outcome::Rejected(policy::Error::SignatureInvalid)
    );
    assert!(operation(&mut node, "spend-new-0").accepted());
    assert_eq!(
        node.store()
            .state()
            .ledger()
            .account(subject())
            .unwrap()
            .balance,
        944
    );
    assert_eq!(node.store().state().ledger().fee_pool(), 8);
    assert_eq!(node.store().state().budget().operations, 3);
    assert_eq!(node.store().state().budget().signature_slots, 3);
    let bytes = node.store().encode().unwrap();
    assert_eq!(bytes.len(), node.store().encoded_size());
    let replayed = LocalExecutor::replay(&bytes, TRUSTED).unwrap();
    assert_eq!(replayed, node);
    assert_eq!(replayed.store().encode().unwrap(), bytes);
}

#[test]
fn same_height_order_preserves_the_actual_freeze_boundary() {
    let mut payment_first = funded();
    let mut recovery_first = payment_first.clone();
    assert!(operation(&mut payment_first, "spend-100").accepted());
    assert!(operation(&mut payment_first, "begin").accepted());
    assert!(operation(&mut recovery_first, "begin").accepted());
    assert_eq!(
        operation(&mut recovery_first, "spend-100"),
        Outcome::Rejected(policy::Error::AccountFrozen)
    );
    assert_eq!(
        payment_first
            .store()
            .state()
            .ledger()
            .account(subject())
            .unwrap()
            .balance,
        894
    );
    assert_eq!(
        recovery_first
            .store()
            .state()
            .ledger()
            .account(subject())
            .unwrap()
            .balance,
        995
    );
    assert_ne!(
        payment_first.summary().unwrap().head,
        recovery_first.summary().unwrap().head
    );
    assert_eq!(
        payment_first.store().state().budget(),
        recovery_first.store().state().budget()
    );
}

#[test]
fn failed_attempts_consume_count_and_invalid_heights_never_reset_it() {
    let mut node = initial();
    let original = node.store().state().ledger().clone();
    let empty = encode_witnesses(&WitnessSet::default()).unwrap();
    for _ in 0..64 {
        assert_eq!(
            node.submit(&[0], &empty).unwrap().outcome,
            Outcome::Rejected(policy::Error::MalformedEncoding)
        );
    }
    assert_eq!(
        node.store().state().budget(),
        Budget {
            bytes: 384,
            operations: 64,
            signature_slots: 0
        }
    );
    assert_eq!(
        node.submit(&[0], &empty).unwrap().outcome,
        Outcome::BudgetExceeded
    );
    let exhausted = node.store().state().budget();
    assert_eq!(exhausted.bytes, 390);
    for height in [0, u64::MAX as u128 + 1, u128::MAX] {
        assert_eq!(
            node.advance(height).unwrap().outcome,
            Outcome::Rejected(policy::Error::InvalidHeight)
        );
        assert_eq!(node.store().state().budget(), exhausted);
        assert_eq!(node.store().state().ledger(), &original);
    }
    node.advance(1).unwrap();
    assert_eq!(node.store().state().budget(), Budget::default());
    assert_eq!(
        node.submit(&[0], &empty).unwrap().outcome,
        Outcome::Rejected(policy::Error::MalformedEncoding)
    );
    assert_eq!(node.store().state().budget().operations, 1);
    assert_eq!(
        LocalExecutor::replay(&node.store().encode().unwrap(), TRUSTED).unwrap(),
        node
    );
}

#[test]
fn byte_reservations_and_overflow_sentinels_are_bounded_and_replayable() {
    let mut node = initial();
    let witnesses = vec![0; MAX_OPERATION_BYTES - 1];
    for _ in 0..4 {
        assert_eq!(
            node.submit(&[0], &witnesses).unwrap().outcome,
            Outcome::Rejected(policy::Error::MalformedEncoding)
        );
    }
    assert_eq!(node.store().state().budget().bytes, N0_MAX_HEIGHT_BYTES);
    assert_eq!(
        node.submit(&[0], &witnesses).unwrap().outcome,
        Outcome::BudgetExceeded
    );
    assert_eq!(
        LocalExecutor::replay(&node.store().encode().unwrap(), TRUSTED).unwrap(),
        node
    );
    for (intent, witnesses) in [
        (
            vec![0; MAX_INTENT_BYTES * 2],
            vec![0; MAX_OPERATION_BYTES * 2],
        ),
        (vec![0], vec![0; MAX_OPERATION_BYTES * 2]),
    ] {
        let mut node = initial();
        let receipt = node.submit(&intent, &witnesses).unwrap();
        assert_eq!(
            receipt.outcome,
            Outcome::Rejected(policy::Error::ResourceLimit)
        );
        assert!(receipt.command.observed_bytes() <= MAX_OPERATION_BYTES + 1);
        assert_eq!(receipt.reservation.signature_slots, 48);
        let Command::Submit(observed) = &receipt.command else {
            panic!()
        };
        assert!(observed.oversized());
        if intent.len() > MAX_INTENT_BYTES {
            assert_eq!(observed.intent().len(), MAX_INTENT_BYTES + 1);
            assert!(observed.witnesses().is_empty());
        }
        assert_eq!(
            LocalExecutor::replay(&node.store().encode().unwrap(), TRUSTED).unwrap(),
            node
        );
    }
}

fn extra_witnesses(count: u8) -> Vec<u8> {
    // PUBLIC SYNTHETIC zero signatures: these intentionally fail policy checks.
    encode_witnesses(&WitnessSet {
        authorization: (0..count)
            .map(|id| Witness {
                role: AuthorityPurpose::Spend,
                participant_id: [id; 32],
                suite: Suite::MlDsa65,
                key_id: KeyId::from_bytes([id; 48]),
                signature: vec![0; 3309],
            })
            .collect(),
        key_pop: vec![],
    })
    .unwrap()
}
#[test]
fn signature_slots_count_failed_attempts_and_still_allow_zero_signature_completion() {
    let mut node = funded();
    assert!(operation(&mut node, "begin").accepted());
    node.advance(30).unwrap();
    let create = fixture("create.cbor");
    for _ in 0..21 {
        assert_eq!(
            node.submit(&create, &extra_witnesses(48)).unwrap().outcome,
            Outcome::Rejected(policy::Error::SubjectExists)
        );
    }
    assert_eq!(node.store().state().budget().signature_slots, 1008);
    assert_eq!(
        node.submit(&create, &extra_witnesses(16)).unwrap().outcome,
        Outcome::Rejected(policy::Error::SubjectExists)
    );
    assert_eq!(node.store().state().budget().signature_slots, 1024);
    assert!(operation(&mut node, "complete").accepted());
    assert_eq!(node.store().state().budget().signature_slots, 1024);
    assert_eq!(
        node.submit(&create, &extra_witnesses(1)).unwrap().outcome,
        Outcome::BudgetExceeded
    );
    assert_eq!(node.store().state().ledger().fee_pool(), 6);
    assert_eq!(
        LocalExecutor::replay(&node.store().encode().unwrap(), TRUSTED).unwrap(),
        node
    );
}

#[test]
fn capacity_rejection_does_not_commit_state_budget_or_receipt() {
    let genesis = genesis_bytes();
    let witnesses = fixture("genesis-witnesses.cbor");
    let mut node = LocalExecutor::with_limits(
        &genesis,
        &witnesses,
        TRUSTED,
        StoreLimits {
            max_events: 1,
            ..StoreLimits::default()
        },
    )
    .unwrap();
    node.advance(1).unwrap();
    let before = node.clone();
    assert_eq!(node.submit(&[0], &[]), Err(Error::StoreCapacity));
    assert_eq!(node, before);
    let mut node = LocalExecutor::with_limits(
        &genesis,
        &witnesses,
        TRUSTED,
        StoreLimits {
            max_events: 10,
            max_bytes: local_log::initial_size(&genesis, &witnesses).unwrap()
                + MAX_RECEIPT_OVERHEAD,
        },
    )
    .unwrap();
    let before = node.clone();
    assert_eq!(node.advance(1), Err(Error::StoreCapacity));
    assert_eq!(node, before);
}

#[test]
fn malformed_or_context_spliced_journals_return_no_partial_executor() {
    let mut first = initial();
    first.advance(1).unwrap();
    first.advance(2).unwrap();
    let mut second = initial();
    second.advance(3).unwrap();
    second.advance(4).unwrap();
    let bytes = first.store().encode().unwrap();
    for cut in [
        0,
        local_log::MAGIC.len() - 1,
        bytes.len() - 1,
        bytes.len() - local_log::FOOTER_BYTES,
    ] {
        assert!(LocalExecutor::replay(&bytes[..cut], TRUSTED).is_err());
    }
    let mut tail = bytes.clone();
    tail.push(0);
    assert!(LocalExecutor::replay(&tail, TRUSTED).is_err());
    let mut terminal = bytes.clone();
    *terminal.last_mut().unwrap() ^= 1;
    assert_eq!(
        LocalExecutor::replay(&terminal, TRUSTED),
        Err(Error::TerminalMismatch)
    );
    assert_eq!(
        LocalExecutor::replay(&bytes, Digest::from_bytes([0; 48])),
        Err(Error::Protocol(policy::Error::WrongContext))
    );
    let mut journal = local_log::decode(&bytes).unwrap();
    journal.events[1] = second.store().events()[1].clone();
    let spliced = local_log::encode(
        &journal.genesis,
        &journal.genesis_witnesses,
        &journal.events,
        journal.terminal,
    )
    .unwrap();
    assert_eq!(
        LocalExecutor::replay(&spliced, TRUSTED),
        Err(Error::ReplayMismatch(1))
    );
    let mut malformed = local_log::MAGIC.to_vec();
    malformed.extend_from_slice(&u32::MAX.to_be_bytes());
    assert!(local_log::decode(&malformed).is_err());
}

#[test]
fn ordered_failure_digests_bind_input_even_when_the_ledger_does_not_change() {
    let mut first = initial();
    let mut second = initial();
    let mut repeat = initial();
    let empty = encode_witnesses(&WitnessSet::default()).unwrap();
    first.submit(&[0], &empty).unwrap();
    second.submit(&[1], &empty).unwrap();
    repeat.submit(&[0], &empty).unwrap();
    assert_eq!(first, repeat);
    assert_eq!(
        first.summary().unwrap().state_digest,
        second.summary().unwrap().state_digest
    );
    assert_eq!(
        first.store().state().budget(),
        second.store().state().budget()
    );
    assert_ne!(
        first.summary().unwrap().head,
        second.summary().unwrap().head
    );
    assert_ne!(
        first.summary().unwrap().execution_digest,
        second.summary().unwrap().execution_digest
    );
    // Both constructors retain exactly the same overflow sentinel.
    assert_eq!(
        Submission::capture(&vec![0; MAX_INTENT_BYTES + 2], &[1]),
        Submission::capture(&vec![0; MAX_INTENT_BYTES + 3], &[2])
    );
}

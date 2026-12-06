use super::*;
use crate::verify_genesis;
use std::{path::Path, sync::OnceLock};
mod export;

const TRUSTED_GENESIS: Digest = Digest::from_bytes([
    35, 164, 153, 19, 119, 82, 238, 8, 118, 145, 18, 163, 190, 197, 235, 181, 69, 16, 121, 190, 50,
    197, 194, 76, 232, 10, 185, 0, 138, 179, 241, 9, 7, 216, 219, 7, 20, 242, 112, 102, 107, 248,
    130, 159, 20, 162, 88, 168,
]);

#[derive(Clone)]
struct Operation {
    intent: Vec<u8>,
    witnesses: Vec<u8>,
}
impl Operation {
    fn canonical(&self) -> CanonicalIntent {
        decode_intent(&self.intent).unwrap()
    }
    fn mutate(&mut self, f: impl FnOnce(&mut Intent)) {
        let mut candidate = self.canonical().intent().clone();
        f(&mut candidate);
        self.intent = encode_intent(&candidate).unwrap().as_bytes().to_vec();
    }
    fn mutate_witnesses(&mut self, f: impl FnOnce(&mut WitnessSet)) {
        let mut value = decode_witnesses(&self.witnesses).unwrap();
        f(&mut value);
        self.witnesses = encode_witnesses(&value).unwrap();
    }
}
fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(name),
    )
    .unwrap()
}
fn op(name: &str) -> Operation {
    let prefix = if name == "create" {
        String::new()
    } else {
        "transitions/".into()
    };
    Operation {
        intent: fixture(&format!("{prefix}{name}.cbor")),
        witnesses: fixture(&format!("{prefix}{name}-witnesses.cbor")),
    }
}
fn subjects() -> (SubjectId, SubjectId) {
    let a = op("create").canonical();
    let Payload::Create(a) = &a.intent().payload else {
        panic!()
    };
    let b = decode_intent(&fixture("bootstrap.cbor")).unwrap();
    let Payload::Create(b) = &b.intent().payload else {
        panic!()
    };
    (a.subject_id, b.subject_id)
}
fn genesis() -> LedgerState {
    static STATE: OnceLock<LedgerState> = OnceLock::new();
    STATE
        .get_or_init(|| {
            let canonical = decode_intent(&fixture("bootstrap.cbor")).unwrap();
            let Payload::Create(bootstrap) = &canonical.intent().payload else {
                panic!()
            };
            let config = GenesisConfig {
                chain_id: [42; 32],
                bootstrap: *bootstrap.clone(),
            };
            let verified = verify_genesis(
                &config,
                TRUSTED_GENESIS,
                &decode_witnesses(&fixture("genesis-witnesses.cbor")).unwrap(),
                48,
            )
            .unwrap();
            LedgerState::from_genesis(&verified, &Registry::n0_v1().unwrap()).unwrap()
        })
        .clone()
}
fn at(s: &LedgerState, h: u64) -> LedgerState {
    if h == s.height {
        s.clone()
    } else {
        advance_height(s, u128::from(h)).unwrap()
    }
}
fn execute(s: &LedgerState, operation: &Operation) -> Transition {
    apply_encoded(
        s,
        &operation.intent,
        &operation.witnesses,
        s.height,
        &Registry::n0_v1().unwrap(),
    )
    .unwrap()
}
fn created() -> LedgerState {
    execute(&at(&genesis(), 1), &op("create")).next_state
}
fn funded(amount: u64) -> LedgerState {
    execute(&at(&created(), 2), &op(&format!("fund-{amount}"))).next_state
}
fn pending() -> LedgerState {
    execute(&at(&funded(1000), 10), &op("begin")).next_state
}

// Reproduce a small model trace with real signatures and the public fixture key.
fn signed_amount(name: &str, amount: u64) -> Operation {
    let mut operation = op(name);
    operation.mutate(|intent| {
        let Payload::Spend(spend) = &mut intent.payload else {
            panic!("expected payment fixture")
        };
        spend.amount = amount;
    });
    // PUBLIC SYNTHETIC seed, identical to generate_policy_fixtures.rs.
    let key = aevotum_crypto::SecretKey::from_seed(Suite::MlDsa65, &[11; 32]).unwrap();
    let signature = key
        .sign_intent_deterministic(&operation.canonical())
        .unwrap();
    operation.mutate_witnesses(|w| w.authorization[0].signature = signature);
    operation
}

#[test]
fn model_shared_nonce_counterexample_preserves_presigned_recovery() {
    let (a, b) = subjects();
    let initial = execute(&at(&created(), 2), &signed_amount("fund-1000", 7)).next_state;
    let initial = at(&initial, 10);
    let presigned = op("begin");
    // The same bytes authorize recovery both before and after the payment.
    assert_eq!(execute(&initial, &presigned).signature_checks, 11);
    let paid = execute(&initial, &signed_amount("spend-10", 1)).next_state;
    assert_eq!(paid, golden_spend(&initial, true, 5, 999_993, 2, 1));
    assert_eq!(paid.account(a).unwrap().authority.recovery_seq, 0);
    let recovered = execute(&paid, &presigned);
    assert_eq!(recovered.signature_checks, 11);
    assert_eq!(
        recovered.next_state,
        golden_begin(&paid, &presigned, 0, 4, 1, 30)
    );
    assert_eq!(recovered.next_state.account(b).unwrap().balance, 999_993);
    recovered.next_state.check_invariants().unwrap();
}

#[test]
fn model_cross_member_stitching_is_rejected_atomically() {
    let (a, _) = subjects();
    let state = execute(&at(&created(), 2), &signed_amount("fund-1000", 7)).next_state;
    let state = at(&state, 10);
    let before = state.clone();
    let mut request = op("begin");
    let all = decode_witnesses(&fixture("begin-witnesses.cbor")).unwrap();
    // Alice supplies both algorithms, Bob only ML, Carol only SLH.
    // Each family has two valid signatures, but only one member has a full AND.
    request.mutate_witnesses(|w| {
        w.authorization = [0, 1, 2, 5]
            .map(|index| all.authorization[index].clone())
            .to_vec();
    });
    let witnesses = decode_witnesses(&request.witnesses).unwrap();
    let policy = &state
        .account(a)
        .unwrap()
        .authority
        .recovery_descriptor
        .recovery_policy;
    for witness in &witnesses.authorization {
        let participant = policy
            .participants
            .iter()
            .find(|p| p.participant_id == witness.participant_id)
            .unwrap();
        let key = participant
            .all_of
            .iter()
            .find(|key| key.key_id == witness.key_id)
            .unwrap();
        aevotum_crypto::verify_intent(
            key.suite as u16,
            &key.public_key,
            &request.canonical(),
            &witness.signature,
        )
        .unwrap();
    }
    assert_eq!(
        apply_encoded(
            &state,
            &request.intent,
            &request.witnesses,
            state.height,
            &Registry::n0_v1().unwrap()
        ),
        Err(Error::PolicyUnsatisfied)
    );
    assert_eq!(state, before);
    for indices in [[0, 1, 2, 3], [0, 1, 4, 5]] {
        request.mutate_witnesses(|w| {
            w.authorization = indices
                .map(|index| all.authorization[index].clone())
                .to_vec();
        });
        let accepted = execute(&state, &request);
        assert_eq!(accepted.signature_checks, 11);
        assert_eq!(
            accepted.next_state,
            golden_begin(&state, &request, 2, 3, 1, 30)
        );
    }
}
fn recovered() -> LedgerState {
    execute(&at(&pending(), 30), &op("complete")).next_state
}

// Golden expectations set literal balances/fees/counters and retain all fields
// outside the operation's specified write set. They never invoke the reducer.
fn golden_create(s: &LedgerState) -> LedgerState {
    let canonical = op("create").canonical();
    let Payload::Create(c) = &canonical.intent().payload else {
        panic!()
    };
    let mut expected = s.clone();
    expected.accounts.insert(
        c.subject_id,
        Account {
            authority: AuthoritySnapshot {
                subject_id: c.subject_id,
                auth_epoch: 0,
                payment_policy: c.payment_policy.clone(),
                recovery_descriptor: c.recovery_descriptor.clone(),
                recovery_commitment: c.recovery_commitment,
                spend_nonce: 0,
                recovery_seq: 0,
                status: AuthorityStatus::Active,
            },
            balance: 0,
            reserved_fee: 0,
            pending: None,
            last_authority_event_id: Digest::from_bytes(*canonical.id().as_bytes()),
        },
    );
    expected
}
fn golden_spend(
    s: &LedgerState,
    from_a: bool,
    a_balance: u64,
    b_balance: u64,
    fee: u64,
    nonce: u64,
) -> LedgerState {
    let (a, b) = subjects();
    let mut expected = s.clone();
    expected.accounts.get_mut(&a).unwrap().balance = a_balance;
    expected.accounts.get_mut(&b).unwrap().balance = b_balance;
    expected
        .accounts
        .get_mut(&if from_a { a } else { b })
        .unwrap()
        .authority
        .spend_nonce = nonce;
    expected.fee_pool = fee;
    expected
}
fn golden_begin(
    s: &LedgerState,
    operation: &Operation,
    balance: u64,
    fee: u64,
    sequence: u64,
    ready: u64,
) -> LedgerState {
    let canonical = operation.canonical();
    let Payload::RecoveryBegin(b) = &canonical.intent().payload else {
        panic!()
    };
    let mut expected = s.clone();
    let account = expected.accounts.get_mut(&b.subject_id).unwrap();
    account.balance = balance;
    account.reserved_fee = 3;
    account.pending = Some(PendingRecovery {
        begin_intent_id: canonical.id(),
        old_auth_epoch: account.authority.auth_epoch,
        consumed_recovery_seq: account.authority.recovery_seq,
        target_digest: b.target_digest,
        next_payment_policy: b.next_payment_policy.clone(),
        next_recovery_descriptor: b.next_recovery_descriptor.clone(),
        next_recovery_commitment: b.next_recovery_commitment,
        start_height: s.height,
        ready_height: ready,
        completion_fee: 3,
    });
    account.authority.status = AuthorityStatus::RecoveryPending;
    account.authority.recovery_seq = sequence;
    account.last_authority_event_id = Digest::from_bytes(*canonical.id().as_bytes());
    expected.fee_pool = fee;
    expected
}
fn golden_complete(s: &LedgerState, operation: &Operation, epoch: u64, fee: u64) -> LedgerState {
    let (a, _) = subjects();
    let mut expected = s.clone();
    let account = expected.accounts.get_mut(&a).unwrap();
    let target = account.pending.clone().unwrap();
    account.authority.payment_policy = target.next_payment_policy;
    account.authority.recovery_descriptor = target.next_recovery_descriptor;
    account.authority.recovery_commitment = target.next_recovery_commitment;
    account.authority.auth_epoch = epoch;
    account.authority.status = AuthorityStatus::Active;
    account.pending = None;
    account.reserved_fee = 0;
    account.last_authority_event_id = Digest::from_bytes(*operation.canonical().id().as_bytes());
    expected.fee_pool = fee;
    expected
}

struct Runner {
    count: usize,
    positive: usize,
    negative: usize,
}
impl Runner {
    fn new() -> Self {
        Self {
            count: 0,
            positive: 0,
            negative: 0,
        }
    }
    fn check(
        &mut self,
        id: &str,
        state: &LedgerState,
        operation: &Operation,
        expected: Result<LedgerState, Error>,
        fault: bool,
    ) -> LedgerState {
        self.custom(
            id,
            state,
            operation,
            expected,
            fault,
            (state.height, &Registry::n0_v1().unwrap()),
        )
    }
    fn custom(
        &mut self,
        id: &str,
        state: &LedgerState,
        operation: &Operation,
        expected: Result<LedgerState, Error>,
        fault: bool,
        execution: (u64, &Registry),
    ) -> LedgerState {
        let (height, registry) = execution;
        let before = state.clone();
        let result = apply_encoded(
            state,
            &operation.intent,
            &operation.witnesses,
            height,
            registry,
        );
        let repeated = apply_encoded(
            state,
            &operation.intent,
            &operation.witnesses,
            height,
            registry,
        );
        assert_eq!(result, repeated, "{id}: nondeterministic");
        assert_eq!(*state, before, "{id}: input state changed");
        let actual = result
            .as_ref()
            .map(|t| t.next_state.clone())
            .map_err(|e| *e);
        export::apply_case(
            id,
            state,
            operation,
            height,
            registry,
            &expected,
            &actual,
            result.as_ref().ok().map(|t| t.signature_checks),
            fault,
        );
        assert_eq!(actual, expected, "{id}");
        self.count += 1;
        if let Ok(next) = actual {
            assert_eq!(next.total_supply(), 1_000_000, "{id}: supply");
            next.check_invariants().unwrap();
            self.positive += 1;
            next
        } else {
            self.negative += 1;
            before
        }
    }
    fn height(
        &mut self,
        id: &str,
        state: &LedgerState,
        to: u128,
        expected: Result<LedgerState, Error>,
    ) -> LedgerState {
        let before = state.clone();
        let actual = advance_height(state, to);
        assert_eq!(actual, advance_height(state, to));
        assert_eq!(*state, before);
        export::height_case(id, state, to, &expected, &actual);
        assert_eq!(actual, expected, "{id}");
        self.count += 1;
        match actual {
            Ok(next) => {
                self.positive += 1;
                next
            }
            Err(_) => {
                self.negative += 1;
                before
            }
        }
    }
    fn report(&self, label: &str) {
        println!(
            "{label}: {} cases ({} positive / {} negative)",
            self.count, self.positive, self.negative
        );
    }
}

#[test]
fn all_state_boundaries_preserve_atomicity() {
    let mut suite = Runner::new();
    let (a, b) = subjects();
    let g = at(&genesis(), 1);
    let s = at(&funded(1000), 10);
    let p = pending();
    let ready = at(&p, 30);
    let r = recovered();
    suite.check(
        "STATE-001",
        &s,
        &op("begin"),
        Ok(golden_begin(&s, &op("begin"), 995, 3, 1, 30)),
        false,
    );
    suite.check(
        "STATE-002",
        &p,
        &op("spend-100"),
        Err(Error::AccountFrozen),
        false,
    );
    let inbound = at(&p, 11);
    suite.check(
        "STATE-003",
        &inbound,
        &op("credit-50"),
        Ok(golden_spend(&inbound, false, 1045, 998948, 4, 2)),
        false,
    );
    suite.check(
        "STATE-004",
        &at(&p, 29),
        &op("complete"),
        Err(Error::RecoveryTooEarly),
        false,
    );
    suite.check(
        "STATE-005",
        &ready,
        &op("complete"),
        Ok(golden_complete(&ready, &op("complete"), 1, 6)),
        false,
    );
    suite.check(
        "STATE-006",
        &r,
        &op("complete"),
        Err(Error::NoPendingRecovery),
        false,
    );
    suite.check(
        "STATE-007",
        &r,
        &op("spend-stale-epoch"),
        Err(Error::StaleEpoch),
        false,
    );
    suite.check(
        "STATE-008",
        &r,
        &op("spend-new-0"),
        Ok(golden_spend(&r, true, 894, 999099, 7, 1)),
        false,
    );
    let before = at(&s, 10);
    let drained = suite.check(
        "STATE-009",
        &before,
        &op("spend-950"),
        Ok(golden_spend(&before, true, 49, 999949, 2, 1)),
        false,
    );
    suite.check(
        "STATE-010",
        &drained,
        &op("begin"),
        Ok(golden_begin(&drained, &op("begin"), 44, 4, 1, 30)),
        false,
    );
    let paid = execute(&s, &op("spend-100")).next_state;
    suite.check(
        "STATE-011",
        &paid,
        &op("begin"),
        Ok(golden_begin(&paid, &op("begin"), 894, 4, 1, 30)),
        false,
    );
    suite.check(
        "STATE-012",
        &p,
        &op("spend-100"),
        Err(Error::AccountFrozen),
        false,
    );
    suite.check(
        "STATE-013",
        &paid,
        &op("begin"),
        Ok(golden_begin(&paid, &op("begin"), 894, 4, 1, 30)),
        false,
    );
    let credited = execute(&s, &op("credit-50")).next_state;
    suite.check(
        "STATE-014",
        &credited,
        &op("begin"),
        Ok(golden_begin(&credited, &op("begin"), 1045, 4, 1, 30)),
        false,
    );
    suite.check(
        "STATE-015",
        &r,
        &op("begin2-replay"),
        Err(Error::ReplayedNonce),
        false,
    );
    for amount in [3, 4] {
        suite.check(
            &format!("STATE-016-{amount}"),
            &at(&funded(amount), 10),
            &op("begin"),
            Err(Error::InsufficientBalance),
            false,
        );
    }
    for field in ["target", "begin", "epoch", "sequence"] {
        let mut operation = op("complete");
        operation.mutate(|i| {
            let Payload::RecoveryComplete(c) = &mut i.payload else {
                panic!()
            };
            match field {
                "target" => c.target_digest = Digest::from_bytes([91; 48]),
                "begin" => c.begin_intent_id = IntentId::from_bytes([92; 48]),
                "epoch" => c.old_auth_epoch = 1,
                _ => c.consumed_recovery_seq = 1,
            }
        });
        suite.check(
            &format!("STATE-017-{field}"),
            &ready,
            &operation,
            Err(Error::RecoveryTargetMismatch),
            false,
        );
    }
    for name in ["begin", "begin-alternative"] {
        suite.check(
            &format!("STATE-018-{name}"),
            &p,
            &op(name),
            Err(Error::AlreadyPending),
            false,
        );
    }
    for kind in ["spend", "recovery", "epoch", "version", "height"] {
        let mut boundary = s.clone();
        let name = match kind {
            "spend" => {
                boundary.accounts.get_mut(&a).unwrap().authority.spend_nonce = u64::MAX;
                "spend-nonce-max"
            }
            "recovery" => {
                boundary
                    .accounts
                    .get_mut(&a)
                    .unwrap()
                    .authority
                    .recovery_seq = u64::MAX;
                "begin-sequence-max"
            }
            "epoch" => {
                boundary.accounts.get_mut(&a).unwrap().authority.auth_epoch = u64::MAX;
                "begin-epoch-max"
            }
            "version" => {
                let authority = &mut boundary.accounts.get_mut(&a).unwrap().authority;
                authority.recovery_descriptor.recovery_version = u64::MAX;
                authority.recovery_commitment = recovery_commitment(
                    &boundary.chain.chain_id,
                    a,
                    &authority.recovery_descriptor,
                )
                .unwrap();
                "begin-version-max"
            }
            _ => {
                boundary = advance_height(&boundary, u128::from(u64::MAX)).unwrap();
                "begin-height-max"
            }
        };
        boundary.check_invariants().unwrap();
        suite.check(
            &format!("STATE-019-{kind}"),
            &boundary,
            &op(name),
            Err(Error::ArithmeticOverflow),
            kind != "height",
        );
    }
    suite.check(
        "STATE-020",
        &s,
        &op("spend-amount-max"),
        Err(Error::ArithmeticOverflow),
        false,
    );
    for kind in ["chain", "genesis"] {
        let mut operation = op("spend-10");
        operation.mutate(|i| {
            if kind == "chain" {
                i.context.chain_id[0] ^= 1
            } else {
                i.context.genesis_digest = Digest::from_bytes([99; 48])
            }
        });
        suite.check(
            &format!("STATE-021-{kind}"),
            &s,
            &operation,
            Err(Error::WrongContext),
            false,
        );
    }
    let mut unknown = op("spend-10");
    unknown.mutate(|i| {
        let Payload::Spend(p) = &mut i.payload else {
            panic!()
        };
        p.to_subject = SubjectId::from_bytes([99; 48]);
    });
    suite.check("STATE-022", &s, &unknown, Err(Error::UnknownSubject), false);
    suite.check(
        "STATE-023",
        &s,
        &op("spend-self"),
        Err(Error::InvalidAmount),
        false,
    );
    let five = at(&funded(5), 10);
    let empty = suite.check(
        "STATE-024-begin",
        &five,
        &op("begin"),
        Ok(golden_begin(&five, &op("begin"), 0, 3, 1, 30)),
        false,
    );
    let empty = at(&empty, 30);
    suite.check(
        "STATE-024-complete",
        &empty,
        &op("complete"),
        Ok(golden_complete(&empty, &op("complete"), 1, 6)),
        false,
    );
    for kind in [
        "spend-fee",
        "begin-fee",
        "completion-reserve",
        "complete-fee",
        "payer",
    ] {
        let name = if kind == "complete-fee" {
            "complete"
        } else if kind.starts_with("begin") || kind == "completion-reserve" {
            "begin"
        } else {
            "spend-10"
        };
        let mut operation = op(name);
        operation.mutate(|i| match kind {
            "completion-reserve" => {
                let Payload::RecoveryBegin(b) = &mut i.payload else {
                    panic!()
                };
                b.completion_fee = 4;
            }
            "payer" => i.fee_payer = Some(b),
            _ => i.exact_fee += 1,
        });
        suite.check(
            &format!("STATE-025-{kind}"),
            if name == "complete" { &ready } else { &s },
            &operation,
            Err(Error::FeeMismatch),
            false,
        );
    }
    for kind in ["version", "digest"] {
        let mut registry = Registry::n0_v1().unwrap();
        if kind == "version" {
            registry.version = 2
        } else {
            registry.digest = Digest::from_bytes([99; 48]);
        }
        suite.custom(
            &format!("STATE-026-{kind}"),
            &s,
            &op("spend-10"),
            Err(Error::RegistryMismatch),
            false,
            (s.height, &registry),
        );
    }
    for kind in ["ordinary", "pop"] {
        let mut operation = op("complete");
        operation.mutate_witnesses(|w| {
            if kind == "ordinary" {
                w.authorization = decode_witnesses(&op("spend-10").witnesses)
                    .unwrap()
                    .authorization
            } else {
                w.key_pop = decode_witnesses(&op("begin").witnesses).unwrap().key_pop
            }
        });
        suite.check(
            &format!("STATE-027-{kind}"),
            &ready,
            &operation,
            Err(Error::UnexpectedWitness),
            false,
        );
    }
    let mut invalid = op("begin");
    invalid.mutate_witnesses(|w| w.key_pop.last_mut().unwrap().signature[0] ^= 1);
    suite.check("STATE-028", &s, &invalid, Err(Error::InvalidPop), false);
    let first = execute(&r, &op("spend-new-0")).next_state;
    let first = at(&first, 31);
    let second = suite.check(
        "STATE-029-begin2",
        &first,
        &op("begin2"),
        Ok(golden_begin(&first, &op("begin2"), 889, 9, 2, 51)),
        false,
    );
    let second = at(&second, 51);
    let second = suite.check(
        "STATE-029-complete2",
        &second,
        &op("complete2"),
        Ok(golden_complete(&second, &op("complete2"), 2, 12)),
        false,
    );
    suite.check(
        "STATE-029-new-payment",
        &second,
        &op("spend-generation2"),
        Ok(golden_spend(&second, true, 887, 999100, 13, 2)),
        false,
    );
    suite.check(
        "STATE-030",
        &s,
        &op("create"),
        Err(Error::SubjectExists),
        false,
    );
    let mut asset = op("spend-10");
    asset.mutate(|i| {
        let Payload::Spend(p) = &mut i.payload else {
            panic!()
        };
        p.asset_id = 1;
    });
    suite.check("STATE-031", &s, &asset, Err(Error::InvalidAsset), false);
    for name in ["spend-future", "begin-future"] {
        suite.check(
            &format!("STATE-032-{name}"),
            &s,
            &op(name),
            Err(Error::NonceMismatch),
            false,
        );
    }
    let mut invalid = op("create");
    invalid.mutate_witnesses(|w| w.key_pop.last_mut().unwrap().signature[0] ^= 1);
    suite.check("STATE-033", &g, &invalid, Err(Error::InvalidPop), false);
    let mut third = op("create");
    third.mutate(|i| {
        let Payload::Create(c) = &mut i.payload else {
            panic!()
        };
        c.subject_id = SubjectId::from_bytes([99; 48]);
    });
    suite.check("STATE-034", &s, &third, Err(Error::ResourceLimit), false);
    suite.check(
        "STATE-035",
        &s,
        &op("spend-zero"),
        Err(Error::InvalidAmount),
        false,
    );
    for height in [3, 40] {
        let endpoint = at(&funded(1000), height);
        suite.check(
            &format!("STATE-036-{height}"),
            &endpoint,
            &op("spend-window"),
            Ok(golden_spend(&endpoint, true, 989, 999009, 2, 1)),
            false,
        );
    }
    suite.check(
        "STATE-037",
        &funded(1000),
        &op("spend-window"),
        Err(Error::NotYetValid),
        false,
    );
    suite.check(
        "STATE-038",
        &at(&s, 41),
        &op("spend-window"),
        Err(Error::Expired),
        false,
    );
    suite.check("STATE-039", &g, &op("create"), Ok(golden_create(&g)), false);
    for kind in [
        "supply",
        "active-pending",
        "reserve",
        "frozen-target",
        "ready",
        "sequence",
    ] {
        let mut corrupt = p.clone();
        let account = corrupt.accounts.get_mut(&a).unwrap();
        match kind {
            "supply" => account.balance += 1,
            "active-pending" => account.authority.status = AuthorityStatus::Active,
            "reserve" => {
                account.reserved_fee -= 1;
                account.balance += 1;
            }
            "frozen-target" => {
                account.pending.as_mut().unwrap().next_payment_policy =
                    account.authority.payment_policy.clone()
            }
            "ready" => account.pending.as_mut().unwrap().ready_height += 1,
            _ => account.authority.recovery_seq += 1,
        }
        suite.check(
            &format!("STATE-040-{kind}"),
            &corrupt,
            &op("spend-10"),
            Err(Error::InvalidState),
            true,
        );
    }
    for to in [0, 9, 10, u128::from(u64::MAX) + 1] {
        suite.height(
            &format!("STATE-041-{to}"),
            &s,
            to,
            Err(Error::InvalidHeight),
        );
    }
    suite.custom(
        "HEIGHT-operation-cannot-select",
        &s,
        &op("spend-10"),
        Err(Error::InvalidHeight),
        false,
        (11, &Registry::n0_v1().unwrap()),
    );
    suite.check(
        "OLD-KEY-after-recovery",
        &r,
        &op("spend-old-key"),
        Err(Error::SignatureInvalid),
        false,
    );
    for kind in ["start", "end"] {
        let mut operation = op("complete");
        operation.mutate(|i| {
            if kind == "start" {
                i.valid_from_height += 1
            } else {
                i.expires_at_height -= 1
            }
        });
        suite.check(
            &format!("COMPLETE-window-{kind}"),
            &ready,
            &operation,
            Err(Error::InvalidValidityRange),
            false,
        );
    }
    suite.report("State boundaries");
}

struct Trace {
    name: &'static str,
    step: usize,
    state: LedgerState,
    suite: Runner,
}
impl Trace {
    fn new(name: &'static str) -> Self {
        let mut trace = Self {
            name,
            step: 0,
            state: genesis(),
            suite: Runner::new(),
        };
        trace.height(1);
        trace.submit("create", op("create"), Ok(golden_create(&trace.state)));
        trace.height(2);
        trace.submit(
            "fund",
            op("fund-1000"),
            Ok(golden_spend(&trace.state, false, 1000, 998999, 1, 1)),
        );
        trace
    }
    fn height(&mut self, height: u64) {
        self.step += 1;
        let id = format!("{}-{:03}-height-{height}", self.name, self.step);
        let mut expected = self.state.clone();
        expected.height = height;
        self.state = self
            .suite
            .height(&id, &self.state, u128::from(height), Ok(expected));
    }
    fn submit(&mut self, label: &str, operation: Operation, expected: Result<LedgerState, Error>) {
        self.step += 1;
        let id = format!("{}-{:03}-{label}", self.name, self.step);
        self.state = self
            .suite
            .check(&id, &self.state, &operation, expected, false);
    }
}

fn unique_offset(bytes: &[u8], needle: &[u8]) -> usize {
    let positions = bytes
        .windows(needle.len())
        .enumerate()
        .filter(|(_, part)| *part == needle)
        .map(|(i, _)| i)
        .collect::<Vec<_>>();
    assert_eq!(positions.len(), 1);
    positions[0]
}

#[test]
fn six_threat_traces_use_real_signatures_and_complete_golden_states() {
    let mut t = Trace::new("TRACE-001");
    t.height(10);
    t.submit(
        "begin",
        op("begin"),
        Ok(golden_begin(&t.state, &op("begin"), 995, 3, 1, 30)),
    );
    t.submit("frozen", op("spend-100"), Err(Error::AccountFrozen));
    t.height(11);
    t.submit(
        "inbound",
        op("credit-50"),
        Ok(golden_spend(&t.state, false, 1045, 998948, 4, 2)),
    );
    t.height(29);
    t.submit("early", op("complete"), Err(Error::RecoveryTooEarly));
    t.height(30);
    t.submit(
        "complete",
        op("complete"),
        Ok(golden_complete(&t.state, &op("complete"), 1, 7)),
    );
    t.submit("duplicate", op("complete"), Err(Error::NoPendingRecovery));
    t.height(31);
    t.submit("old-epoch", op("spend-stale-epoch"), Err(Error::StaleEpoch));
    t.submit(
        "new-policy",
        op("spend-new-0"),
        Ok(golden_spend(&t.state, true, 944, 999048, 8, 1)),
    );
    t.suite.report("TRACE-001");

    let mut t = Trace::new("TRACE-002");
    t.height(9);
    t.submit(
        "pre-freeze-drain",
        op("spend-950"),
        Ok(golden_spend(&t.state, true, 49, 999949, 2, 1)),
    );
    t.height(10);
    t.submit(
        "same-presigned-begin",
        op("begin"),
        Ok(golden_begin(&t.state, &op("begin"), 44, 4, 1, 30)),
    );
    t.height(30);
    t.submit(
        "remaining-only",
        op("complete"),
        Ok(golden_complete(&t.state, &op("complete"), 1, 7)),
    );
    t.suite.report("TRACE-002");
    let mut t = Trace::new("TRACE-002-low-balance");
    t.height(9);
    t.submit(
        "drain",
        op("spend-996"),
        Ok(golden_spend(&t.state, true, 3, 999995, 2, 1)),
    );
    t.height(10);
    t.submit("insufficient", op("begin"), Err(Error::InsufficientBalance));
    t.submit(
        "top-up",
        op("credit-2"),
        Ok(golden_spend(&t.state, false, 5, 999992, 3, 2)),
    );
    t.submit(
        "retry-original-begin",
        op("begin"),
        Ok(golden_begin(&t.state, &op("begin"), 0, 5, 1, 30)),
    );
    t.height(30);
    t.submit(
        "complete",
        op("complete"),
        Ok(golden_complete(&t.state, &op("complete"), 1, 8)),
    );
    t.suite.report("TRACE-002-low-balance");

    let mut t = Trace::new("TRACE-003-payment-first");
    t.height(10);
    t.submit(
        "spend",
        op("spend-100"),
        Ok(golden_spend(&t.state, true, 899, 999099, 2, 1)),
    );
    t.submit(
        "begin",
        op("begin"),
        Ok(golden_begin(&t.state, &op("begin"), 894, 4, 1, 30)),
    );
    t.height(30);
    t.submit(
        "complete",
        op("complete"),
        Ok(golden_complete(&t.state, &op("complete"), 1, 7)),
    );
    t.suite.report("TRACE-003-payment-first");
    let mut t = Trace::new("TRACE-003-recovery-first");
    t.height(10);
    t.submit(
        "begin",
        op("begin"),
        Ok(golden_begin(&t.state, &op("begin"), 995, 3, 1, 30)),
    );
    t.submit("spend", op("spend-100"), Err(Error::AccountFrozen));
    t.height(30);
    t.submit(
        "complete",
        op("complete"),
        Ok(golden_complete(&t.state, &op("complete"), 1, 6)),
    );
    t.suite.report("TRACE-003-recovery-first");

    let mut t = Trace::new("TRACE-004");
    t.height(10);
    let mut operation = op("spend-10");
    assert_eq!(&operation.intent[..5], &[0xa9, 0, 1, 1, 2]);
    operation.intent[4] = 5;
    t.submit(
        "unsupported-rotation",
        operation,
        Err(Error::UnsupportedOperation),
    );
    let mut operation = op("spend-10");
    let start = unique_offset(&operation.intent, &[0xa5, 0, 2, 1, 0x58, 0x30]);
    operation.intent[start] = 0xa6;
    operation.intent.extend([5, 0xf6]);
    t.submit(
        "unknown-payment-field",
        operation,
        Err(Error::MalformedEncoding),
    );
    let mut operation = op("begin-payment-only");
    let start = unique_offset(&operation.intent, &[1, 2, 2, 0, 3, 2, 4, 0, 5, 0x58, 0x30]);
    operation.intent[start + 1] = 1;
    operation.intent[start + 5] = 1;
    t.submit("payment-reference", operation, Err(Error::WrongDomain));
    t.submit(
        "payment-witness",
        op("begin-payment-only"),
        Err(Error::UnexpectedWitness),
    );
    t.submit(
        "forged-member-labels",
        op("begin-attacker-signatures"),
        Err(Error::SignatureInvalid),
    );
    t.suite.report("TRACE-004");
    let mut t = Trace::new("TRACE-004-locked");
    t.height(10);
    t.submit(
        "accepted-begin",
        op("begin"),
        Ok(golden_begin(&t.state, &op("begin"), 995, 3, 1, 30)),
    );
    t.height(30);
    let mut operation = op("complete");
    operation.mutate(|i| {
        let Payload::RecoveryComplete(p) = &mut i.payload else {
            panic!()
        };
        p.target_digest = Digest::from_bytes([99; 48]);
    });
    t.submit(
        "replace-target",
        operation,
        Err(Error::RecoveryTargetMismatch),
    );
    let mut operation = op("complete");
    operation.mutate_witnesses(|w| {
        w.authorization = decode_witnesses(&op("spend-10").witnesses)
            .unwrap()
            .authorization
    });
    t.submit(
        "extra-payment-witness",
        operation,
        Err(Error::UnexpectedWitness),
    );
    t.suite.report("TRACE-004-locked");

    let mut t = Trace::new("TRACE-005");
    t.height(4);
    t.submit(
        "payment-nonce",
        op("spend-10"),
        Ok(golden_spend(&t.state, true, 989, 999009, 2, 1)),
    );
    t.height(5);
    t.submit(
        "incoming-balance",
        op("credit-7"),
        Ok(golden_spend(&t.state, false, 996, 999001, 3, 2)),
    );
    t.height(10);
    t.submit(
        "unchanged-presigned-begin",
        op("begin-window"),
        Ok(golden_begin(&t.state, &op("begin-window"), 991, 5, 1, 30)),
    );
    t.submit(
        "repeat-begin",
        op("begin-window"),
        Err(Error::AlreadyPending),
    );
    t.height(30);
    t.submit(
        "complete",
        op("complete-window"),
        Ok(golden_complete(&t.state, &op("complete-window"), 1, 8)),
    );
    t.height(31);
    t.submit(
        "replayed-recovery-sequence",
        op("begin2-replay"),
        Err(Error::ReplayedNonce),
    );
    t.suite.report("TRACE-005");

    let mut t = Trace::new("TRACE-006");
    t.height(10);
    let mut operation = op("spend-10");
    operation.intent[2] = 2;
    t.submit("version", operation, Err(Error::UnsupportedVersion));
    for kind in ["chain", "genesis", "registry"] {
        let mut operation = op("spend-10");
        operation.mutate(|i| match kind {
            "chain" => i.context.chain_id[0] ^= 1,
            "genesis" => i.context.genesis_digest = Digest::from_bytes([99; 48]),
            _ => i.context.registry_digest = Digest::from_bytes([99; 48]),
        });
        t.submit(
            kind,
            operation,
            Err(if kind == "registry" {
                Error::RegistryMismatch
            } else {
                Error::WrongContext
            }),
        );
    }
    let mut operation = op("spend-10");
    operation.intent[4] = 3;
    t.submit("wrong-purpose", operation, Err(Error::WrongDomain));
    let mut operation = op("spend-10");
    operation.intent[4] = 5;
    t.submit(
        "unknown-purpose",
        operation,
        Err(Error::UnsupportedOperation),
    );
    let mut operation = op("spend-10");
    operation.mutate(|i| i.exact_fee = 2);
    t.submit("fee", operation, Err(Error::FeeMismatch));
    let mut operation = op("spend-10");
    operation.mutate(|i| {
        let Payload::Spend(p) = &mut i.payload else {
            panic!()
        };
        p.amount = 11;
    });
    t.submit(
        "message-replacement",
        operation,
        Err(Error::SignatureInvalid),
    );
    t.suite.report("TRACE-006");
}

#[test]
fn resource_rejection_and_exhaustion_cannot_write_state() {
    let mut suite = Runner::new();
    let s = at(&funded(1000), 10);
    let ready = at(&pending(), 30);
    let mut large = op("spend-10");
    large.intent = vec![0; MAX_INTENT_BYTES + 1];
    suite.check("LIMIT-intent", &s, &large, Err(Error::ResourceLimit), false);
    let mut large = op("complete");
    large.witnesses = vec![0; MAX_OPERATION_BYTES];
    suite.check(
        "LIMIT-operation",
        &ready,
        &large,
        Err(Error::ResourceLimit),
        false,
    );
    let mut many = op("spend-10");
    let entry = many.witnesses[3..many.witnesses.len() - 2].to_vec();
    many.witnesses = vec![0xa2, 0, 0x98, 49];
    for _ in 0..49 {
        many.witnesses.extend_from_slice(&entry);
    }
    many.witnesses.extend([1, 0x80]);
    suite.check(
        "LIMIT-components",
        &s,
        &many,
        Err(Error::ResourceLimit),
        false,
    );
    let mut malformed = op("spend-10");
    malformed.witnesses = vec![0xa2, 0, 0x80, 0, 0x80];
    suite.check(
        "DECODE-duplicate-witness-field",
        &s,
        &malformed,
        Err(Error::MalformedEncoding),
        false,
    );
    let mut spend = op("spend-10");
    spend.mutate(|i| {
        let Payload::Spend(p) = &mut i.payload else {
            panic!()
        };
        p.amount = 1000;
    });
    suite.check(
        "BALANCE-before-invalid-signature",
        &s,
        &spend,
        Err(Error::InsufficientBalance),
        false,
    );
    let s = at(&funded(5), 10);
    let mut spend = op("spend-10");
    spend.mutate(|i| {
        let Payload::Spend(p) = &mut i.payload else {
            panic!()
        };
        p.amount = 4;
    });
    // PUBLIC SYNTHETIC seed, identical to the committed fixture generator.
    let key = aevotum_crypto::SecretKey::from_seed(Suite::MlDsa65, &[11; 32]).unwrap();
    let signature = key.sign_intent_deterministic(&spend.canonical()).unwrap();
    spend.mutate_witnesses(|w| w.authorization[0].signature = signature);
    suite.check(
        "BALANCE-exact-payment",
        &s,
        &spend,
        Ok(golden_spend(&s, true, 0, 999998, 2, 1)),
        false,
    );
    suite.report("Resource and accounting boundaries");
}

#[test]
fn last_valid_height_and_error_precedence() {
    let mut suite = Runner::new();
    let state = at(&funded(1000), u64::MAX - 20);
    let frozen = suite.check(
        "BOUND-last-height-begin",
        &state,
        &op("begin-height-max"),
        Ok(golden_begin(
            &state,
            &op("begin-height-max"),
            995,
            3,
            1,
            u64::MAX,
        )),
        false,
    );
    let ready = at(&frozen, u64::MAX);
    let mut completion = op("complete");
    completion.mutate(|i| {
        i.valid_from_height = u64::MAX;
        let Payload::RecoveryComplete(c) = &mut i.payload else {
            panic!()
        };
        c.begin_intent_id = op("begin-height-max").canonical().id();
    });
    suite.check(
        "BOUND-last-height-complete",
        &ready,
        &completion,
        Ok(golden_complete(&ready, &completion, 1, 6)),
        false,
    );
    let poor = at(&funded(3), 10);
    let mut bad = op("begin");
    bad.mutate(|i| {
        let Payload::RecoveryBegin(b) = &mut i.payload else {
            panic!()
        };
        b.next_recovery_descriptor.delay_blocks = 21;
    });
    suite.check(
        "ORDER-target-binding-before-balance",
        &poor,
        &bad,
        Err(Error::RecoveryCommitmentMismatch),
        false,
    );
    bad.mutate(|i| {
        let Payload::RecoveryBegin(b) = &mut i.payload else {
            panic!()
        };
        b.next_recovery_commitment = recovery_commitment(
            &i.context.chain_id,
            b.subject_id,
            &b.next_recovery_descriptor,
        )
        .unwrap();
        b.target_digest = target_digest(
            b.subject_id,
            1,
            &b.next_payment_policy,
            &b.next_recovery_descriptor,
            b.next_recovery_commitment,
        )
        .unwrap();
    });
    suite.check(
        "ORDER-balance-before-template",
        &poor,
        &bad,
        Err(Error::InsufficientBalance),
        false,
    );
    let mut bad = op("begin");
    bad.mutate(|i| {
        i.exact_fee = 1;
        let Payload::RecoveryBegin(b) = &mut i.payload else {
            panic!()
        };
        b.target_digest = Digest::from_bytes([99; 48]);
    });
    suite.check(
        "ORDER-target-binding-before-fee",
        &poor,
        &bad,
        Err(Error::RecoveryTargetMismatch),
        false,
    );
    let mut bad = op("create");
    bad.mutate(|i| {
        i.exact_fee = 1;
        let Payload::Create(c) = &mut i.payload else {
            panic!()
        };
        c.recovery_commitment = Digest::from_bytes([99; 48]);
    });
    suite.check(
        "ORDER-create-root-before-fee",
        &at(&genesis(), 1),
        &bad,
        Err(Error::RecoveryCommitmentMismatch),
        false,
    );
    let mut bad = op("complete");
    bad.mutate(|i| {
        let Payload::RecoveryComplete(c) = &mut i.payload else {
            panic!()
        };
        c.target_digest = Digest::from_bytes([99; 48]);
    });
    suite.check(
        "ORDER-complete-early-before-target",
        &at(&pending(), 29),
        &bad,
        Err(Error::RecoveryTooEarly),
        false,
    );
    let ready = at(&pending(), 30);
    let mut registry = Registry::n0_v1().unwrap();
    registry.version = 2;
    suite.custom(
        "REGISTRY-complete",
        &ready,
        &op("complete"),
        Err(Error::RegistryMismatch),
        false,
        (30, &registry),
    );
    suite.report("Height and rejection precedence");
}

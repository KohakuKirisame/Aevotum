//! Offline replay of two-party application evidence against an independent anchor and endpoint.
use crate::{ExpectedEndpoint, VerificationContext};
use aevotum_core::{agreement::*, *};
use aevotum_policy::AuthorityStatus;
pub use aevotum_policy::agreements::{ConfirmedRecord, Event, Failure, Result, State};
use std::fmt::Write;

pub const PROFILE: &str = "agreement-replay-v1";
const HISTORY: &[u8] = b"AEVOTUM/EVIDENCE/agreement-replay-v1\n";
const REQUEST: &[u8] = b"AEVOTUM/AGREEMENT_REQUEST/v1\n";
const RESPONSE: &[u8] = b"AEVOTUM/AGREEMENT_RESPONSE/v1\n";
pub const MAX_REQUEST_BYTES: usize = MAX_HISTORY_BYTES + MAX_INTENT_BYTES + 128;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Trust {
    pub genesis: Digest,
    pub endpoint: ExpectedEndpoint,
}
impl Trust {
    pub fn from_text(anchor: &str, endpoint: &str) -> Result<Self> {
        let c = VerificationContext::from_text(anchor, endpoint)
            .map_err(|_| Failure::new("trust", "INVALID_CHECKPOINT"))?;
        Ok(Self {
            genesis: c.trusted_genesis,
            endpoint: c.expected_endpoint,
        })
    }
}
pub fn opening(g: &Genesis, base: &[u8], proofs: &[Vec<Witness>; 2]) -> Result<(Vec<u8>, Trust)> {
    let anchor = g.anchor()?;
    let endpoint = ExpectedEndpoint {
        event_count: 0,
        height: g.base_height,
        execution_digest: anchor,
    };
    let bytes = frame(
        HISTORY,
        &[
            &g.encode()?,
            base,
            &encode_votes(&proofs[0])?,
            &encode_votes(&proofs[1])?,
        ],
        MAX_HISTORY_BYTES,
    )?;
    let trust = Trust {
        genesis: anchor,
        endpoint,
    };
    verify(&bytes, trust)?;
    Ok((bytes, trust))
}
fn endpoint(state: &State) -> ExpectedEndpoint {
    ExpectedEndpoint {
        event_count: state.count(),
        height: state.ledger().height(),
        execution_digest: state.head(),
    }
}
pub struct History<'a> {
    bytes: &'a [u8],
    state: State,
}
impl History<'_> {
    pub fn state(&self) -> &State {
        &self.state
    }
    pub fn trust(&self) -> Trust {
        Trust {
            genesis: self.state.root(),
            endpoint: endpoint(&self.state),
        }
    }
    pub fn append(&self, e: &Event) -> Result<(Vec<u8>, Trust)> {
        let entry = e.encode()?;
        if self
            .bytes
            .len()
            .checked_add(4 + entry.len())
            .is_none_or(|n| n > MAX_HISTORY_BYTES)
        {
            return Err(Failure::new("limits", "RESOURCE_LIMIT"));
        }
        let next = self.state.apply(e)?;
        let mut parts = unframe(HISTORY, self.bytes, MAX_HISTORY_BYTES, 4 + MAX_EVENTS)?;
        parts.push(&entry);
        Ok((
            frame(HISTORY, &parts, MAX_HISTORY_BYTES)?,
            Trust {
                genesis: next.root(),
                endpoint: endpoint(&next),
            },
        ))
    }
    pub fn event(&self, index: usize) -> Result<Event> {
        let fields = unframe(HISTORY, self.bytes, MAX_HISTORY_BYTES, 4 + MAX_EVENTS)?;
        let bytes = fields
            .get(4..)
            .and_then(|events| events.get(index))
            .ok_or(Failure::new("history", "EVENT_NOT_FOUND"))?;
        Event::decode(bytes)
    }
    pub fn report(&self, target: Digest, documents: Option<&Opening>) -> Result<RecordReport> {
        let r = self
            .state
            .records()
            .iter()
            .find(|r| r.digest == target)
            .ok_or(Failure::new("history", "RECORD_NOT_FOUND"))?;
        let document = match documents {
            None => "missing",
            Some(open) if open.commitment()? == r.intent.commitment => "matched",
            Some(_) => "mismatch",
        };
        let latest = self
            .state
            .records()
            .iter()
            .rev()
            .find(|x| x.intent.agreement_id == r.intent.agreement_id)
            .unwrap();
        let mut current = [0; 2];
        for (i, p) in r.intent.parties.iter().enumerate() {
            current[i] = self
                .state
                .ledger()
                .account(p.authority.subject_id)
                .ok_or(Failure::new("state", "UNKNOWN_SUBJECT"))?
                .authority
                .auth_epoch;
        }
        Ok(RecordReport {
            record: r.clone(),
            latest_round: latest.intent.round,
            document,
            current_epochs: current,
            trust: self.trust(),
        })
    }
}

pub fn verify(input: &[u8], trust: Trust) -> Result<History<'_>> {
    let parts = unframe(HISTORY, input, MAX_HISTORY_BYTES, 4 + MAX_EVENTS)?;
    let [config, base, a, b, events @ ..] = parts.as_slice() else {
        return Err(Failure::new("format", "MISSING_OPENING"));
    };
    if config.len() > MAX_INTENT_BYTES
        || base.len() > crate::MAX_BUNDLE_BYTES
        || a.len() > MAX_OPERATION_BYTES
        || b.len() > MAX_OPERATION_BYTES
        || events.iter().any(|e| e.len() > MAX_OPERATION_BYTES)
    {
        return Err(Failure::new("limits", "RESOURCE_LIMIT"));
    }
    let g = Genesis::decode(config)?;
    if g.anchor()? != trust.genesis {
        return Err(Failure::new("trust", "WRONG_GENESIS"));
    }
    if events.len() as u64 != trust.endpoint.event_count {
        return Err(Failure::new("completeness", "EVENT_COUNT_MISMATCH"));
    }
    let grants = [decode_votes(a)?, decode_votes(b)?];
    let base = crate::verify(
        base,
        VerificationContext {
            trusted_genesis: g.base_genesis,
            expected_endpoint: ExpectedEndpoint {
                event_count: g.base_events,
                height: g.base_height,
                execution_digest: g.base_end,
            },
        },
    )
    .map_err(|e| Failure::new("base", e.code))?;
    let mut state = State::from_opening(base.state(), &g, &grants)?;
    for bytes in events {
        state = state.apply(&Event::decode(bytes)?)?;
    }
    if endpoint(&state) != trust.endpoint {
        return Err(Failure::new("endpoint", "ENDPOINT_MISMATCH"));
    }
    Ok(History {
        bytes: input,
        state,
    })
}

#[derive(Clone, Debug)]
pub struct RecordReport {
    pub record: ConfirmedRecord,
    pub latest_round: u64,
    pub document: &'static str,
    pub current_epochs: [u64; 2],
    pub trust: Trust,
}
impl RecordReport {
    pub fn to_json(&self) -> String {
        let r = &self.record;
        let mut parties = String::new();
        for (i, p) in r.intent.parties.iter().enumerate() {
            if i > 0 {
                parties.push(',');
            }
            write!(parties,r#"{{"role":"{}","subject":"{}","signing_epoch":"{}","current_epoch":"{}","action_nonce":"{}","policy_digest":"{}"}}"#,p.role,p.authority.subject_id,p.authority.auth_epoch,self.current_epochs[i],p.authority.sequence,p.authority.policy_digest).unwrap();
        }
        format!(
            r#"{{"profile":"agreement-replay-v1","outcome":"{}","document":"{}","document_commitment":"{}","signatures":"passed","historical_authority":"passed","local_inclusion":"passed","round":"{}","latest_round":"{}","record":"{}","event_index":"{}","confirmed_height":"{}","as_of_height":"{}","trusted_genesis":"{}","expected_endpoint":"{}","parties":[{}],"freshness":"unknown","distributed_finality":"not_applicable","civil_identity":"not_evaluated","representative_mandate":"not_evaluated","legal_effect":"not_evaluated","trusted_wall_time":"not_evaluated"}}"#,
            if self.document == "matched" {
                "verified"
            } else if self.document == "missing" {
                "incomplete"
            } else {
                "rejected"
            },
            self.document,
            r.intent.commitment,
            r.intent.round,
            self.latest_round,
            r.digest,
            r.index,
            r.height,
            self.trust.endpoint.height,
            self.trust.genesis,
            self.trust.endpoint,
            parties
        )
    }
}

pub fn export_request(history: &History<'_>, intent: &AgreementIntent) -> Result<Vec<u8>> {
    history.state.review(intent)?;
    Ok(frame(
        REQUEST,
        &[history.bytes, &intent.encode()?],
        MAX_REQUEST_BYTES,
    )?)
}
pub struct Reviewed<'a> {
    history: History<'a>,
    intent: AgreementIntent,
}
pub fn review_request(bytes: &[u8], trust: Trust) -> Result<Reviewed<'_>> {
    let parts = unframe(REQUEST, bytes, MAX_REQUEST_BYTES, 2)?;
    let [history, intent] = parts.as_slice() else {
        return Err(Failure::new("format", "INVALID_REQUEST"));
    };
    let intent = AgreementIntent::decode(intent)?;
    let history = verify(history, trust)?;
    history.state.review(&intent)?;
    Ok(Reviewed { history, intent })
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Capacity {
    Party,
    Sponsor,
}
impl Reviewed<'_> {
    pub fn intent(&self) -> &AgreementIntent {
        &self.intent
    }
    pub fn history(&self) -> &History<'_> {
        &self.history
    }

    pub fn signer(
        &self,
        id: SubjectId,
        capacity: Capacity,
    ) -> Result<(&AuthorizationRef, &Policy)> {
        let reference = match capacity {
            Capacity::Party => {
                &self
                    .intent
                    .parties
                    .iter()
                    .find(|p| p.authority.subject_id == id)
                    .ok_or(Failure::new("authorization", "UNLISTED_PARTY"))?
                    .authority
            }
            Capacity::Sponsor if self.intent.payer.subject_id == id => &self.intent.payer,
            Capacity::Sponsor => return Err(Failure::new("authorization", "WRONG_PAYER")),
        };
        Ok((reference, self.history.state.policy(id, reference.purpose)?))
    }
    pub fn response(
        &self,
        id: SubjectId,
        capacity: Capacity,
        votes: &[Witness],
    ) -> Result<Vec<u8>> {
        let (_, policy) = self.signer(id, capacity)?;
        let member = votes
            .first()
            .and_then(|v| {
                policy
                    .participants
                    .iter()
                    .find(|m| m.participant_id == v.participant_id)
            })
            .ok_or(Failure::new("authorization", "UNKNOWN_MEMBER"))?;
        if votes.len() != member.all_of.len()
            || votes.iter().zip(&member.all_of).any(|(v, k)| {
                v.participant_id != member.participant_id
                    || v.role != policy.purpose
                    || v.suite != k.suite
                    || v.key_id != k.key_id
            })
        {
            return Err(Failure::new("authorization", "INCOMPLETE_MEMBER"));
        }
        Ok(frame(
            RESPONSE,
            &[
                self.intent.id()?.as_bytes(),
                id.as_bytes(),
                &[capacity as u8],
                &encode_votes(votes)?,
            ],
            MAX_OPERATION_BYTES,
        )?)
    }
    pub fn collect(&self, responses: &[&[u8]]) -> Result<Event> {
        if responses.len() > MAX_WITNESSES
            || responses
                .iter()
                .try_fold(0usize, |s, r| s.checked_add(r.len()))
                .is_none_or(|s| s > MAX_OPERATION_BYTES)
        {
            return Err(Failure::new("limits", "RESOURCE_LIMIT"));
        }
        let mut approvals = [Vec::new(), Vec::new()];
        let mut sponsor = Vec::new();
        let intent_id = self.intent.id()?;
        for bytes in responses {
            let parts = unframe(RESPONSE, bytes, MAX_OPERATION_BYTES, 4)?;
            let [op, subject, kind, v] = parts.as_slice() else {
                return Err(Failure::new("format", "INVALID_RESPONSE"));
            };
            if *op != intent_id.as_bytes() {
                return Err(Failure::new("exchange", "WRONG_PROPOSAL"));
            }
            let id = SubjectId::from_bytes(
                (*subject)
                    .try_into()
                    .map_err(|_| Failure::new("format", "INVALID_SUBJECT"))?,
            );
            let capacity = match *kind {
                [0] => Capacity::Party,
                [1] => Capacity::Sponsor,
                _ => return Err(Failure::new("format", "INVALID_CAPACITY")),
            };
            let votes = decode_votes(v)?;
            self.response(id, capacity, &votes)?;
            match capacity {
                Capacity::Sponsor => sponsor.extend(votes),
                Capacity::Party => {
                    let i = self
                        .intent
                        .parties
                        .iter()
                        .position(|p| p.authority.subject_id == id)
                        .ok_or(Failure::new("authorization", "UNLISTED_PARTY"))?;
                    approvals[i].extend(votes);
                }
            }
        }
        for g in approvals.iter_mut().chain([&mut sponsor]) {
            g.sort_by_key(Witness::sort_key);
        }
        Ok(Event::Record {
            intent: Box::new(self.intent.clone()),
            approvals,
            sponsor,
        })
    }
}

// Commit a reviewed local recovery on the shared N0 reducer and export a complete replayable history.
pub fn extend_recovery(
    bundle: &[u8],
    trust: VerificationContext,
    commands: &[aevotum_policy::execution::Command],
) -> Result<crate::ExportedBundle> {
    use aevotum_policy::{
        Registry,
        execution::{Command, Outcome},
        local_log,
    };
    if commands.is_empty() || commands.len() > 2 {
        return Err(Failure::new("format", "INVALID_RECOVERY_SEQUENCE"));
    }
    let checked = crate::verify(bundle, trust).map_err(|e| Failure::new(e.stage, e.code))?;
    let mut journal = local_log::decode(&bundle[crate::HEADER_BYTES..])
        .map_err(|_| Failure::new("format", "INVALID_JOURNAL"))?;
    let mut state = checked.execution().clone();
    let registry = Registry::n0_v1()?;
    for (i, c) in commands.iter().enumerate() {
        match c {
            Command::AdvanceHeight(_) if i == 0 && commands.len() == 2 => {}
            Command::Submit(s)
                if i + 1 == commands.len()
                    && matches!(
                        decode_intent(s.intent())?.intent().purpose,
                        Purpose::RecoveryBegin | Purpose::RecoveryComplete
                    ) => {}
            _ => return Err(Failure::new("format", "INVALID_RECOVERY_SEQUENCE")),
        }
        let step = state
            .execute(c.clone(), &registry)
            .map_err(|_| Failure::new("state", "INVALID_EXECUTION"))?;
        match &step.receipt.outcome {
            Outcome::Accepted { .. } => {}
            Outcome::Rejected(e) => return Err((*e).into()),
            Outcome::BudgetExceeded => {
                return Err(Failure::new("limits", "HEIGHT_BUDGET_EXCEEDED"));
            }
        }
        journal.events.push(step.receipt);
        state = step.next;
    }
    let summary = state
        .summary()
        .map_err(|_| Failure::new("state", "INVALID_EXECUTION"))?;
    let log = local_log::encode(
        &journal.genesis,
        &journal.genesis_witnesses,
        &journal.events,
        summary,
    )
    .map_err(|_| Failure::new("limits", "JOURNAL_LIMIT"))?;
    crate::export(&log, trust.trusted_genesis).map_err(|e| Failure::new(e.stage, e.code))
}

/// Construct a permissionless completion for precisely the target already accepted by N0.
pub fn complete_recovery(
    bundle: &[u8],
    trust: VerificationContext,
    id: SubjectId,
    height: u64,
) -> Result<crate::ExportedBundle> {
    use aevotum_policy::execution::{Command, Submission};
    let state = crate::verify(bundle, trust).map_err(|e| Failure::new(e.stage, e.code))?;
    let a = state
        .state()
        .account(id)
        .ok_or(Failure::new("state", "UNKNOWN_SUBJECT"))?;
    let p = a
        .pending
        .as_ref()
        .ok_or(Failure::new("state", "NO_PENDING_RECOVERY"))?;
    if a.authority.status != AuthorityStatus::RecoveryPending || height < state.state().height() {
        return Err(Failure::new("state", "INVALID_HEIGHT"));
    }
    let payload = RecoveryComplete {
        subject_id: id,
        begin_intent_id: p.begin_intent_id,
        old_auth_epoch: p.old_auth_epoch,
        consumed_recovery_seq: p.consumed_recovery_seq,
        target_digest: p.target_digest,
    };
    let intent = Intent {
        protocol_version: PROTOCOL_VERSION,
        purpose: Purpose::RecoveryComplete,
        context: state.state().chain().clone(),
        authorization_refs: vec![],
        valid_from_height: p.ready_height,
        expires_at_height: u64::MAX,
        fee_payer: Some(id),
        exact_fee: N0_RECOVERY_COMPLETE_FEE,
        payload: Payload::RecoveryComplete(payload),
    };
    let bytes = encode_intent(&intent)?;
    let witnesses = encode_witnesses(&WitnessSet::default())?;
    let mut commands = vec![];
    if height > state.state().height() {
        commands.push(Command::AdvanceHeight(u128::from(height)));
    }
    commands.push(Command::Submit(Submission::capture(
        bytes.as_bytes(),
        &witnesses,
    )));
    extend_recovery(bundle, trust, &commands)
}

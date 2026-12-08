//! Deterministic local execution, resource reservations and ordered receipts.
//! Storage and file I/O belong to adapters. These rules establish no network finality.
use crate::{Error, LedgerState, Registry, VerifiedGenesis, advance_height, apply_encoded};
use aevotum_core::*;
mod codec;
pub use codec::{encode_account_projection, encode_state_projection, state_digest};

pub const MAX_RECEIPT_OVERHEAD: usize = 1_024;
pub const MAX_RECEIPT_BYTES: usize = MAX_OPERATION_BYTES + 1 + MAX_RECEIPT_OVERHEAD;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Budget {
    pub bytes: u64,
    pub operations: u64,
    pub signature_slots: u64,
}
impl Budget {
    pub const LIMIT: Self = Self {
        bytes: N0_MAX_HEIGHT_BYTES,
        operations: N0_MAX_HEIGHT_OPERATIONS,
        signature_slots: N0_MAX_HEIGHT_SIGNATURE_CHECKS,
    };
    pub fn within_limit(self) -> bool {
        self.bytes <= Self::LIMIT.bytes
            && self.operations <= Self::LIMIT.operations
            && self.signature_slots <= Self::LIMIT.signature_slots
    }
    fn charge(self, cost: Self) -> (Self, bool) {
        let next = Self {
            bytes: self.bytes.saturating_add(cost.bytes),
            operations: self.operations.saturating_add(cost.operations),
            signature_slots: self.signature_slots.saturating_add(cost.signature_slots),
        };
        (
            Self {
                bytes: next.bytes.min(Self::LIMIT.bytes),
                operations: next.operations.min(Self::LIMIT.operations),
                signature_slots: next.signature_slots.min(Self::LIMIT.signature_slots),
            },
            next.within_limit(),
        )
    }
    pub fn to_diagnostic_json(self) -> String {
        format!(
            "{{\"bytes\":\"{}\",\"operations\":\"{}\",\"signature_slots\":\"{}\"}}",
            self.bytes, self.operations, self.signature_slots
        )
    }
}

/// Bounded observed input. Cropping is allowed only after an overflow sentinel:
/// the retained bytes already exceed an N0 limit and cannot become a valid intent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Submission {
    intent: Vec<u8>,
    witnesses: Vec<u8>,
}
impl Submission {
    pub fn capture(intent: &[u8], witnesses: &[u8]) -> Self {
        let intent = intent[..intent.len().min(MAX_INTENT_BYTES + 1)].to_vec();
        let witnesses = if intent.len() > MAX_INTENT_BYTES {
            vec![]
        } else {
            witnesses[..witnesses.len().min(MAX_OPERATION_BYTES + 1 - intent.len())].to_vec()
        };
        Self { intent, witnesses }
    }
    pub fn intent(&self) -> &[u8] {
        &self.intent
    }
    pub fn witnesses(&self) -> &[u8] {
        &self.witnesses
    }
    pub fn observed_bytes(&self) -> usize {
        self.intent.len() + self.witnesses.len()
    }
    pub fn oversized(&self) -> bool {
        self.intent.len() > MAX_INTENT_BYTES || self.observed_bytes() > MAX_OPERATION_BYTES
    }
    fn reservation(&self) -> Budget {
        let slots = if self.oversized() {
            MAX_WITNESSES
        } else {
            decode_witnesses(&self.witnesses)
                .map_or(MAX_WITNESSES, |w| w.authorization.len() + w.key_pop.len())
        };
        Budget {
            bytes: self.observed_bytes() as u64,
            operations: 1,
            signature_slots: slots as u64,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Command {
    Submit(Submission),
    AdvanceHeight(u128),
}
impl Command {
    pub fn observed_bytes(&self) -> usize {
        match self {
            Self::Submit(s) => s.observed_bytes(),
            Self::AdvanceHeight(_) => 0,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    Accepted {
        intent_id: Option<IntentId>,
        signature_checks: u64,
    },
    Rejected(Error),
    BudgetExceeded,
}
impl Outcome {
    pub fn accepted(&self) -> bool {
        matches!(self, Self::Accepted { .. })
    }
    pub fn to_diagnostic_json(&self) -> String {
        match self {
            Self::Accepted { intent_id, signature_checks } => {
                let id = intent_id.map_or("null".into(), |id| format!("\"{id}\""));
                format!("{{\"outcome\":\"accept\",\"code\":\"OK\",\"intent_id\":{id},\"signature_checks\":\"{signature_checks}\"}}")
            }
            Self::Rejected(error) => format!("{{\"outcome\":\"reject\",\"stage\":\"{}\",\"code\":\"{}\"}}", error.stage(), error.code()),
            Self::BudgetExceeded => "{\"outcome\":\"reject\",\"stage\":\"admission\",\"code\":\"HEIGHT_BUDGET_EXCEEDED\"}".into(),
        }
    }
}

/// A receipt is data, not an authorization capability. Decoded receipts must be
/// compared against re-execution from caller-trusted genesis.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Receipt {
    pub index: u64,
    pub height_before: u64,
    pub command: Command,
    pub outcome: Outcome,
    pub reservation: Budget,
    pub budget_before: Budget,
    pub budget_after: Budget,
    pub state_before: Digest,
    pub state_after: Digest,
    pub previous: Digest,
    pub digest: Digest,
}
impl Receipt {
    pub fn encode(&self) -> Result<Vec<u8>, ExecutionError> {
        codec::encode_receipt(self)
    }
    pub fn decode(bytes: &[u8]) -> Result<Self, ExecutionError> {
        codec::decode_receipt(bytes)
    }
    pub fn to_diagnostic_json(&self) -> String {
        let command = match &self.command {
            Command::Submit(s) => format!(
                "{{\"kind\":\"submit\",\"observed_bytes\":\"{}\",\"oversized_prefix\":{}}}",
                s.observed_bytes(),
                s.oversized()
            ),
            Command::AdvanceHeight(height) => {
                format!("{{\"kind\":\"advance_height\",\"to_height\":\"{height}\"}}")
            }
        };
        format!(
            "{{\"index\":\"{}\",\"height_before\":\"{}\",\"command\":{},\"result\":{},\"reservation\":{},\"budget_before\":{},\"budget_after\":{},\"state_before\":\"{}\",\"state_after\":\"{}\",\"previous\":\"{}\",\"digest\":\"{}\"}}",
            self.index,
            self.height_before,
            command,
            self.outcome.to_diagnostic_json(),
            self.reservation.to_diagnostic_json(),
            self.budget_before.to_diagnostic_json(),
            self.budget_after.to_diagnostic_json(),
            self.state_before,
            self.state_after,
            self.previous,
            self.digest
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Summary {
    pub event_count: u64,
    pub height: u64,
    pub budget: Budget,
    pub state_digest: Digest,
    pub execution_digest: Digest,
    pub head: Digest,
}
impl Summary {
    pub fn to_diagnostic_json(self) -> String {
        format!(
            "{{\"event_count\":\"{}\",\"height\":\"{}\",\"budget\":{},\"state_digest\":\"{}\",\"execution_digest\":\"{}\",\"event_head\":\"{}\"}}",
            self.event_count,
            self.height,
            self.budget.to_diagnostic_json(),
            self.state_digest,
            self.execution_digest,
            self.head
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExecutionError {
    Protocol(Error),
    MalformedRecord,
    NoncanonicalRecord,
    RecordLimit,
    SequenceOverflow,
    InvalidRegistry,
}
impl std::fmt::Display for ExecutionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Protocol(error) => write!(f, "{error}"),
            other => write!(f, "local/{other:?}"),
        }
    }
}
impl std::error::Error for ExecutionError {}
impl From<Error> for ExecutionError {
    fn from(error: Error) -> Self {
        Self::Protocol(error)
    }
}

/// Local execution state has no unchecked constructor or mutable ledger access.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExecutionState {
    ledger: LedgerState,
    budget: Budget,
    next_index: u64,
    head: Digest,
}
pub struct ExecutionStep {
    pub next: ExecutionState,
    pub receipt: Receipt,
}
impl ExecutionState {
    pub fn from_genesis(
        genesis: &VerifiedGenesis,
        registry: &Registry,
    ) -> Result<Self, ExecutionError> {
        let ledger = LedgerState::from_genesis(genesis, registry)?;
        let digest = state_digest(&ledger)?;
        let head = codec::initial_head(genesis.chain().genesis_digest, digest)?;
        Ok(Self {
            ledger,
            budget: Budget::default(),
            next_index: 0,
            head,
        })
    }
    pub fn ledger(&self) -> &LedgerState {
        &self.ledger
    }
    pub fn budget(&self) -> Budget {
        self.budget
    }
    pub fn summary(&self) -> Result<Summary, ExecutionError> {
        let state_digest = state_digest(&self.ledger)?;
        Ok(Summary {
            event_count: self.next_index,
            height: self.ledger.height(),
            budget: self.budget,
            state_digest,
            execution_digest: codec::execution_digest(
                state_digest,
                self.budget,
                self.next_index,
                self.head,
            )?,
            head: self.head,
        })
    }
    pub fn execute(
        &self,
        command: Command,
        registry: &Registry,
    ) -> Result<ExecutionStep, ExecutionError> {
        if registry.version != 1
            || registry.digest != self.ledger.chain().registry_digest
            || registry_digest().map_err(|e| ExecutionError::Protocol(e.into()))? != registry.digest
        {
            return Err(ExecutionError::InvalidRegistry);
        }
        let next_index = self
            .next_index
            .checked_add(1)
            .ok_or(ExecutionError::SequenceOverflow)?;
        let state_before = state_digest(&self.ledger)?;
        let mut next = self.clone();
        let (reservation, outcome) = match &command {
            Command::AdvanceHeight(height) => {
                let outcome = match advance_height(&self.ledger, *height) {
                    Ok(ledger) => {
                        next.ledger = ledger;
                        next.budget = Budget::default();
                        Outcome::Accepted {
                            intent_id: None,
                            signature_checks: 0,
                        }
                    }
                    Err(error) => Outcome::Rejected(error),
                };
                (Budget::default(), outcome)
            }
            Command::Submit(submission) => {
                let cost = submission.reservation();
                let (budget, admitted) = self.budget.charge(cost);
                next.budget = budget;
                let outcome = if !admitted {
                    Outcome::BudgetExceeded
                } else {
                    match apply_encoded(
                        &self.ledger,
                        submission.intent(),
                        submission.witnesses(),
                        self.ledger.height(),
                        registry,
                    ) {
                        Ok(transition) => {
                            next.ledger = transition.next_state;
                            Outcome::Accepted {
                                intent_id: Some(transition.intent_id),
                                signature_checks: transition.signature_checks as u64,
                            }
                        }
                        Err(error) => Outcome::Rejected(error),
                    }
                };
                (cost, outcome)
            }
        };
        let mut receipt = Receipt {
            index: self.next_index,
            height_before: self.ledger.height(),
            command,
            outcome,
            reservation,
            budget_before: self.budget,
            budget_after: next.budget,
            state_before,
            state_after: state_digest(&next.ledger)?,
            previous: self.head,
            digest: Digest::from_bytes([0; 48]),
        };
        receipt.digest = codec::receipt_digest(&receipt)?;
        next.head = receipt.digest;
        next.next_index = next_index;
        Ok(ExecutionStep { next, receipt })
    }
}

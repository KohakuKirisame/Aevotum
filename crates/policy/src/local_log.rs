//! Bounded local journal framing. Decoding validates format, never authorization.
use crate::execution::{
    Budget, ExecutionError, ExecutionState, MAX_RECEIPT_BYTES, Outcome, Receipt, Summary,
};
use aevotum_core::*;

mod history;
pub use history::HistoryEvent;

pub const MAGIC: &[u8] = b"AEVOTUM/LOCAL_LOG/v1\nexecution_profile=local\n";
pub const MAX_LOG_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_LOG_EVENTS: usize = 1024;
pub const FOOTER_BYTES: usize = 1 + 8 + 8 + 24 + 48 + 48 + 48;

/// Structurally decoded, untrusted data. Replay against an explicit trust anchor
/// before using any recorded result, budget or state digest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Journal {
    pub genesis: Vec<u8>,
    pub genesis_witnesses: Vec<u8>,
    pub events: Vec<Receipt>,
    pub terminal: Summary,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReplayError {
    Format(ExecutionError),
    GenesisFormat(aevotum_core::Error),
    Genesis(crate::Error),
    Execution(ExecutionError),
    EventMismatch { index: u64, actual: Outcome },
    TerminalMismatch,
}

/// A complete re-execution from explicitly trusted genesis. No unchecked import.
#[derive(Clone, Debug)]
pub struct VerifiedJournal {
    journal: Journal,
    state: ExecutionState,
    initial: Summary,
    genesis_signature_checks: usize,
}
impl VerifiedJournal {
    pub fn journal(&self) -> &Journal {
        &self.journal
    }
    pub fn state(&self) -> &ExecutionState {
        &self.state
    }
    pub fn initial(&self) -> Summary {
        self.initial
    }
    pub fn genesis_signature_checks(&self) -> usize {
        self.genesis_signature_checks
    }
    pub fn into_parts(self) -> (Journal, ExecutionState) {
        (self.journal, self.state)
    }
}

/// Shared offline replay for node and evidence consumers. Parse the entire
/// bounded journal before cryptographic work; return no partial state on failure.
pub fn replay(bytes: &[u8], trusted: Digest) -> Result<VerifiedJournal, ReplayError> {
    replay_steps(bytes, trusted, |_, _, _| {})
}

/// Return observed event details only after the entire journal has replayed successfully.
pub fn replay_with_history(
    bytes: &[u8],
    trusted: Digest,
) -> Result<(VerifiedJournal, Vec<HistoryEvent>), ReplayError> {
    let mut history = Vec::new();
    let journal = replay_steps(bytes, trusted, |before, receipt, after| {
        history.push(HistoryEvent::project(before, receipt, after));
    })?;
    Ok((journal, history))
}

fn replay_steps(
    bytes: &[u8],
    trusted: Digest,
    mut observe: impl FnMut(&crate::LedgerState, &Receipt, &crate::LedgerState),
) -> Result<VerifiedJournal, ReplayError> {
    let journal = decode(bytes).map_err(ReplayError::Format)?;
    let configuration = decode_genesis(&journal.genesis).map_err(ReplayError::GenesisFormat)?;
    let proof = decode_witnesses(&journal.genesis_witnesses).map_err(ReplayError::GenesisFormat)?;
    let genesis = crate::verify_genesis(&configuration, trusted, &proof, MAX_WITNESSES)
        .map_err(ReplayError::Genesis)?;
    let registry = crate::Registry::n0_v1().map_err(ReplayError::Genesis)?;
    let mut state =
        ExecutionState::from_genesis(&genesis, &registry).map_err(ReplayError::Execution)?;
    let initial = state.summary().map_err(ReplayError::Execution)?;
    for expected in &journal.events {
        let step = state
            .execute(expected.command.clone(), &registry)
            .map_err(ReplayError::Execution)?;
        if step.receipt != *expected {
            return Err(ReplayError::EventMismatch {
                index: expected.index,
                actual: step.receipt.outcome,
            });
        }
        observe(state.ledger(), &step.receipt, step.next.ledger());
        state = step.next;
    }
    if state.summary().map_err(ReplayError::Execution)? != journal.terminal {
        return Err(ReplayError::TerminalMismatch);
    }
    Ok(VerifiedJournal {
        journal,
        state,
        initial,
        genesis_signature_checks: genesis.signature_checks(),
    })
}

pub fn initial_size(genesis: &[u8], witnesses: &[u8]) -> Result<usize, ExecutionError> {
    if genesis.len() > MAX_INTENT_BYTES || genesis.len() + witnesses.len() > MAX_OPERATION_BYTES {
        return Err(ExecutionError::RecordLimit);
    }
    Ok(MAGIC.len() + 8 + genesis.len() + witnesses.len() + FOOTER_BYTES)
}

pub fn encode(
    genesis: &[u8],
    witnesses: &[u8],
    events: &[Receipt],
    terminal: Summary,
) -> Result<Vec<u8>, ExecutionError> {
    initial_size(genesis, witnesses)?;
    if events.len() > MAX_LOG_EVENTS
        || terminal.event_count != events.len() as u64
        || !terminal.budget.within_limit()
    {
        return Err(ExecutionError::RecordLimit);
    }
    let mut output = MAGIC.to_vec();
    for bytes in [genesis, witnesses] {
        output.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
        output.extend_from_slice(bytes);
    }
    for (index, event) in events.iter().enumerate() {
        if event.index != index as u64 {
            return Err(ExecutionError::MalformedRecord);
        }
        let bytes = event.encode()?;
        if output.len() + 5 + bytes.len() + FOOTER_BYTES > MAX_LOG_BYTES {
            return Err(ExecutionError::RecordLimit);
        }
        output.push(1);
        output.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
        output.extend_from_slice(&bytes);
    }
    output.push(0);
    for value in [
        terminal.event_count,
        terminal.height,
        terminal.budget.bytes,
        terminal.budget.operations,
        terminal.budget.signature_slots,
    ] {
        output.extend_from_slice(&value.to_be_bytes());
    }
    for digest in [
        terminal.state_digest,
        terminal.execution_digest,
        terminal.head,
    ] {
        output.extend_from_slice(digest.as_bytes());
    }
    Ok(output)
}

struct Reader<'a> {
    remaining: &'a [u8],
}
impl<'a> Reader<'a> {
    fn take(&mut self, length: usize) -> Result<&'a [u8], ExecutionError> {
        if length > self.remaining.len() {
            return Err(ExecutionError::MalformedRecord);
        }
        let (part, tail) = self.remaining.split_at(length);
        self.remaining = tail;
        Ok(part)
    }
    fn fixed<const N: usize>(&mut self) -> Result<[u8; N], ExecutionError> {
        self.take(N)?
            .try_into()
            .map_err(|_| ExecutionError::MalformedRecord)
    }
    fn u64(&mut self) -> Result<u64, ExecutionError> {
        Ok(u64::from_be_bytes(self.fixed()?))
    }
    fn blob(&mut self, maximum: usize) -> Result<&'a [u8], ExecutionError> {
        let length = u32::from_be_bytes(self.fixed()?) as usize;
        if length > maximum {
            return Err(ExecutionError::RecordLimit);
        }
        self.take(length)
    }
}
pub fn decode(bytes: &[u8]) -> Result<Journal, ExecutionError> {
    if bytes.len() > MAX_LOG_BYTES {
        return Err(ExecutionError::RecordLimit);
    }
    let mut r = Reader { remaining: bytes };
    if r.take(MAGIC.len())? != MAGIC {
        return Err(ExecutionError::MalformedRecord);
    }
    let genesis = r.blob(MAX_INTENT_BYTES)?;
    let witnesses = r.blob(MAX_OPERATION_BYTES - genesis.len())?;
    let mut events = Vec::new();
    loop {
        match r.take(1)?[0] {
            0 => break,
            1 if events.len() < MAX_LOG_EVENTS => {
                let receipt = Receipt::decode(r.blob(MAX_RECEIPT_BYTES)?)?;
                if receipt.index != events.len() as u64 {
                    return Err(ExecutionError::MalformedRecord);
                }
                events.push(receipt);
            }
            1 => return Err(ExecutionError::RecordLimit),
            _ => return Err(ExecutionError::MalformedRecord),
        }
    }
    let terminal = Summary {
        event_count: r.u64()?,
        height: r.u64()?,
        budget: Budget {
            bytes: r.u64()?,
            operations: r.u64()?,
            signature_slots: r.u64()?,
        },
        state_digest: Digest::from_bytes(r.fixed()?),
        execution_digest: Digest::from_bytes(r.fixed()?),
        head: Digest::from_bytes(r.fixed()?),
    };
    if !r.remaining.is_empty()
        || terminal.event_count != events.len() as u64
        || !terminal.budget.within_limit()
    {
        return Err(ExecutionError::MalformedRecord);
    }
    Ok(Journal {
        genesis: genesis.to_vec(),
        genesis_witnesses: witnesses.to_vec(),
        events,
        terminal,
    })
}

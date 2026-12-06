//! N0 local execution with an atomic in-memory state/receipt store.
//! No network finality, P2P service or database is implied by a local replay.
use aevotum_core::*;
use aevotum_policy::{
    self as policy, Registry,
    execution::{
        Command, ExecutionError, ExecutionState, ExecutionStep, MAX_RECEIPT_OVERHEAD, Receipt,
        Submission, Summary,
    },
    local_log,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StoreLimits {
    pub max_events: usize,
    pub max_bytes: usize,
}
impl Default for StoreLimits {
    fn default() -> Self {
        Self {
            max_events: local_log::MAX_LOG_EVENTS,
            max_bytes: local_log::MAX_LOG_BYTES,
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    Format(aevotum_core::Error),
    Protocol(policy::Error),
    Execution(ExecutionError),
    InvalidStoreLimits,
    StoreCapacity,
    ReplayMismatch(u64),
    TerminalMismatch,
}
impl From<aevotum_core::Error> for Error {
    fn from(value: aevotum_core::Error) -> Self {
        Self::Format(value)
    }
}
impl From<policy::Error> for Error {
    fn from(value: policy::Error) -> Self {
        Self::Protocol(value)
    }
}
impl From<ExecutionError> for Error {
    fn from(value: ExecutionError) -> Self {
        Self::Execution(value)
    }
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Format(error) => write!(f, "format/{error}"),
            Self::Protocol(error) => write!(f, "{error}"),
            Self::Execution(error) => write!(f, "{error}"),
            other => write!(f, "store/{other:?}"),
        }
    }
}
impl std::error::Error for Error {}

/// No mutable state, imported snapshot or standalone receipt commit is exposed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemoryStore {
    genesis: Vec<u8>,
    genesis_witnesses: Vec<u8>,
    state: ExecutionState,
    events: Vec<Receipt>,
    encoded_size: usize,
    limits: StoreLimits,
}
impl MemoryStore {
    pub fn state(&self) -> &ExecutionState {
        &self.state
    }
    pub fn events(&self) -> &[Receipt] {
        &self.events
    }
    pub fn encoded_size(&self) -> usize {
        self.encoded_size
    }
    pub fn limits(&self) -> StoreLimits {
        self.limits
    }
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        Ok(local_log::encode(
            &self.genesis,
            &self.genesis_witnesses,
            &self.events,
            self.state.summary()?,
        )?)
    }
    fn reserve_storage(&mut self, command: &Command) -> Result<(), Error> {
        if self.events.len() >= self.limits.max_events
            || self.encoded_size + 5 + command.observed_bytes() + MAX_RECEIPT_OVERHEAD
                > self.limits.max_bytes
        {
            return Err(Error::StoreCapacity);
        }
        self.events.try_reserve(1).map_err(|_| Error::StoreCapacity)
    }
    fn commit(&mut self, step: ExecutionStep, record_size: usize) {
        self.state = step.next;
        self.events.push(step.receipt);
        self.encoded_size += 5 + record_size;
    }
}

/// A synchronous host: caller order and caller-provided heights are authoritative
/// only for this local run. Every protocol decision stays in shared policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalExecutor {
    store: MemoryStore,
    registry: Registry,
}
impl LocalExecutor {
    pub fn create(genesis: &[u8], witnesses: &[u8], trusted: Digest) -> Result<Self, Error> {
        Self::with_limits(genesis, witnesses, trusted, StoreLimits::default())
    }
    pub fn with_limits(
        genesis: &[u8],
        witnesses: &[u8],
        trusted: Digest,
        limits: StoreLimits,
    ) -> Result<Self, Error> {
        if limits.max_events == 0
            || limits.max_events > local_log::MAX_LOG_EVENTS
            || limits.max_bytes > local_log::MAX_LOG_BYTES
        {
            return Err(Error::InvalidStoreLimits);
        }
        let encoded_size = local_log::initial_size(genesis, witnesses)?;
        if encoded_size > limits.max_bytes {
            return Err(Error::StoreCapacity);
        }
        let configuration = decode_genesis(genesis)?;
        let proof = decode_witnesses(witnesses)?;
        let verified = policy::verify_genesis(&configuration, trusted, &proof, MAX_WITNESSES)?;
        let registry = Registry::n0_v1()?;
        let state = ExecutionState::from_genesis(&verified, &registry)?;
        Ok(Self {
            store: MemoryStore {
                genesis: genesis.to_vec(),
                genesis_witnesses: witnesses.to_vec(),
                state,
                events: vec![],
                encoded_size,
                limits,
            },
            registry,
        })
    }
    pub fn store(&self) -> &MemoryStore {
        &self.store
    }
    pub fn summary(&self) -> Result<Summary, Error> {
        Ok(self.store.state.summary()?)
    }
    pub fn execute(&mut self, command: Command) -> Result<&Receipt, Error> {
        self.store.reserve_storage(&command)?;
        let step = self.store.state.execute(command, &self.registry)?;
        let size = step.receipt.encode()?.len();
        self.store.commit(step, size);
        Ok(&self.store.events[self.store.events.len() - 1])
    }
    pub fn submit(&mut self, intent: &[u8], witnesses: &[u8]) -> Result<&Receipt, Error> {
        self.execute(Command::Submit(Submission::capture(intent, witnesses)))
    }
    pub fn advance(&mut self, height: u128) -> Result<&Receipt, Error> {
        self.execute(Command::AdvanceHeight(height))
    }
    /// Full format validation precedes signature work. No partially replayed
    /// state is returned if a receipt or the terminal summary disagrees.
    pub fn replay(bytes: &[u8], trusted: Digest) -> Result<Self, Error> {
        let journal = local_log::decode(bytes)?;
        let mut executor = Self::create(&journal.genesis, &journal.genesis_witnesses, trusted)?;
        executor
            .store
            .events
            .try_reserve(journal.events.len())
            .map_err(|_| Error::StoreCapacity)?;
        for expected in journal.events {
            let step = executor
                .store
                .state
                .execute(expected.command.clone(), &executor.registry)?;
            if step.receipt != expected {
                return Err(Error::ReplayMismatch(expected.index));
            }
            let size = expected.encode()?.len();
            // The complete decoded log already passed the exact global byte/event bounds.
            executor.store.commit(step, size);
        }
        if executor.summary()? != journal.terminal {
            return Err(Error::TerminalMismatch);
        }
        Ok(executor)
    }
}

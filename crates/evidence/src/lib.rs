//! Offline local-replay-v1 verification with explicit external trust and endpoint.
//! No filesystem, network, clock, signer or node dependency is used here.
use aevotum_core::{ChainContext, Digest, registry_digest};
use aevotum_policy::{
    LedgerState,
    execution::{Command, ExecutionState, Outcome, Summary},
    local_log::{self, ReplayError, VerifiedJournal},
};
use std::{fmt, str::FromStr};
mod report;
pub use report::contract::{
    CheckStatus, EvidenceInspection, ReportInput, VERIFICATION_REPORT_PROFILE,
    VERIFICATION_REPORT_SCHEMA, VerificationReport, inspect,
};
pub use report::{Error, Report};

pub const PROFILE: &str = "local-replay-v1";
pub const MAGIC: &[u8] = b"AEVOTUM/EVIDENCE/local-replay-v1\nexecution_profile=local\n";
pub const HEADER_BYTES: usize = MAGIC.len() + 2 + 32 + 4 + 48 * 3 + 4;
pub const MAX_BUNDLE_BYTES: usize = local_log::MAX_LOG_BYTES + HEADER_BYTES;

/// Must come from the caller's trusted record or channel, independently of the
/// received bundle. The execution digest binds state, budget and ordered history.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExpectedEndpoint {
    pub event_count: u64,
    pub height: u64,
    pub execution_digest: Digest,
}
impl ExpectedEndpoint {
    pub fn from_summary(summary: Summary) -> Self {
        Self {
            event_count: summary.event_count,
            height: summary.height,
            execution_digest: summary.execution_digest,
        }
    }
}
impl fmt::Display for ExpectedEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}:{}:{}",
            self.event_count, self.height, self.execution_digest
        )
    }
}
impl FromStr for ExpectedEndpoint {
    type Err = Error;
    fn from_str(value: &str) -> Result<Self, Error> {
        let invalid = || Error::new("endpoint", "INVALID_EXPECTATION");
        if value.len() > 138 {
            return Err(invalid());
        }
        let parts: Vec<_> = value.split(':').collect();
        if parts.len() != 3 {
            return Err(invalid());
        }
        let number = |s: &str| -> Result<u64, Error> {
            if s.is_empty()
                || !s.bytes().all(|b| b.is_ascii_digit())
                || (s.len() > 1 && s.starts_with('0'))
            {
                return Err(invalid());
            }
            s.parse().map_err(|_| invalid())
        };
        let event_count = number(parts[0])?;
        let height = number(parts[1])?;
        if event_count > local_log::MAX_LOG_EVENTS as u64 {
            return Err(invalid());
        }
        Ok(Self {
            event_count,
            height,
            execution_digest: parse_digest(parts[2]).ok_or_else(invalid)?,
        })
    }
}

fn parse_digest(hex: &str) -> Option<Digest> {
    if hex.len() != 96
        || !hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    let mut bytes = [0; 48];
    for (i, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(Digest::from_bytes(bytes))
}

/// No implicit trust defaults and no optional endpoint verification mode.
#[derive(Clone, Copy, Debug)]
pub struct VerificationContext {
    pub trusted_genesis: Digest,
    pub expected_endpoint: ExpectedEndpoint,
}

impl VerificationContext {
    /// Parse the same external checkpoint syntax accepted by VerificationReport v1.
    pub fn from_text(anchor: &str, endpoint: &str) -> Result<Self, Error> {
        Ok(Self {
            trusted_genesis: parse_digest(anchor)
                .ok_or_else(|| Error::new("trust", "INVALID_ANCHOR"))?,
            expected_endpoint: endpoint.parse()?,
        })
    }
}

/// Constructed only after complete replay AND comparison to the external endpoint.
/// Reports are diagnostic data; this object carries the checked state.
/// ```compile_fail
/// use aevotum_evidence::VerifiedEvidence;
/// let fabricated = VerifiedEvidence {};
/// ```
#[derive(Clone, Debug)]
pub struct VerifiedEvidence {
    execution: ExecutionState,
    report: Report,
}
impl VerifiedEvidence {
    /// Replayed local execution state, including the remaining height budget.
    pub fn execution(&self) -> &ExecutionState {
        &self.execution
    }
    pub fn state(&self) -> &LedgerState {
        self.execution.ledger()
    }
    pub fn report(&self) -> &Report {
        &self.report
    }
    pub fn endpoint(&self) -> ExpectedEndpoint {
        self.report.endpoint()
    }
}

/// Export validates a local journal; it does not select trust for its recipient.
#[derive(Clone, Debug)]
pub struct ExportedBundle {
    bytes: Vec<u8>,
    endpoint: ExpectedEndpoint,
}
impl ExportedBundle {
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
    pub fn endpoint(&self) -> ExpectedEndpoint {
        self.endpoint
    }
}

fn replay(bytes: &[u8], trusted: Digest) -> Result<VerifiedJournal, Error> {
    local_log::replay(bytes, trusted).map_err(Error::from_replay)
}

pub fn export(journal: &[u8], trusted_genesis: Digest) -> Result<ExportedBundle, Error> {
    let verified = replay(journal, trusted_genesis)?;
    let chain = verified.state().ledger().chain();
    let mut bytes = Vec::with_capacity(HEADER_BYTES + journal.len());
    bytes.extend_from_slice(MAGIC);
    bytes.extend_from_slice(&1u16.to_be_bytes());
    bytes.extend_from_slice(&chain.chain_id);
    bytes.extend_from_slice(&chain.registry_version.to_be_bytes());
    bytes.extend_from_slice(chain.registry_digest.as_bytes());
    bytes.extend_from_slice(chain.genesis_digest.as_bytes());
    bytes.extend_from_slice(verified.initial().state_digest.as_bytes());
    bytes.extend_from_slice(&(journal.len() as u32).to_be_bytes());
    bytes.extend_from_slice(journal);
    Ok(ExportedBundle {
        bytes,
        endpoint: ExpectedEndpoint::from_summary(verified.journal().terminal),
    })
}

struct Envelope<'a> {
    chain: ChainContext,
    initial: Digest,
    journal: &'a [u8],
}
fn decode(bytes: &[u8]) -> Result<Envelope<'_>, Error> {
    let malformed = || Error::new("format", "MALFORMED");
    if bytes.len() > MAX_BUNDLE_BYTES {
        return Err(Error::new("format", "LIMIT"));
    }
    if bytes.len() < HEADER_BYTES {
        return Err(malformed());
    }
    if &bytes[..MAGIC.len()] != MAGIC {
        return Err(Error::new("format", "UNSUPPORTED_PROFILE"));
    }
    let mut rest = &bytes[MAGIC.len()..];
    fn take<const N: usize>(rest: &mut &[u8]) -> [u8; N] {
        // Header length is checked before any field read.
        let (part, tail) = rest.split_at(N);
        *rest = tail;
        let mut value = [0; N];
        value.copy_from_slice(part);
        value
    }
    if u16::from_be_bytes(take(&mut rest)) != 1 {
        return Err(Error::new("format", "UNSUPPORTED_VERSION"));
    }
    let chain = ChainContext {
        chain_id: take(&mut rest),
        registry_version: u32::from_be_bytes(take(&mut rest)),
        registry_digest: Digest::from_bytes(take(&mut rest)),
        genesis_digest: Digest::from_bytes(take(&mut rest)),
    };
    if chain.registry_version != 1
        || chain.registry_digest != registry_digest().map_err(|_| malformed())?
    {
        return Err(Error::new("format", "CONTEXT_MISMATCH"));
    }
    let initial = Digest::from_bytes(take(&mut rest));
    let length = u32::from_be_bytes(take(&mut rest)) as usize;
    if length > local_log::MAX_LOG_BYTES {
        return Err(Error::new("format", "LIMIT"));
    }
    if rest.len() != length {
        return Err(malformed());
    }
    Ok(Envelope {
        chain,
        initial,
        journal: rest,
    })
}

pub fn verify(bytes: &[u8], context: VerificationContext) -> Result<VerifiedEvidence, Error> {
    verify_using(bytes, context, |journal, anchor| {
        replay(journal, anchor).map(|v| (v, ()))
    })
    .map(|(verified, ())| verified)
}

fn verify_using<T>(
    bytes: &[u8],
    context: VerificationContext,
    replay_journal: impl FnOnce(&[u8], Digest) -> Result<(VerifiedJournal, T), Error>,
) -> Result<(VerifiedEvidence, T), Error> {
    if context.expected_endpoint.event_count > local_log::MAX_LOG_EVENTS as u64 {
        return Err(Error::new("endpoint", "INVALID_EXPECTATION"));
    }
    let envelope = decode(bytes)?;
    if envelope.chain.genesis_digest != context.trusted_genesis {
        return Err(Error::new("trust", "TRUST_ANCHOR_MISMATCH"));
    }
    let (verified, projection) = replay_journal(envelope.journal, context.trusted_genesis)?;
    if envelope.chain != *verified.state().ledger().chain() {
        return Err(Error::after_replay("replay", "CONTEXT_MISMATCH"));
    }
    if envelope.initial != verified.initial().state_digest {
        return Err(Error::after_replay("replay", "INITIAL_STATE_MISMATCH"));
    }
    let terminal = verified.journal().terminal;
    if terminal.event_count < context.expected_endpoint.event_count {
        return Err(Error::after_replay("completeness", "INSUFFICIENT_HISTORY"));
    }
    if ExpectedEndpoint::from_summary(terminal) != context.expected_endpoint {
        return Err(Error::after_replay("endpoint", "ENDPOINT_MISMATCH"));
    }
    let mut accepted = 0;
    let mut rejected = 0;
    let mut height_events = 0;
    let mut successful_checks = verified.genesis_signature_checks() as u64;
    for event in &verified.journal().events {
        match &event.command {
            Command::AdvanceHeight(_) => height_events += 1,
            Command::Submit(_) => {
                if let Outcome::Accepted {
                    signature_checks, ..
                } = event.outcome
                {
                    accepted += 1;
                    successful_checks += signature_checks;
                } else {
                    rejected += 1;
                }
            }
        }
    }
    let report = Report {
        terminal,
        trusted_genesis: context.trusted_genesis,
        initial_state_digest: envelope.initial,
        bundle_bytes: bytes.len(),
        accepted_operations: accepted,
        rejected_operations: rejected,
        height_events,
        successful_signature_checks: successful_checks,
    };
    let (_, execution) = verified.into_parts();
    Ok((VerifiedEvidence { execution, report }, projection))
}

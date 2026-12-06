pub(crate) mod contract;
use super::*;

const NAMES: [&str; 8] = [
    "format",
    "trust_anchor",
    "genesis",
    "signatures",
    "authorization",
    "replay",
    "completeness",
    "endpoint",
];
const PREFIX: &str = "\"report_profile\":\"local-replay-report-v1\",\"evidence_profile\":\"local-replay-v1\",\"execution_profile\":\"local\",\"signature_scope\":\"genesis_and_accepted_operations\",\"latest_state\":\"not_established\",\"distributed_finality\":\"not_applicable\"";
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Check {
    NotChecked,
    Passed,
    Failed,
}
impl Check {
    fn as_str(self) -> &'static str {
        match self {
            Self::NotChecked => "not_checked",
            Self::Passed => "passed",
            Self::Failed => "failed",
        }
    }
}
use Check::{Failed, NotChecked, Passed};
fn checks(values: [Check; 8]) -> String {
    format!(
        "{{{}}}",
        NAMES
            .into_iter()
            .zip(values)
            .map(|(k, v)| format!("\"{k}\":\"{}\"", v.as_str()))
            .collect::<Vec<_>>()
            .join(",")
    )
}

/// Diagnostic error with fixed labels; no untrusted message bytes are echoed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Error {
    pub stage: &'static str,
    pub code: &'static str,
    pub event_index: Option<u64>,
    pub cause: Option<String>,
    checks: [Check; 8],
}
impl Error {
    pub(crate) fn new(stage: &'static str, code: &'static str) -> Self {
        let mut checks = [NotChecked; 8];
        checks[match stage {
            "format" => 0,
            "trust" => 1,
            "genesis" => 2,
            "completeness" => 6,
            "endpoint" => 7,
            _ => 5,
        }] = Failed;
        Self {
            stage,
            code,
            event_index: None,
            cause: None,
            checks,
        }
    }
    pub(crate) fn after_replay(stage: &'static str, code: &'static str) -> Self {
        let mut error = Self::new(stage, code);
        error.checks[..6].fill(Passed);
        if stage == "endpoint" {
            error.checks[6] = Passed;
        }
        if stage == "replay" {
            error.checks[5] = Failed;
        }
        error
    }
    pub(crate) fn from_replay(error: ReplayError) -> Self {
        let (stage, code, index, cause) = match error {
            ReplayError::Format(e) => ("format", "LOG_FORMAT", None, Some(e.to_string())),
            ReplayError::GenesisFormat(e) => {
                ("format", "GENESIS_FORMAT", None, Some(e.to_string()))
            }
            ReplayError::Genesis(e) if e == aevotum_policy::Error::WrongContext => {
                ("trust", "TRUST_ANCHOR_MISMATCH", None, Some(e.to_string()))
            }
            ReplayError::Genesis(e) => ("genesis", "GENESIS_REJECTED", None, Some(e.to_string())),
            ReplayError::Execution(e) => ("replay", "EXECUTION_ERROR", None, Some(e.to_string())),
            ReplayError::EventMismatch { index, actual } => (
                "replay",
                "EVENT_MISMATCH",
                Some(index),
                match actual {
                    Outcome::Rejected(e) => Some(e.to_string()),
                    Outcome::BudgetExceeded => Some("admission/HEIGHT_BUDGET_EXCEEDED".into()),
                    Outcome::Accepted { .. } => None,
                },
            ),
            ReplayError::TerminalMismatch => ("replay", "TERMINAL_MISMATCH", None, None),
        };
        let mut result = Self::new(stage, code);
        result.event_index = index;
        result.cause = cause;
        if stage != "format" {
            result.checks[0] = Passed;
        }
        if matches!(stage, "genesis" | "replay") {
            result.checks[1] = Passed;
        }
        if stage == "replay" {
            result.checks[2] = Passed;
        }
        result
    }
    fn reason_json(&self) -> String {
        let index = self
            .event_index
            .map_or("null".into(), |n| format!("\"{n}\""));
        let cause = self
            .cause
            .as_ref()
            .map_or("null".into(), |c| format!("{c:?}"));
        format!(
            r#"{{"stage":"{}","code":"{}","event_index":{index},"cause":{cause}}}"#,
            self.stage, self.code
        )
    }
    pub fn to_json(&self) -> String {
        format!(
            r#"{{{PREFIX},"outcome":"rejected","checks":{},"as_of_height":null,"terminal":null,"error":{}}}"#,
            checks(self.checks),
            self.reason_json()
        )
    }
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.stage, self.code)
    }
}
impl std::error::Error for Error {}

#[derive(Clone, Debug)]
pub struct Report {
    pub(crate) terminal: Summary,
    pub(crate) trusted_genesis: Digest,
    pub(crate) initial_state_digest: Digest,
    pub(crate) bundle_bytes: usize,
    pub(crate) accepted_operations: u64,
    pub(crate) rejected_operations: u64,
    pub(crate) height_events: u64,
    pub(crate) successful_signature_checks: u64,
}
impl Report {
    pub fn endpoint(&self) -> ExpectedEndpoint {
        ExpectedEndpoint::from_summary(self.terminal)
    }
    pub fn terminal(&self) -> Summary {
        self.terminal
    }
    pub fn to_json(&self) -> String {
        format!(
            "{{{PREFIX},\"outcome\":\"verified\",\"checks\":{},\"as_of_height\":\"{}\",\"terminal\":{},\"error\":null,\"trusted_genesis\":\"{}\",\"initial_state_digest\":\"{}\",\"expected_endpoint\":\"{}\",\"bundle_bytes\":\"{}\",\"accepted_operations\":\"{}\",\"rejected_operations\":\"{}\",\"height_events\":\"{}\",\"successful_signature_checks\":\"{}\"}}",
            checks([Passed; 8]),
            self.terminal.height,
            self.terminal.to_diagnostic_json(),
            self.trusted_genesis,
            self.initial_state_digest,
            self.endpoint(),
            self.bundle_bytes,
            self.accepted_operations,
            self.rejected_operations,
            self.height_events,
            self.successful_signature_checks
        )
    }
}

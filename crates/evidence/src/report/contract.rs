//! Frozen, diagnostic JSON for offline consumers. Only verified evidence carries ledger state.
use super::{Check, Error, NAMES, Report};
use crate::{
    Digest, ExpectedEndpoint, MAX_BUNDLE_BYTES, VerificationContext, local_log, parse_digest,
    verify,
};
use sha3::{Digest as Hash, Sha3_384};

pub const VERIFICATION_REPORT_PROFILE: &str = "verification-report-v1";
pub const VERIFICATION_REPORT_SCHEMA: &str =
    include_str!("../../schema/verification-report-v1.json");

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CheckStatus {
    Passed,
    Failed,
    NotEvaluated,
}
impl CheckStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Passed => "passed",
            Self::Failed => "failed",
            Self::NotEvaluated => "not_evaluated",
        }
    }
}

/// File adapters may report an admission failure without reading or hashing a rejected file.
#[derive(Clone, Copy, Debug)]
pub enum ReportInput<'a> {
    Bytes(&'a [u8]),
    TooLarge,
    Unavailable,
}

#[derive(Clone, Debug)]
pub struct VerificationReport {
    input: Option<(u64, Digest)>,
    trusted_genesis: Option<Digest>,
    expected_endpoint: Option<ExpectedEndpoint>,
    result: Result<Report, Error>,
}

/// The frozen report and an optional history derived in the same verification pass.
/// A failed external checkpoint releases no events, even after a successful local replay.
pub struct EvidenceInspection {
    report: VerificationReport,
    history: Option<Vec<local_log::HistoryEvent>>,
}
impl EvidenceInspection {
    pub fn report(&self) -> &VerificationReport {
        &self.report
    }
    pub fn history(&self) -> Option<&[local_log::HistoryEvent]> {
        self.history.as_deref()
    }
    pub fn history_json(&self) -> Option<String> {
        self.history().map(|events| {
            format!(
                "[{}]",
                events
                    .iter()
                    .map(|e| e.to_json())
                    .collect::<Vec<_>>()
                    .join(",")
            )
        })
    }
    pub fn to_json(&self) -> String {
        format!(
            r#"{{"report":{},"history":{}}}"#,
            self.report.to_json(),
            self.history_json().unwrap_or_else(|| "null".into())
        )
    }
}

pub fn inspect(input: ReportInput<'_>, genesis: &str, endpoint: &str) -> EvidenceInspection {
    let mut history = None;
    let report = VerificationReport::evaluate(
        input,
        parse_digest(genesis),
        endpoint.parse().ok(),
        |bytes, context| {
            let (verified, events) = crate::verify_using(bytes, context, |journal, anchor| {
                local_log::replay_with_history(journal, anchor).map_err(Error::from_replay)
            })?;
            history = Some(events);
            Ok(verified.report)
        },
    );
    EvidenceInspection { report, history }
}

fn verify_report(bytes: &[u8], context: VerificationContext) -> Result<Report, Error> {
    verify(bytes, context).map(|verified| verified.report)
}

impl VerificationReport {
    /// Verify the supplied bytes with the normal ledger verifier and bind the result to the input.
    pub fn verify(bytes: &[u8], context: VerificationContext) -> Self {
        Self::from_parts(
            ReportInput::Bytes(bytes),
            Some(context.trusted_genesis),
            Some(context.expected_endpoint),
        )
    }

    /// Parse the caller's external anchor and endpoint. Invalid strings are never echoed.
    pub fn from_input(
        input: ReportInput<'_>,
        trusted_genesis: &str,
        expected_endpoint: &str,
    ) -> Self {
        Self::from_parts(
            input,
            parse_digest(trusted_genesis),
            expected_endpoint.parse().ok(),
        )
    }

    /// The same diagnostic contract for adapters with binary digests and checked integers.
    pub fn from_parts(
        input: ReportInput<'_>,
        trusted_genesis: Option<Digest>,
        expected_endpoint: Option<ExpectedEndpoint>,
    ) -> Self {
        Self::evaluate(input, trusted_genesis, expected_endpoint, verify_report)
    }

    fn evaluate(
        input: ReportInput<'_>,
        anchor: Option<Digest>,
        endpoint: Option<ExpectedEndpoint>,
        verify_input: impl FnOnce(&[u8], VerificationContext) -> Result<Report, Error>,
    ) -> Self {
        let endpoint = endpoint.filter(|e| e.event_count <= local_log::MAX_LOG_EVENTS as u64);
        let mut identity = None;
        let result = match input {
            ReportInput::Bytes(bytes) if bytes.len() <= MAX_BUNDLE_BYTES => {
                let mut h = Sha3_384::new();
                h.update(b"AEVOTUM/REPORT_INPUT/v1\0");
                h.update(bytes);
                identity = Some((bytes.len() as u64, Digest::from_bytes(h.finalize().into())));
                match (anchor, endpoint) {
                    (None, _) => Err(Error::new("trust", "INVALID_ANCHOR")),
                    (_, None) => Err(Error::new("endpoint", "INVALID_EXPECTATION")),
                    (Some(trusted_genesis), Some(expected_endpoint)) => verify_input(
                        bytes,
                        VerificationContext {
                            trusted_genesis,
                            expected_endpoint,
                        },
                    ),
                }
            }
            ReportInput::Unavailable => Err(Error::new("format", "INPUT_UNAVAILABLE")),
            ReportInput::Bytes(_) | ReportInput::TooLarge => Err(Error::new("format", "LIMIT")),
        };
        let result = result.map_err(|mut error| {
            // Publish portable ledger reasons only. Parser diagnostics remain in the legacy report.
            if !matches!(error.code, "EVENT_MISMATCH" | "GENESIS_REJECTED") {
                error.cause = None;
            }
            if error.stage == "trust" {
                // A failed trust comparison certifies no complete input structure.
                error.checks = Error::new("trust", error.code).checks;
            }
            error
        });
        Self {
            input: identity,
            trusted_genesis: anchor,
            expected_endpoint: endpoint,
            result,
        }
    }

    pub fn result(&self) -> Result<&Report, &Error> {
        self.result.as_ref()
    }
    pub fn input_digest(&self) -> Option<Digest> {
        self.input.map(|(_, digest)| digest)
    }
    pub fn as_of_height(&self) -> Option<u64> {
        self.result.as_ref().ok().map(|r| r.terminal.height)
    }
    pub fn checks(&self) -> impl Iterator<Item = (&'static str, CheckStatus)> {
        let values = self
            .result
            .as_ref()
            .map_or_else(|e| e.checks, |_| [Check::Passed; 8]);
        NAMES.into_iter().zip(values.map(|value| match value {
            Check::Passed => CheckStatus::Passed,
            Check::Failed => CheckStatus::Failed,
            Check::NotChecked => CheckStatus::NotEvaluated,
        }))
    }

    pub fn to_json(&self) -> String {
        // Only typed digests, decimal integers and fixed diagnostic codes enter the output.
        fn quoted(value: impl std::fmt::Display) -> String {
            format!(r#""{value}""#)
        }
        let nullable = |s: Option<String>| s.unwrap_or_else(|| "null".into());
        let bytes = nullable(self.input.map(|(n, _)| quoted(n)));
        let digest = nullable(self.input_digest().map(quoted));
        let anchor = nullable(self.trusted_genesis.map(quoted));
        let endpoint = nullable(self.expected_endpoint.map(|e| {
            format!(
                r#"{{"event_count":"{}","height":"{}","execution_digest":"{}"}}"#,
                e.event_count, e.height, e.execution_digest
            )
        }));
        let checks = self
            .checks()
            .map(|(name, state)| format!(r#""{name}":"{}""#, state.as_str()))
            .collect::<Vec<_>>()
            .join(",");
        let height = nullable(self.as_of_height().map(quoted));
        let (outcome, terminal, initial, counts, error) = match &self.result {
            Ok(r) => (
                "verified",
                r.terminal.to_diagnostic_json(),
                quoted(r.initial_state_digest),
                format!(
                    r#"{{"accepted_operations":"{}","rejected_operations":"{}","height_events":"{}","successful_signature_checks":"{}"}}"#,
                    r.accepted_operations,
                    r.rejected_operations,
                    r.height_events,
                    r.successful_signature_checks
                ),
                "null".into(),
            ),
            Err(e) => (
                "rejected",
                "null".into(),
                "null".into(),
                "null".into(),
                e.reason_json(),
            ),
        };
        format!(
            concat!(
                r#"{{"report_profile":"{}","evidence_profile":"local-replay-v1","execution_profile":"local","signature_scope":"genesis_and_accepted_operations","#,
                r#""input_bytes":{},"input_digest":{},"trusted_genesis":{},"expected_endpoint":{},"outcome":"{}","as_of_height":{},"freshness":"unknown","distributed_finality":"not_applicable","#,
                r#""checks":{{{}}},"terminal":{},"initial_state_digest":{},"counts":{},"error":{}}}"#
            ),
            VERIFICATION_REPORT_PROFILE,
            bytes,
            digest,
            anchor,
            endpoint,
            outcome,
            height,
            checks,
            terminal,
            initial,
            counts,
            error
        )
    }
}

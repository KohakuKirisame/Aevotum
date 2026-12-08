//! External checkpoint anchoring. The embedding application authenticates its
//! log or chain receipts and supplies the expected artifact or wallet subject.
pub mod n1;

use crate::core::{Digest, MAX_LOG_EVENTS};
use sha3::{Digest as Hash, Sha3_384};
use std::fmt;

const DOMAIN: &[u8] = b"AEVOTUM/EXTERNAL_CHECKPOINT/v1\0";
/// Bounds the entire ASCII descriptor before parsing.
pub const MAX_DESCRIPTOR_BYTES: usize = 305;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CheckpointError {
    InvalidDescriptor,
    CommitmentMismatch,
}
impl CheckpointError {
    pub const fn code(self) -> &'static str {
        match self {
            Self::InvalidDescriptor => "INVALID_CHECKPOINT",
            Self::CommitmentMismatch => "ANCHOR_MISMATCH",
        }
    }
}
impl fmt::Display for CheckpointError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}
impl std::error::Error for CheckpointError {}

/// Only this 48-byte value crosses the external anchoring boundary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Commitment(pub [u8; 48]);

/// The host chooses the network, log identity, inclusion and finality policy.
/// Lookup must authenticate the receipt under that policy before returning bytes.
pub trait CheckpointAnchor {
    type Receipt;
    type Error;

    fn publish(&mut self, commitment: Commitment) -> Result<Self::Receipt, Self::Error>;
    fn resolve(&self, receipt: &Self::Receipt) -> Result<Commitment, Self::Error>;
}

/// Distinguishes a host receipt failure from a different anchored checkpoint.
#[derive(Debug)]
pub enum AnchorError<E> {
    Transport(E),
    Checkpoint(CheckpointError),
}
impl<E: fmt::Display> fmt::Display for AnchorError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Transport(err) => write!(f, "anchor lookup: {err}"),
            Self::Checkpoint(err) => err.fmt(f),
        }
    }
}
impl<E: std::error::Error + 'static> std::error::Error for AnchorError<E> {}

/// A checkpoint binds local replay to the SHA-256 digest of a host-defined subject.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExternalCheckpoint {
    genesis: Digest,
    events: u64,
    height: u64,
    execution: Digest,
    subject_sha256: [u8; 32],
}
impl ExternalCheckpoint {
    pub fn new(
        genesis: Digest,
        events: u64,
        height: u64,
        execution: Digest,
        subject_sha256: [u8; 32],
    ) -> Result<Self, CheckpointError> {
        if events > MAX_LOG_EVENTS as u64 {
            return Err(CheckpointError::InvalidDescriptor);
        }
        Ok(Self {
            genesis,
            events,
            height,
            execution,
            subject_sha256,
        })
    }

    pub fn commitment(&self) -> Commitment {
        let mut h = Sha3_384::new();
        h.update(DOMAIN);
        h.update(self.genesis.as_bytes());
        h.update(self.events.to_be_bytes());
        h.update(self.height.to_be_bytes());
        h.update(self.execution.as_bytes());
        h.update(self.subject_sha256);
        Commitment(h.finalize().into())
    }

    pub fn check(&self, authenticated: Commitment) -> Result<(), CheckpointError> {
        if self.commitment() == authenticated {
            Ok(())
        } else {
            Err(CheckpointError::CommitmentMismatch)
        }
    }

    #[cfg(feature = "verify")]
    fn context(&self) -> crate::evidence::VerificationContext {
        crate::evidence::VerificationContext {
            trusted_genesis: self.genesis,
            expected_endpoint: crate::evidence::ExpectedEndpoint {
                event_count: self.events,
                height: self.height,
                execution_digest: self.execution,
            },
        }
    }

    /// Resolve the host receipt once, then verify the supplied local evidence.
    #[cfg(feature = "verify")]
    pub fn verify_with_anchor<A: CheckpointAnchor>(
        &self,
        input: crate::evidence::ReportInput<'_>,
        anchor: &A,
        receipt: &A::Receipt,
    ) -> Result<crate::evidence::VerificationReport, AnchorError<A::Error>> {
        let pin = anchor.resolve(receipt).map_err(AnchorError::Transport)?;
        self.verify(input, pin).map_err(AnchorError::Checkpoint)
    }

    /// Check the independently authenticated commitment before any bundle replay.
    /// Inspect the returned report's outcome to learn whether replay succeeded.
    #[cfg(feature = "verify")]
    pub fn verify(
        &self,
        input: crate::evidence::ReportInput<'_>,
        authenticated: Commitment,
    ) -> Result<crate::evidence::VerificationReport, CheckpointError> {
        self.check(authenticated)?;
        let ctx = self.context();
        Ok(crate::evidence::VerificationReport::from_parts(
            input,
            Some(ctx.trusted_genesis),
            Some(ctx.expected_endpoint),
        ))
    }
}

impl fmt::Display for ExternalCheckpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "aev1:{}:{}:{}:{}:",
            self.genesis, self.events, self.height, self.execution
        )?;
        for b in self.subject_sha256 {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

impl std::str::FromStr for ExternalCheckpoint {
    type Err = CheckpointError;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let invalid = CheckpointError::InvalidDescriptor;
        if value.len() > MAX_DESCRIPTOR_BYTES {
            return Err(invalid);
        }
        let (genesis, rest) = value
            .strip_prefix("aev1:")
            .and_then(|v| v.split_once(':'))
            .ok_or(invalid)?;
        let (endpoint, subject) = rest.rsplit_once(':').ok_or(invalid)?;
        let genesis = crate::core::decode_lower_hex(genesis)
            .map(Digest::from_bytes)
            .ok_or(invalid)?;
        let (events, height, execution) =
            crate::core::parse_replay_endpoint(endpoint).ok_or(invalid)?;
        let subject = crate::core::decode_lower_hex(subject).ok_or(invalid)?;
        Self::new(genesis, events, height, execution, subject)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn sample() -> ExternalCheckpoint {
        ExternalCheckpoint::new(
            Digest::from_bytes([1; 48]),
            2,
            u64::MAX,
            Digest::from_bytes([2; 48]),
            [3; 32],
        )
        .unwrap()
    }

    #[test]
    fn canonical_commitment_and_checked_fields() {
        let c = sample();
        let text = c.to_string();
        assert_eq!(text.parse::<ExternalCheckpoint>().unwrap(), c);
        assert_eq!(
            Digest::from_bytes(c.commitment().0).to_string(),
            "f79dfd567b53442e3b456d67fdf6abb1012cc557b255346854c06c2a3bc1f6ac8dc2727d6cf9c21704b58b341f12cf27"
        );
        for bad in [
            text.replace(":2:", ":02:"),
            text.replace(":2:", ":1025:"),
            text.replace(":2:", ":+2:"),
            text.replace("aev1:", "aev2:"),
            format!("{text}:"),
            text.replace("18446744073709551615", "18446744073709551616"),
            text.replacen("0101", "01A1", 1),
            format!("{text}🦀"),
        ] {
            assert_eq!(
                bad.parse::<ExternalCheckpoint>(),
                Err(CheckpointError::InvalidDescriptor)
            );
        }
        for changed in [
            ExternalCheckpoint {
                genesis: c.execution,
                ..c
            },
            ExternalCheckpoint {
                events: c.events + 1,
                ..c
            },
            ExternalCheckpoint { height: 7, ..c },
            ExternalCheckpoint {
                execution: c.genesis,
                ..c
            },
            ExternalCheckpoint {
                subject_sha256: [4; 32],
                ..c
            },
        ] {
            assert_eq!(
                changed.check(c.commitment()),
                Err(CheckpointError::CommitmentMismatch)
            );
        }
    }

    #[cfg(feature = "verify")]
    #[test]
    fn transport_and_checkpoint_errors_precede_replay() {
        struct Reader(Option<Commitment>);
        impl CheckpointAnchor for Reader {
            type Receipt = ();
            type Error = &'static str;
            fn publish(&mut self, _: Commitment) -> Result<(), Self::Error> {
                Err("read only")
            }
            fn resolve(&self, _: &()) -> Result<Commitment, Self::Error> {
                self.0.ok_or("missing receipt")
            }
        }
        let c = sample();
        let input = crate::evidence::ReportInput::Bytes(&[]);
        assert!(matches!(
            c.verify_with_anchor(input, &Reader(None), &()),
            Err(AnchorError::Transport("missing receipt"))
        ));
        assert!(matches!(
            c.verify_with_anchor(input, &Reader(Some(Commitment([0; 48]))), &()),
            Err(AnchorError::Checkpoint(CheckpointError::CommitmentMismatch))
        ));
        assert!(
            c.verify_with_anchor(input, &Reader(Some(c.commitment())), &())
                .unwrap()
                .result()
                .is_err()
        );
    }
}

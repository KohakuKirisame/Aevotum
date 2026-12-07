//! A host has already independently selected an artifact and its expected endpoint.
use aevotum_sdk::{
    client::{CheckpointAnchor, Commitment, ExternalCheckpoint},
    core::Digest,
};

// Replace this local test transport with a host-authenticated log or chain client.
#[derive(Default)]
struct LocalLog(Vec<Commitment>);
impl CheckpointAnchor for LocalLog {
    type Receipt = usize;
    type Error = &'static str;
    fn publish(&mut self, commitment: Commitment) -> Result<usize, Self::Error> {
        self.0.push(commitment);
        Ok(self.0.len() - 1)
    }
    fn resolve(&self, receipt: &usize) -> Result<Commitment, Self::Error> {
        self.0.get(*receipt).copied().ok_or("unknown receipt")
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let checkpoint = ExternalCheckpoint::new(
        Digest::from_bytes([1; 48]),
        2,
        31,
        Digest::from_bytes([2; 48]),
        [3; 32],
    )?;
    let mut log = LocalLog::default();
    let receipt = log.publish(checkpoint.commitment())?;
    checkpoint.check(log.resolve(&receipt)?)?;
    assert!(log.resolve(&99).is_err());
    Ok(())
}

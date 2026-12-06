//! PUBLIC SYNTHETIC offline evidence. Fixture keys and anchors are public test data.
use aevotum_sdk::{
    core::*,
    evidence,
    policy::{
        self,
        execution::{Command, ExecutionState, Submission},
        local_log,
    },
};
use std::path::Path;

pub fn exercise_evidence(directory: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let load = |name| std::fs::read(directory.join(name));
    let carrier = decode_intent(&load("bootstrap.cbor")?)?;
    let Payload::Create(create) = &carrier.intent().payload else {
        return Err("expected bootstrap CREATE".into());
    };
    let genesis = GenesisConfig {
        chain_id: carrier.intent().context.chain_id,
        bootstrap: *create.clone(),
    };
    let trusted = Digest::from_bytes([
        35, 164, 153, 19, 119, 82, 238, 8, 118, 145, 18, 163, 190, 197, 235, 181, 69, 16, 121, 190,
        50, 197, 194, 76, 232, 10, 185, 0, 138, 179, 241, 9, 7, 216, 219, 7, 20, 242, 112, 102,
        107, 248, 130, 159, 20, 162, 88, 168,
    ]);
    let proofs = load("genesis-witnesses.cbor")?;
    let verified = policy::verify_genesis(
        &genesis,
        trusted,
        &decode_witnesses(&proofs)?,
        MAX_WITNESSES,
    )?;
    let registry = policy::Registry::n0_v1()?;
    let mut execution = ExecutionState::from_genesis(&verified, &registry)?;
    let mut events = Vec::new();
    for command in [
        Command::AdvanceHeight(1),
        Command::Submit(Submission::capture(
            &load("create.cbor")?,
            &load("create-witnesses.cbor")?,
        )),
    ] {
        let step = execution.execute(command, &registry)?;
        execution = step.next;
        events.push(step.receipt);
    }
    // The local producer records this endpoint before transferring the bundle.
    let endpoint = evidence::ExpectedEndpoint::from_summary(execution.summary()?);
    let journal = local_log::encode(
        &encode_genesis(&genesis)?,
        &proofs,
        &events,
        execution.summary()?,
    )?;
    let exported = evidence::export(&journal, trusted)?;
    let verified = evidence::verify(
        exported.bytes(),
        evidence::VerificationContext {
            trusted_genesis: trusted,
            expected_endpoint: endpoint,
        },
    )?;
    assert_eq!(verified.state(), execution.ledger());
    let wrong = evidence::VerificationContext {
        trusted_genesis: trusted,
        expected_endpoint: evidence::ExpectedEndpoint {
            height: 2,
            ..endpoint
        },
    };
    assert_eq!(
        evidence::verify(exported.bytes(), wrong).unwrap_err().code,
        "ENDPOINT_MISMATCH"
    );
    let report = evidence::VerificationReport::verify(
        exported.bytes(),
        evidence::VerificationContext {
            trusted_genesis: trusted,
            expected_endpoint: endpoint,
        },
    );
    let rejected = evidence::VerificationReport::verify(exported.bytes(), wrong);
    let inspection = evidence::inspect(
        evidence::ReportInput::Bytes(exported.bytes()),
        &trusted.to_string(),
        &endpoint.to_string(),
    );
    assert_eq!(inspection.report().to_json(), report.to_json());
    let history = inspection
        .history()
        .ok_or("verified event history missing")?;
    assert_eq!(history.len(), 2);
    assert_eq!(history[1].action(), "create");
    assert_eq!(history[1].epoch_after, Some(0));
    assert_eq!(report.as_of_height(), Some(endpoint.height));
    assert_eq!(report.input_digest(), rejected.input_digest());
    assert_eq!(rejected.result().unwrap_err().code, "ENDPOINT_MISMATCH");
    assert!(rejected.as_of_height().is_none());
    assert!(evidence::VERIFICATION_REPORT_SCHEMA.contains(evidence::VERIFICATION_REPORT_PROFILE));
    println!("{}", verified.report().to_json());
    Ok(())
}
fn main() -> Result<(), Box<dyn std::error::Error>> {
    exercise_evidence(&Path::new(env!("CARGO_MANIFEST_DIR")).join("../policy/tests/fixtures"))
}

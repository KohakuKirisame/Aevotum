//! Verify a recovery proposal for the selected subject before forwarding it to a signer.
#[path = "support/input.rs"]
mod input;

use aevotum_sdk::{core::*, evidence, policy};
use input::read_bounded;
use std::{error::Error, io::Write, path::Path};

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let [subject, intent, proofs, bundle, trusted, endpoint] = args.as_slice() else {
        return Err(
            "expected subject, intent, target proofs, evidence, trusted genesis and endpoint"
                .into(),
        );
    };
    let canonical = decode_intent(&read_bounded(Path::new(intent), MAX_INTENT_BYTES)?)?;
    let Payload::RecoveryBegin(begin) = &canonical.intent().payload else {
        return Err("expected a canonical RECOVERY_BEGIN".into());
    };
    if begin.subject_id.to_string() != *subject {
        return Err("SUBJECT_MISMATCH".into());
    }
    // Require exact equality with the separately supplied anchor before using its typed value.
    let anchor = canonical.intent().context.genesis_digest;
    if anchor.to_string() != *trusted {
        return Err("TRUST_ANCHOR_MISMATCH".into());
    }
    let proofs = decode_witnesses(&read_bounded(
        Path::new(proofs),
        MAX_OPERATION_BYTES - canonical.as_bytes().len(),
    )?)?;
    let snapshot = evidence::verify(
        &read_bounded(Path::new(bundle), evidence::MAX_BUNDLE_BYTES)?,
        evidence::VerificationContext {
            trusted_genesis: anchor,
            expected_endpoint: endpoint.parse()?,
        },
    )?;
    policy::signing_policy(snapshot.state(), &canonical, &proofs)?;
    // Write only after the current recovery reference and all target PoPs pass preflight.
    std::io::stdout().lock().write_all(canonical.as_bytes())?;
    Ok(())
}

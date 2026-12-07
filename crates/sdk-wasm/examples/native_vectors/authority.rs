//! Software regression histories built exclusively from the public synthetic account.
use super::{TestResult, envelope};
use aevotum_sdk::{
    core::{self, *},
    evidence,
    policy::{
        self, Registry,
        execution::{Command, ExecutionState, Outcome, Receipt, Submission},
        local_log::Journal,
    },
};
use serde_json::{Value, json};
use std::{fs, path::Path};

struct Sample {
    name: &'static str,
    command: Command,
    expected: Result<u64, policy::Error>,
}

fn submit(intent: &[u8], witnesses: &[u8]) -> Command {
    Command::Submit(Submission::capture(intent, witnesses))
}

fn fixture(dir: &Path, name: &str) -> TestResult<Command> {
    Ok(submit(
        &fs::read(dir.join(format!("{name}.cbor")))?,
        &fs::read(dir.join(format!("{name}-witnesses.cbor")))?,
    ))
}

fn duplicate_member(dir: &Path) -> TestResult<Command> {
    let mut bytes = fs::read(dir.join("create.cbor"))?;
    let message = decode_intent(&bytes)?;
    let Payload::Create(create) = &message.intent().payload else {
        return Err("expected CREATE".into());
    };
    let members = &create.recovery_descriptor.recovery_policy.participants;
    // Keep the CBOR canonical. Only the second policy member's identifier changes.
    let marker = [&[0x58, 0x20][..], &members[1].participant_id].concat();
    let mut matches = bytes
        .windows(marker.len())
        .enumerate()
        .filter(|(_, s)| *s == marker);
    let at = matches.next().ok_or("missing policy member")?.0 + 2;
    assert!(matches.next().is_none());
    bytes[at..at + 32].copy_from_slice(&members[0].participant_id);
    validate_cbor(&bytes)?;
    assert_eq!(
        decode_intent(&bytes).unwrap_err(),
        core::Error::DuplicateParticipant
    );
    Ok(submit(
        &bytes,
        &fs::read(dir.join("create-witnesses.cbor"))?,
    ))
}

fn recovery_cases(dir: &Path) -> TestResult<Vec<Sample>> {
    use policy::Error::*;
    let intent = fs::read(dir.join("begin.cbor"))?;
    let raw = fs::read(dir.join("begin-witnesses.cbor"))?;
    let witnesses = decode_witnesses(&raw)?;
    let both = |indices: &[usize]| -> TestResult<Command> {
        let mut selected = witnesses.clone();
        selected.authorization = indices
            .iter()
            .map(|&i| witnesses.authorization[i].clone())
            .collect();
        Ok(submit(&intent, &encode_witnesses(&selected)?))
    };
    let mut wrong_chain = decode_intent(&intent)?.intent().clone();
    wrong_chain.context.chain_id[0] ^= 1;
    let mut purpose = fs::read(dir.join("spend.cbor"))?;
    assert_eq!(&purpose[..5], &[0xa9, 0, 1, 1, 2]);
    purpose[4] = 1;
    let mut cases = vec![
        Sample {
            name: "dual-quorum",
            command: both(&[0, 1, 4, 5])?,
            expected: Ok(11),
        },
        Sample {
            name: "one-member",
            command: both(&[0, 1])?,
            expected: Err(PolicyUnsatisfied),
        },
        Sample {
            name: "split-components",
            command: both(&[0, 3])?,
            expected: Err(PolicyUnsatisfied),
        },
        Sample {
            name: "wrong-chain",
            command: submit(encode_intent(&wrong_chain)?.as_bytes(), &raw),
            expected: Err(WrongContext),
        },
        Sample {
            name: "wrong-purpose",
            command: submit(&purpose, &fs::read(dir.join("spend-witnesses.cbor"))?),
            expected: Err(WrongDomain),
        },
        Sample {
            name: "payment-only-recovery",
            command: fixture(&dir.join("transitions"), "begin-payment-only")?,
            expected: Err(UnexpectedWitness),
        },
    ];
    for (name, suite) in [
        ("invalid-ml-component", Suite::MlDsa65),
        ("invalid-slh-component", Suite::SlhDsaSha2_192s),
    ] {
        let mut changed = witnesses.clone();
        changed
            .authorization
            .iter_mut()
            .find(|w| w.suite == suite)
            .unwrap()
            .signature[0] ^= 1;
        cases.push(Sample {
            name,
            command: submit(&intent, &encode_witnesses(&changed)?),
            expected: Err(SignatureInvalid),
        });
    }
    Ok(cases)
}

pub(super) fn histories(
    dir: &Path,
    source: &[u8],
    journal: &Journal,
    initial: &ExecutionState,
    registry: &Registry,
    mut register_intent: impl FnMut(&str, &[u8]) -> TestResult<String>,
    mut save: impl FnMut(&str, &[u8], &str) -> TestResult<Value>,
) -> TestResult<Vec<Value>> {
    use policy::Error::*;
    let transitions = dir.join("transitions");
    let groups = [
        (
            1,
            vec![Sample {
                name: "duplicate-member",
                command: duplicate_member(dir)?,
                expected: Err(DuplicateParticipant),
            }],
        ),
        (5, recovery_cases(dir)?),
        (
            15,
            vec![
                Sample {
                    name: "stale-epoch",
                    command: fixture(&transitions, "spend-stale-epoch")?,
                    expected: Err(StaleEpoch),
                },
                Sample {
                    name: "retired-key",
                    command: fixture(&transitions, "spend-old-key")?,
                    expected: Err(SignatureInvalid),
                },
                Sample {
                    name: "rotated-key",
                    command: fixture(&transitions, "spend-new-0")?,
                    expected: Ok(1),
                },
            ],
        ),
    ];
    let mut results = Vec::new();
    for (prefix, samples) in groups {
        // Both prefixes have the same number of receipts but a different final height.
        let mut state = initial.clone();
        for receipt in &journal.events[..prefix - 1] {
            let step = state.execute(receipt.command.clone(), registry)?;
            assert_eq!(step.receipt, *receipt);
            state = step.next;
        }
        let last = &journal.events[prefix - 1];
        let Command::AdvanceHeight(h) = last.command else {
            return Err("expected a height checkpoint".into());
        };
        let observed = state.execute(last.command.clone(), registry)?;
        assert_eq!(observed.receipt, *last);
        let other = state.execute(Command::AdvanceHeight(h + 1), registry)?.next;
        for Sample {
            name,
            command,
            expected,
        } in samples
        {
            let Command::Submit(submission) = &command else {
                return Err("expected submission".into());
            };
            let intent_file = register_intent(name, submission.intent())?;
            let real = observed.next.execute(command.clone(), registry)?;
            let receipt = real.receipt;
            let outcome = match receipt.outcome {
                Outcome::Accepted {
                    signature_checks, ..
                } => Ok(signature_checks),
                Outcome::Rejected(e) => Err(e),
                Outcome::BudgetExceeded => {
                    return Err(format!("{name}: fixture exceeds height budget").into());
                }
            };
            assert_eq!(outcome, expected, "{name}");
            let terminal = real.next.summary()?;
            let endpoint = evidence::ExpectedEndpoint::from_summary(terminal).to_string();
            let wrap = |tail: Receipt| {
                let mut events = journal.events[..prefix].to_vec();
                events.push(tail);
                envelope(
                    source,
                    &Journal {
                        events,
                        terminal,
                        genesis: journal.genesis.clone(),
                        genesis_witnesses: journal.genesis_witnesses.clone(),
                    },
                )
            };
            let history = format!("authority-{name}");
            let changed = format!("{history}-other-receipt");
            let report = save(&history, &wrap(receipt.clone())?, &endpoint)?;
            assert_eq!(report["outcome"], "verified", "{name}");
            assert_eq!(report["terminal"]["event_head"], receipt.digest.to_string());
            let other_receipt = other.execute(command, registry)?.receipt;
            assert_eq!(other_receipt.index, receipt.index);
            assert_ne!(other_receipt.digest, receipt.digest);
            let mismatch = save(&changed, &wrap(other_receipt)?, &endpoint)?;
            let cause = expected.err().map(|e| e.to_string());
            assert_eq!(
                mismatch["error"],
                json!({"stage":"replay","code":"EVENT_MISMATCH","event_index":receipt.index.to_string(),"cause":cause})
            );
            results.push(json!({"case":name,"intentFile":intent_file,"history":history,"otherReceipt":changed,"index":receipt.index.to_string(),
                "receiptDigest":receipt.digest.to_string(),"operation":serde_json::from_str::<Value>(&receipt.outcome.to_diagnostic_json())?}));
        }
    }
    Ok(results)
}

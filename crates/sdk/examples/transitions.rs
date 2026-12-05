//! Public synthetic local transitions, using verify without signing or a node.
use aevotum_sdk::{
    core::*,
    policy::{self, AuthorityStatus, LedgerState, Registry, advance_height, apply_encoded},
};
use std::{io::Read, path::Path};

const TRUSTED_GENESIS: Digest = Digest::from_bytes([
    35, 164, 153, 19, 119, 82, 238, 8, 118, 145, 18, 163, 190, 197, 235, 181, 69, 16, 121, 190, 50,
    197, 194, 76, 232, 10, 185, 0, 138, 179, 241, 9, 7, 216, 219, 7, 20, 242, 112, 102, 107, 248,
    130, 159, 20, 162, 88, 168,
]);
fn load(directory: &Path, name: &str) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut bytes = Vec::new();
    std::fs::File::open(directory.join(name))?
        .take(MAX_OPERATION_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_OPERATION_BYTES {
        return Err(policy::Error::ResourceLimit.into());
    }
    Ok(bytes)
}
fn submit(
    state: &LedgerState,
    directory: &Path,
    name: &str,
    registry: &Registry,
) -> Result<policy::Transition, Box<dyn std::error::Error>> {
    let prefix = if name == "create" {
        String::new()
    } else {
        "transitions/".into()
    };
    Ok(apply_encoded(
        state,
        &load(directory, &format!("{prefix}{name}.cbor"))?,
        &load(directory, &format!("{prefix}{name}-witnesses.cbor"))?,
        state.height(),
        registry,
    )?)
}
fn reject(
    state: &LedgerState,
    directory: &Path,
    name: &str,
    registry: &Registry,
    error: policy::Error,
) {
    let before = state.clone();
    let result = submit(state, directory, name, registry).unwrap_err();
    assert_eq!(result.downcast_ref::<policy::Error>(), Some(&error));
    assert_eq!(*state, before);
}
pub fn exercise_transitions(directory: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let bootstrap = decode_intent(&load(directory, "bootstrap.cbor")?)?;
    let Payload::Create(b) = &bootstrap.intent().payload else {
        return Err("expected bootstrap".into());
    };
    let config = GenesisConfig {
        chain_id: [42; 32],
        bootstrap: *b.clone(),
    };
    let verified = policy::verify_genesis(
        &config,
        TRUSTED_GENESIS,
        &decode_witnesses(&load(directory, "genesis-witnesses.cbor")?)?,
        48,
    )?;
    let registry = Registry::n0_v1()?;
    let mut state = LedgerState::from_genesis(&verified, &registry)?;
    let create = decode_intent(&load(directory, "create.cbor")?)?;
    let Payload::Create(a) = &create.intent().payload else {
        return Err("expected CREATE".into());
    };
    let subject = a.subject_id;
    let recipient = b.subject_id;
    state = advance_height(&state, 1)?;
    state = submit(&state, directory, "create", &registry)?.next_state;
    state = advance_height(&state, 2)?;
    state = submit(&state, directory, "fund-1000", &registry)?.next_state;
    state = advance_height(&state, 10)?;
    state = submit(&state, directory, "begin", &registry)?.next_state;
    let frozen = state.account(subject).unwrap().pending.clone();
    assert_eq!(
        (
            state.account(subject).unwrap().balance,
            state.account(subject).unwrap().reserved_fee,
            state.fee_pool()
        ),
        (995, 3, 3)
    );
    reject(
        &state,
        directory,
        "spend-100",
        &registry,
        policy::Error::AccountFrozen,
    );
    state = advance_height(&state, 11)?;
    state = submit(&state, directory, "credit-50", &registry)?.next_state;
    assert_eq!(state.account(subject).unwrap().pending, frozen);
    state = advance_height(&state, 29)?;
    reject(
        &state,
        directory,
        "complete",
        &registry,
        policy::Error::RecoveryTooEarly,
    );
    state = advance_height(&state, 30)?;
    let complete = submit(&state, directory, "complete", &registry)?;
    assert_eq!(complete.signature_checks, 0);
    state = complete.next_state;
    let account = state.account(subject).unwrap();
    assert_eq!(
        (
            account.balance,
            account.reserved_fee,
            account.authority.auth_epoch,
            account.authority.recovery_seq
        ),
        (1045, 0, 1, 1)
    );
    assert_eq!(account.authority.status, AuthorityStatus::Active);
    assert!(account.pending.is_none());
    reject(
        &state,
        directory,
        "complete",
        &registry,
        policy::Error::NoPendingRecovery,
    );
    state = advance_height(&state, 31)?;
    reject(
        &state,
        directory,
        "spend-stale-epoch",
        &registry,
        policy::Error::StaleEpoch,
    );
    reject(
        &state,
        directory,
        "spend-old-key",
        &registry,
        policy::Error::SignatureInvalid,
    );
    state = submit(&state, directory, "spend-new-0", &registry)?.next_state;
    assert_eq!(
        (
            state.account(subject).unwrap().balance,
            state.account(recipient).unwrap().balance,
            state.fee_pool()
        ),
        (944, 999048, 8)
    );
    assert_eq!(state.total_supply(), 1_000_000);
    state.check_invariants()?;
    Ok(())
}
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let directory = std::env::args_os()
        .nth(1)
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| Path::new(env!("CARGO_MANIFEST_DIR")).join("../policy/tests/fixtures"));
    exercise_transitions(&directory)?;
    println!(
        "Synthetic local transitions passed: frozen target, reserved fees, atomic rejection; no distributed finality."
    );
    Ok(())
}

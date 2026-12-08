use super::*;
use crate::AuthorityStatus;
use minicbor::{Decoder, Encoder, data::Type};
use sha3::{Digest as HashDigest, Sha3_384};
use std::convert::Infallible;

type EncodingError = minicbor::encode::Error<Infallible>;
impl From<EncodingError> for ExecutionError {
    fn from(_: EncodingError) -> Self {
        Self::MalformedRecord
    }
}
impl From<minicbor::decode::Error> for ExecutionError {
    fn from(_: minicbor::decode::Error) -> Self {
        Self::MalformedRecord
    }
}

fn budget(e: &mut Encoder<Vec<u8>>, value: Budget) -> Result<(), EncodingError> {
    e.array(3)?
        .u64(value.bytes)?
        .u64(value.operations)?
        .u64(value.signature_slots)?;
    Ok(())
}
fn hash_bytes(tag: &[u8], data: &[u8]) -> Result<Digest, ExecutionError> {
    if data.len() > MAX_RECEIPT_BYTES {
        return Err(ExecutionError::RecordLimit);
    }
    let mut e = Encoder::new(Vec::new());
    e.array(2)?.bytes(tag)?.bytes(data)?;
    Ok(Digest::from_bytes(Sha3_384::digest(e.into_writer()).into()))
}

/// Canonical commitment projection of a valid ledger. Policy digests and recovery
/// commitments bind the complete configurations; this is not a state-import API.
pub fn encode_state_projection(state: &LedgerState) -> Result<Vec<u8>, ExecutionError> {
    state.check_invariants()?;
    let chain = state.chain();
    let mut e = Encoder::new(Vec::new());
    e.array(5)?
        .u8(1)?
        .array(4)?
        .bytes(&chain.chain_id)?
        .bytes(chain.genesis_digest.as_bytes())?
        .u32(chain.registry_version)?
        .bytes(chain.registry_digest.as_bytes())?
        .u64(state.height())?
        .u64(state.fee_pool())?
        .array(state.accounts().count() as u64)?;
    for (subject, account) in state.accounts() {
        account_fields(&mut e, subject, account)?;
    }
    Ok(e.into_writer())
}

/// Canonical N0 account fields used by the state projection and N1 proof leaves.
pub fn encode_account_projection(
    subject: SubjectId,
    account: &crate::Account,
) -> Result<Vec<u8>, ExecutionError> {
    let mut e = Encoder::new(Vec::new());
    account_fields(&mut e, subject, account)?;
    Ok(e.into_writer())
}
fn account_fields(
    e: &mut Encoder<Vec<u8>>,
    subject: SubjectId,
    account: &crate::Account,
) -> Result<(), ExecutionError> {
    let a = &account.authority;
    let payment = policy_digest(&a.payment_policy).map_err(Error::from)?;
    e.array(11)?
        .bytes(subject.as_bytes())?
        .u64(a.auth_epoch)?
        .u64(a.spend_nonce)?
        .u64(a.recovery_seq)?
        .u8(match a.status {
            AuthorityStatus::Active => 1,
            AuthorityStatus::RecoveryPending => 2,
        })?
        .bytes(payment.as_bytes())?
        .bytes(a.recovery_commitment.as_bytes())?
        .u64(account.balance)?
        .u64(account.reserved_fee)?
        .bytes(account.last_authority_event_id.as_bytes())?;
    if let Some(p) = &account.pending {
        let payment = policy_digest(&p.next_payment_policy).map_err(Error::from)?;
        e.array(9)?
            .bytes(p.begin_intent_id.as_bytes())?
            .u64(p.old_auth_epoch)?
            .u64(p.consumed_recovery_seq)?
            .bytes(p.target_digest.as_bytes())?
            .bytes(payment.as_bytes())?
            .bytes(p.next_recovery_commitment.as_bytes())?
            .u64(p.start_height)?
            .u64(p.ready_height)?
            .u64(p.completion_fee)?;
    } else {
        e.null()?;
    }

    Ok(())
}
pub fn state_digest(state: &LedgerState) -> Result<Digest, ExecutionError> {
    hash_bytes(b"AEVOTUM/LOCAL_STATE/v1", &encode_state_projection(state)?)
}
pub(super) fn initial_head(genesis: Digest, state: Digest) -> Result<Digest, ExecutionError> {
    let mut e = Encoder::new(Vec::new());
    e.array(2)?
        .bytes(genesis.as_bytes())?
        .bytes(state.as_bytes())?;
    hash_bytes(b"AEVOTUM/LOCAL_INIT/v1", &e.into_writer())
}
pub(super) fn execution_digest(
    state: Digest,
    usage: Budget,
    index: u64,
    head: Digest,
) -> Result<Digest, ExecutionError> {
    let mut e = Encoder::new(Vec::new());
    e.array(4)?.bytes(state.as_bytes())?;
    budget(&mut e, usage)?;
    e.u64(index)?.bytes(head.as_bytes())?;
    hash_bytes(b"AEVOTUM/LOCAL_EXECUTION/v1", &e.into_writer())
}

fn body(receipt: &Receipt) -> Result<Vec<u8>, ExecutionError> {
    let mut e = Encoder::new(Vec::new());
    e.array(11)?
        .u8(1)?
        .u64(receipt.index)?
        .u64(receipt.height_before)?;
    match &receipt.command {
        Command::Submit(s) => {
            e.array(3)?.u8(1)?.bytes(s.intent())?.bytes(s.witnesses())?;
        }
        Command::AdvanceHeight(height) => {
            e.array(2)?.u8(2)?.bytes(&height.to_be_bytes())?;
        }
    }
    match &receipt.outcome {
        Outcome::Accepted {
            intent_id,
            signature_checks,
        } => {
            e.array(3)?.u8(0)?;
            if let Some(id) = intent_id {
                e.bytes(id.as_bytes())?;
            } else {
                e.null()?;
            }
            e.u64(*signature_checks)?;
        }
        Outcome::Rejected(error) => {
            e.array(3)?
                .u8(1)?
                .bytes(error.stage().as_bytes())?
                .bytes(error.code().as_bytes())?;
        }
        Outcome::BudgetExceeded => {
            e.array(1)?.u8(2)?;
        }
    }
    budget(&mut e, receipt.reservation)?;
    budget(&mut e, receipt.budget_before)?;
    budget(&mut e, receipt.budget_after)?;
    e.bytes(receipt.state_before.as_bytes())?
        .bytes(receipt.state_after.as_bytes())?
        .bytes(receipt.previous.as_bytes())?;
    let output = e.into_writer();
    if output.len() + 48 > receipt.command.observed_bytes() + MAX_RECEIPT_OVERHEAD {
        return Err(ExecutionError::RecordLimit);
    }
    Ok(output)
}
pub(super) fn receipt_digest(receipt: &Receipt) -> Result<Digest, ExecutionError> {
    hash_bytes(b"AEVOTUM/LOCAL_EVENT/v1", &body(receipt)?)
}
pub(super) fn encode_receipt(receipt: &Receipt) -> Result<Vec<u8>, ExecutionError> {
    let mut bytes = body(receipt)?;
    bytes.extend_from_slice(receipt.digest.as_bytes());
    Ok(bytes)
}
fn array(d: &mut Decoder<'_>, length: u64) -> Result<(), ExecutionError> {
    if d.array()? != Some(length) {
        return Err(ExecutionError::MalformedRecord);
    }
    Ok(())
}
fn fixed<const N: usize>(d: &mut Decoder<'_>) -> Result<[u8; N], ExecutionError> {
    d.bytes()?
        .try_into()
        .map_err(|_| ExecutionError::MalformedRecord)
}
fn read_budget(d: &mut Decoder<'_>) -> Result<Budget, ExecutionError> {
    array(d, 3)?;
    let result = Budget {
        bytes: d.u64()?,
        operations: d.u64()?,
        signature_slots: d.u64()?,
    };
    if !result.within_limit() {
        return Err(ExecutionError::RecordLimit);
    }
    Ok(result)
}
pub(super) fn decode_receipt(bytes: &[u8]) -> Result<Receipt, ExecutionError> {
    if bytes.len() > MAX_RECEIPT_BYTES {
        return Err(ExecutionError::RecordLimit);
    }
    if bytes.len() < 48 {
        return Err(ExecutionError::MalformedRecord);
    }
    let (encoded, digest) = bytes.split_at(bytes.len() - 48);
    let mut d = Decoder::new(encoded);
    array(&mut d, 11)?;
    if d.u8()? != 1 {
        return Err(ExecutionError::MalformedRecord);
    }
    let index = d.u64()?;
    let height_before = d.u64()?;
    let length = d.array()?;
    let kind = d.u8()?;
    let command = match (kind, length) {
        (1, Some(3)) => {
            let intent = d.bytes()?;
            let witnesses = d.bytes()?;
            if intent.len() > MAX_INTENT_BYTES + 1
                || intent.len() + witnesses.len() > MAX_OPERATION_BYTES + 1
            {
                return Err(ExecutionError::RecordLimit);
            }
            if intent.len() > MAX_INTENT_BYTES && !witnesses.is_empty() {
                return Err(ExecutionError::MalformedRecord);
            }
            Command::Submit(Submission::capture(intent, witnesses))
        }
        (2, Some(2)) => Command::AdvanceHeight(u128::from_be_bytes(fixed(&mut d)?)),
        _ => return Err(ExecutionError::MalformedRecord),
    };
    let length = d.array()?;
    let kind = d.u8()?;
    let outcome = match (kind, length) {
        (0, Some(3)) => {
            let id = if d.datatype()? == Type::Null {
                d.null()?;
                None
            } else {
                Some(IntentId::from_bytes(fixed(&mut d)?))
            };
            let checks = d.u64()?;
            if checks > MAX_WITNESSES as u64 {
                return Err(ExecutionError::RecordLimit);
            }
            Outcome::Accepted {
                intent_id: id,
                signature_checks: checks,
            }
        }
        (1, Some(3)) => {
            let stage =
                std::str::from_utf8(d.bytes()?).map_err(|_| ExecutionError::MalformedRecord)?;
            let code =
                std::str::from_utf8(d.bytes()?).map_err(|_| ExecutionError::MalformedRecord)?;
            let error = Error::from_code(code).ok_or(ExecutionError::MalformedRecord)?;
            if stage != error.stage() {
                return Err(ExecutionError::MalformedRecord);
            }
            Outcome::Rejected(error)
        }
        (2, Some(1)) => Outcome::BudgetExceeded,
        _ => return Err(ExecutionError::MalformedRecord),
    };
    let reservation = read_budget(&mut d)?;
    if reservation.bytes > (MAX_OPERATION_BYTES + 1) as u64
        || reservation.operations > 1
        || reservation.signature_slots > MAX_WITNESSES as u64
    {
        return Err(ExecutionError::RecordLimit);
    }
    let receipt = Receipt {
        index,
        height_before,
        command,
        outcome,
        reservation,
        budget_before: read_budget(&mut d)?,
        budget_after: read_budget(&mut d)?,
        state_before: Digest::from_bytes(fixed(&mut d)?),
        state_after: Digest::from_bytes(fixed(&mut d)?),
        previous: Digest::from_bytes(fixed(&mut d)?),
        digest: Digest::from_bytes(
            digest
                .try_into()
                .map_err(|_| ExecutionError::MalformedRecord)?,
        ),
    };
    if d.position() != encoded.len() || body(&receipt)? != encoded {
        return Err(ExecutionError::NoncanonicalRecord);
    }
    if receipt_digest(&receipt)? != receipt.digest {
        return Err(ExecutionError::MalformedRecord);
    }
    Ok(receipt)
}

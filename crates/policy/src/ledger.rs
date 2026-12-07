use crate::{
    AuthoritySnapshot, AuthorityStatus, Error, VerificationContext, VerifiedGenesis, authorization,
    validate_configuration, verify_authorization,
};
use aevotum_core::*;
use std::collections::BTreeMap;

/// Explicit reference to the fixed N0 registry, not a dynamic algorithm table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Registry {
    pub version: u32,
    pub digest: Digest,
}
impl Registry {
    pub fn n0_v1() -> Result<Self, Error> {
        Ok(Self {
            version: 1,
            digest: registry_digest()?,
        })
    }
    fn validate(&self, chain: &ChainContext) -> Result<(), Error> {
        if self.version != 1
            || self.digest != registry_digest()?
            || chain.registry_version != self.version
            || chain.registry_digest != self.digest
        {
            return Err(Error::RegistryMismatch);
        }
        Ok(())
    }
}

/// Read-only through LedgerState. Only an authorized BEGIN installs this record;
/// COMPLETE receives no replacement policy fields.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingRecovery {
    pub begin_intent_id: IntentId,
    pub old_auth_epoch: u64,
    pub consumed_recovery_seq: u64,
    pub target_digest: Digest,
    pub next_payment_policy: Policy,
    pub next_recovery_descriptor: RecoveryDescriptor,
    pub next_recovery_commitment: Digest,
    pub start_height: u64,
    pub ready_height: u64,
    pub completion_fee: u64,
}

/// Immutable account view. The only asset is the native N0 test asset.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Account {
    pub authority: AuthoritySnapshot,
    pub balance: u64,
    pub reserved_fee: u64,
    pub pending: Option<PendingRecovery>,
    pub last_authority_event_id: Digest,
}

/// Locally derived state, constructed from checked genesis and pure transitions.
/// No unchecked import or mutable account access is exposed. The host controls
/// local height and order; this is not distributed finality.
///
/// ```compile_fail
/// use aevotum_policy::LedgerState;
/// fn forge() -> LedgerState { LedgerState {} }
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LedgerState {
    chain: ChainContext,
    height: u64,
    accounts: BTreeMap<SubjectId, Account>,
    fee_pool: u64,
}

fn initial_account(create: &Create, balance: u64, event: Digest) -> Account {
    Account {
        authority: AuthoritySnapshot {
            subject_id: create.subject_id,
            auth_epoch: 0,
            payment_policy: create.payment_policy.clone(),
            recovery_descriptor: create.recovery_descriptor.clone(),
            recovery_commitment: create.recovery_commitment,
            spend_nonce: 0,
            recovery_seq: 0,
            status: AuthorityStatus::Active,
        },
        balance,
        reserved_fee: 0,
        pending: None,
        last_authority_event_id: event,
    }
}

impl LedgerState {
    pub fn from_genesis(genesis: &VerifiedGenesis, registry: &Registry) -> Result<Self, Error> {
        registry.validate(genesis.chain())?;
        let create = &genesis.configuration().bootstrap;
        let state = Self {
            chain: genesis.chain().clone(),
            height: 0,
            fee_pool: 0,
            accounts: BTreeMap::from([(
                create.subject_id,
                initial_account(create, N0_TOTAL_SUPPLY, genesis.chain().genesis_digest),
            )]),
        };
        state.check_invariants()?;
        Ok(state)
    }
    pub fn chain(&self) -> &ChainContext {
        &self.chain
    }
    pub fn height(&self) -> u64 {
        self.height
    }
    pub fn fee_pool(&self) -> u64 {
        self.fee_pool
    }
    pub fn account(&self, id: SubjectId) -> Option<&Account> {
        self.accounts.get(&id)
    }
    pub fn accounts(&self) -> impl Iterator<Item = (SubjectId, &Account)> {
        self.accounts.iter().map(|(id, account)| (*id, account))
    }
    pub fn total_supply(&self) -> u128 {
        self.accounts
            .values()
            .fold(u128::from(self.fee_pool), |sum, a| {
                sum + u128::from(a.balance) + u128::from(a.reserved_fee)
            })
    }
    /// Lossless diagnostic view of a valid derived state. JSON is not a trusted
    /// snapshot import format or a distributed-finality certificate.
    pub fn to_diagnostic_json(&self) -> Result<String, Error> {
        crate::diagnostic::state(self)
    }
    #[cfg(feature = "agreements")]
    pub(crate) fn charge_sponsor(&mut self, subject: SubjectId, amount: u64) -> Result<(), Error> {
        let payer = self
            .accounts
            .get_mut(&subject)
            .ok_or(Error::UnknownSubject)?;
        let nonce = increment(payer.authority.spend_nonce, 1)?;
        let fee_pool = increment(self.fee_pool, amount)?;
        let balance = payer
            .balance
            .checked_sub(amount)
            .ok_or(Error::InsufficientBalance)?;
        payer.balance = balance;
        payer.authority.spend_nonce = nonce;
        self.fee_pool = fee_pool;
        Ok(())
    }

    #[cfg(feature = "agreements")]
    pub(crate) fn advance_business_epoch(
        &mut self,
        subject: SubjectId,
        authority_event: Digest,
    ) -> Result<(), Error> {
        let account = self
            .accounts
            .get_mut(&subject)
            .ok_or(Error::UnknownSubject)?;
        account.authority.auth_epoch = increment(account.authority.auth_epoch, 1)?;
        account.last_authority_event_id = authority_event;
        Ok(())
    }
    /// Structural/supply checks on derived state, not authentication of imports.
    pub fn check_invariants(&self) -> Result<(), Error> {
        self.validate_inner().map_err(|_| Error::InvalidState)
    }
    fn validate_inner(&self) -> Result<(), Error> {
        Registry::n0_v1()?.validate(&self.chain)?;
        if self.accounts.is_empty()
            || self.accounts.len() > MAX_SUBJECTS
            || self.total_supply() != u128::from(N0_TOTAL_SUPPLY)
        {
            return Err(Error::InvalidState);
        }
        for (id, account) in &self.accounts {
            let authority = &account.authority;
            if *id != authority.subject_id {
                return Err(Error::InvalidState);
            }
            validate_configuration(&authority.payment_policy, &authority.recovery_descriptor)?;
            if recovery_commitment(&self.chain.chain_id, *id, &authority.recovery_descriptor)?
                != authority.recovery_commitment
            {
                return Err(Error::InvalidState);
            }
            match (authority.status, &account.pending) {
                (AuthorityStatus::Active, None) if account.reserved_fee == 0 => {}
                (AuthorityStatus::RecoveryPending, Some(pending)) => {
                    if pending.completion_fee != N0_RECOVERY_COMPLETE_FEE
                        || account.reserved_fee != pending.completion_fee
                        || pending.old_auth_epoch != authority.auth_epoch
                        || pending.consumed_recovery_seq.checked_add(1)
                            != Some(authority.recovery_seq)
                        || pending.start_height > self.height
                        || pending.start_height.checked_add(N0_RECOVERY_DELAY_BLOCKS)
                            != Some(pending.ready_height)
                        || account.last_authority_event_id.as_bytes()
                            != pending.begin_intent_id.as_bytes()
                        || authority
                            .recovery_descriptor
                            .recovery_version
                            .checked_add(1)
                            != Some(pending.next_recovery_descriptor.recovery_version)
                    {
                        return Err(Error::InvalidState);
                    }
                    let epoch = authority
                        .auth_epoch
                        .checked_add(1)
                        .ok_or(Error::InvalidState)?;
                    validate_configuration(
                        &pending.next_payment_policy,
                        &pending.next_recovery_descriptor,
                    )?;
                    if recovery_commitment(
                        &self.chain.chain_id,
                        *id,
                        &pending.next_recovery_descriptor,
                    )? != pending.next_recovery_commitment
                        || target_digest(
                            *id,
                            epoch,
                            &pending.next_payment_policy,
                            &pending.next_recovery_descriptor,
                            pending.next_recovery_commitment,
                        )? != pending.target_digest
                    {
                        return Err(Error::InvalidState);
                    }
                }
                _ => return Err(Error::InvalidState),
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Transition {
    pub next_state: LedgerState,
    pub intent_id: IntentId,
    pub signature_checks: usize,
}

/// Host event, not an authorized operation. The wide input permits rejecting
/// out-of-range height requests before narrowing to the protocol's u64.
pub fn advance_height(state: &LedgerState, to_height: u128) -> Result<LedgerState, Error> {
    if to_height <= u128::from(state.height) || to_height > u128::from(u64::MAX) {
        return Err(Error::InvalidHeight);
    }
    state.check_invariants()?;
    let mut next = state.clone();
    next.height = to_height as u64;
    Ok(next)
}

fn amount_plus_fee(amount: u64) -> Result<u64, Error> {
    u64::try_from(u128::from(amount) + u128::from(N0_SPEND_FEE))
        .map_err(|_| Error::ArithmeticOverflow)
}
fn increment(value: u64, by: u64) -> Result<u64, Error> {
    value.checked_add(by).ok_or(Error::ArithmeticOverflow)
}

fn first_failure(checks: impl IntoIterator<Item = Result<(), Error>>) -> Result<(), Error> {
    checks
        .into_iter()
        .filter_map(Result::err)
        .min_by_key(|e| e.precedence())
        .map_or(Ok(()), Err)
}

/// All checks precede mutation of a new bounded clone. Every error preserves
/// the complete input state. Height must equal the host's established height.
/// Hosts meter aggregate attempt budgets separately, including failed attempts.
pub fn apply(
    state: &LedgerState,
    canonical: &CanonicalIntent,
    witnesses: &WitnessSet,
    height: u64,
    registry: &Registry,
) -> Result<Transition, Error> {
    authorization::input_limits(canonical.as_bytes().len(), witnesses)?;
    if state.accounts.len() > MAX_SUBJECTS {
        return Err(Error::InvalidState);
    }
    let context = VerificationContext {
        chain: state.chain.clone(),
        height,
        registered_subjects: state.accounts.keys().copied().collect(),
        remaining_signature_checks: MAX_WITNESSES,
    };
    authorization::check_context(&context, &canonical.intent().context)?;
    registry.validate(&state.chain)?;
    let intent = canonical.intent();
    if intent.valid_from_height > intent.expires_at_height {
        return Err(Error::InvalidValidityRange);
    }
    if height != state.height {
        return Err(Error::InvalidHeight);
    }
    state.check_invariants()?;
    let id = canonical.id();
    let event = Digest::from_bytes(*id.as_bytes());
    let mut next;
    let signature_checks;
    match &intent.payload {
        Payload::Create(create) => {
            let authority = authorization::preflight(&context, None, canonical);
            let commitment = recovery_commitment(
                &state.chain.chain_id,
                create.subject_id,
                &create.recovery_descriptor,
            )
            .map_err(Error::from)
            .and_then(|digest| {
                if digest == create.recovery_commitment {
                    Ok(())
                } else {
                    Err(Error::RecoveryCommitmentMismatch)
                }
            });
            first_failure([authority, commitment])?;
            signature_checks =
                verify_authorization(&context, None, canonical, witnesses)?.signature_checks();
            next = state.clone();
            next.accounts
                .insert(create.subject_id, initial_account(create, 0, event));
        }
        Payload::Spend(spend) => {
            let source = state
                .account(spend.from_subject)
                .ok_or(Error::UnknownSubject)?;
            let destination = state
                .account(spend.to_subject)
                .ok_or(Error::UnknownSubject)?;
            authorization::preflight(&context, Some(&source.authority), canonical)?;
            let debit = amount_plus_fee(spend.amount)?;
            let credit = increment(destination.balance, spend.amount)?;
            let fee_pool = increment(state.fee_pool, N0_SPEND_FEE)?;
            let nonce = increment(source.authority.spend_nonce, 1)?;
            if source.balance < debit {
                return Err(Error::InsufficientBalance);
            }
            signature_checks =
                verify_authorization(&context, Some(&source.authority), canonical, witnesses)?
                    .signature_checks();
            next = state.clone();
            let source = next
                .accounts
                .get_mut(&spend.from_subject)
                .ok_or(Error::InvalidState)?;
            source.balance -= debit;
            source.authority.spend_nonce = nonce;
            next.accounts
                .get_mut(&spend.to_subject)
                .ok_or(Error::InvalidState)?
                .balance = credit;
            next.fee_pool = fee_pool;
        }
        Payload::RecoveryBegin(begin) => {
            let account = state
                .account(begin.subject_id)
                .ok_or(Error::UnknownSubject)?;
            let authority = authorization::preflight(&context, Some(&account.authority), canonical);
            let bindings = increment(account.authority.auth_epoch, 1).and_then(|epoch| {
                authorization::check_begin_bindings(
                    &state.chain.chain_id,
                    begin.subject_id,
                    epoch,
                    begin,
                )
            });
            let ready_height = increment(height, N0_RECOVERY_DELAY_BLOCKS);
            let sequence = increment(account.authority.recovery_seq, 1);
            let fee_pool = increment(state.fee_pool, N0_RECOVERY_BEGIN_FEE);
            let debit = N0_RECOVERY_BEGIN_FEE + N0_RECOVERY_COMPLETE_FEE;
            let accounting = ready_height.and(sequence).and(fee_pool).and({
                if account.balance < debit {
                    Err(Error::InsufficientBalance)
                } else {
                    Ok(())
                }
            });
            // Evaluate only bounded, non-signature checks here. Resolve multiple
            // defects by the protocol stages before any signature or write.
            first_failure([authority, bindings, accounting])?;
            let (ready_height, sequence, fee_pool) = (ready_height?, sequence?, fee_pool?);
            signature_checks =
                verify_authorization(&context, Some(&account.authority), canonical, witnesses)?
                    .signature_checks();
            next = state.clone();
            let account = next
                .accounts
                .get_mut(&begin.subject_id)
                .ok_or(Error::InvalidState)?;
            account.balance -= debit;
            account.reserved_fee = N0_RECOVERY_COMPLETE_FEE;
            account.pending = Some(PendingRecovery {
                begin_intent_id: id,
                old_auth_epoch: account.authority.auth_epoch,
                consumed_recovery_seq: account.authority.recovery_seq,
                target_digest: begin.target_digest,
                next_payment_policy: begin.next_payment_policy.clone(),
                next_recovery_descriptor: begin.next_recovery_descriptor.clone(),
                next_recovery_commitment: begin.next_recovery_commitment,
                start_height: height,
                ready_height,
                completion_fee: N0_RECOVERY_COMPLETE_FEE,
            });
            account.authority.recovery_seq = sequence;
            account.authority.status = AuthorityStatus::RecoveryPending;
            account.last_authority_event_id = event;
            next.fee_pool = fee_pool;
        }
        Payload::RecoveryComplete(complete) => {
            let account = state
                .account(complete.subject_id)
                .ok_or(Error::UnknownSubject)?;
            let pending = account.pending.as_ref().ok_or(Error::NoPendingRecovery)?;
            if height < pending.ready_height {
                return Err(Error::RecoveryTooEarly);
            }
            if complete.begin_intent_id != pending.begin_intent_id
                || complete.old_auth_epoch != pending.old_auth_epoch
                || complete.consumed_recovery_seq != pending.consumed_recovery_seq
                || complete.target_digest != pending.target_digest
            {
                return Err(Error::RecoveryTargetMismatch);
            }
            if intent.valid_from_height != pending.ready_height
                || intent.expires_at_height != u64::MAX
            {
                return Err(Error::InvalidValidityRange);
            }
            if intent.fee_payer != Some(complete.subject_id)
                || intent.exact_fee != pending.completion_fee
            {
                return Err(Error::FeeMismatch);
            }
            let epoch = increment(account.authority.auth_epoch, 1)?;
            let fee_pool = increment(state.fee_pool, pending.completion_fee)?;
            validate_witness_structure(witnesses)?;
            if !witnesses.authorization.is_empty() || !witnesses.key_pop.is_empty() {
                return Err(Error::UnexpectedWitness);
            }
            signature_checks = 0; // Authority is the immutable accepted pending record.
            next = state.clone();
            let account = next
                .accounts
                .get_mut(&complete.subject_id)
                .ok_or(Error::InvalidState)?;
            account.authority.payment_policy = pending.next_payment_policy.clone();
            account.authority.recovery_descriptor = pending.next_recovery_descriptor.clone();
            account.authority.recovery_commitment = pending.next_recovery_commitment;
            account.authority.auth_epoch = epoch;
            account.authority.status = AuthorityStatus::Active;
            account.reserved_fee -= pending.completion_fee;
            account.pending = None;
            account.last_authority_event_id = event;
            next.fee_pool = fee_pool;
        }
    }
    next.check_invariants()?;
    Ok(Transition {
        next_state: next,
        intent_id: id,
        signature_checks,
    })
}

/// Bounded byte entry point. Decoding cannot mutate state or create authority.
pub fn apply_encoded(
    state: &LedgerState,
    intent_bytes: &[u8],
    witness_bytes: &[u8],
    height: u64,
    registry: &Registry,
) -> Result<Transition, Error> {
    if intent_bytes.len() > MAX_INTENT_BYTES
        || witness_bytes.len() > MAX_OPERATION_BYTES.saturating_sub(intent_bytes.len())
    {
        return Err(Error::ResourceLimit);
    }
    let canonical = decode_intent(intent_bytes).map_err(|error| {
        if error == aevotum_core::Error::UnsupportedVersion {
            Error::UnsupportedVersion
        } else {
            error.into()
        }
    })?;
    let witnesses = decode_witnesses(witness_bytes)?;
    apply(state, &canonical, &witnesses, height, registry)
}

#[cfg(test)]
mod tests;

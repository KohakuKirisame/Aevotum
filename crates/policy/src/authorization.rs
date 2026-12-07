use crate::{
    AuthoritySnapshot, AuthorityStatus, Error, VerificationContext, validate_configuration,
};
use aevotum_core::*;
use aevotum_crypto::{CryptoError, verify};

#[derive(Clone, Debug, PartialEq, Eq)]
struct Binding {
    context: ChainContext,
    subject_id: SubjectId,
    reference: Option<AuthorizationRef>,
    current_recovery_commitment: Option<Digest>,
    target: Option<Digest>,
}

/// A checked authorization, bound to immutable intent bytes and the relevant
/// authority version. It conveys no balance check or ledger acceptance.
/// Call `recheck` against current trusted inputs immediately before execution.
///
/// ```compile_fail
/// use aevotum_policy::AuthorizedIntent;
/// fn forge() -> AuthorizedIntent { AuthorizedIntent {} }
/// ```
#[derive(Debug)]
pub struct AuthorizedIntent {
    canonical: CanonicalIntent,
    binding: Binding,
    signature_checks: usize,
}

impl AuthorizedIntent {
    pub fn intent(&self) -> &CanonicalIntent {
        &self.canonical
    }
    pub fn id(&self) -> IntentId {
        self.canonical.id()
    }
    pub fn authorization_ref(&self) -> Option<&AuthorizationRef> {
        self.binding.reference.as_ref()
    }
    pub fn target_digest(&self) -> Option<Digest> {
        self.binding.target
    }
    pub fn signature_checks(&self) -> usize {
        self.signature_checks
    }

    /// Rechecks current context, validity, existence, policy, epoch and the
    /// relevant nonce. A recovery authorization deliberately ignores spend_nonce.
    /// Balance/reserve accounting and atomic commit still belong to the reducer.
    pub fn recheck(
        &self,
        context: &VerificationContext,
        current: Option<&AuthoritySnapshot>,
    ) -> Result<(), Error> {
        let fresh = prepare(context, current, &self.canonical)?;
        if fresh.binding != self.binding {
            return Err(Error::InvalidState);
        }
        Ok(())
    }
}

#[derive(Debug)]
pub struct VerifiedGenesis {
    config: GenesisConfig,
    chain: ChainContext,
    signature_checks: usize,
}
impl VerifiedGenesis {
    pub fn configuration(&self) -> &GenesisConfig {
        &self.config
    }
    pub fn chain(&self) -> &ChainContext {
        &self.chain
    }
    pub fn signature_checks(&self) -> usize {
        self.signature_checks
    }
}

struct Target<'a> {
    subject: SubjectId,
    payment: &'a Policy,
    recovery: &'a RecoveryDescriptor,
    digest: Digest,
}
struct Prepared<'a> {
    binding: Binding,
    policy: Option<&'a Policy>,
    target: Option<Target<'a>>,
}
struct Job<'a> {
    key: &'a KeyRequirement,
    witness: &'a Witness,
    pop_message: Option<Vec<u8>>,
}

pub(crate) fn check_context(
    context: &VerificationContext,
    message: &ChainContext,
) -> Result<(), Error> {
    if context.registered_subjects.len() > MAX_SUBJECTS {
        return Err(Error::InvalidState);
    }
    if context.registered_subjects.len() == MAX_SUBJECTS
        && context.registered_subjects[0] == context.registered_subjects[1]
    {
        return Err(Error::InvalidState);
    }
    if message.chain_id != context.chain.chain_id
        || message.genesis_digest != context.chain.genesis_digest
    {
        return Err(Error::WrongContext);
    }
    if context.chain.registry_version != 1
        || context.chain.registry_digest != registry_digest()?
        || message.registry_version != context.chain.registry_version
        || message.registry_digest != context.chain.registry_digest
    {
        return Err(Error::RegistryMismatch);
    }
    Ok(())
}

fn check_time(context: &VerificationContext, intent: &Intent) -> Result<(), Error> {
    if context.height < intent.valid_from_height {
        return Err(Error::NotYetValid);
    }
    if context.height > intent.expires_at_height {
        return Err(Error::Expired);
    }
    Ok(())
}

fn create_target<'a>(chain: &ChainContext, create: &'a Create) -> Result<Target<'a>, Error> {
    validate_configuration(&create.payment_policy, &create.recovery_descriptor)?;
    if create.recovery_descriptor.recovery_version != 0 {
        return Err(Error::InvalidPolicy);
    }
    if subject_id(
        &chain.chain_id,
        &create.creation_salt,
        &create.payment_policy,
    )? != create.subject_id
    {
        return Err(Error::SubjectIdMismatch);
    }
    if recovery_commitment(
        &chain.chain_id,
        create.subject_id,
        &create.recovery_descriptor,
    )? != create.recovery_commitment
    {
        return Err(Error::RecoveryCommitmentMismatch);
    }
    Ok(Target {
        subject: create.subject_id,
        payment: &create.payment_policy,
        recovery: &create.recovery_descriptor,
        digest: target_digest(
            create.subject_id,
            0,
            &create.payment_policy,
            &create.recovery_descriptor,
            create.recovery_commitment,
        )?,
    })
}

fn prepare<'a>(
    context: &VerificationContext,
    current: Option<&'a AuthoritySnapshot>,
    canonical: &'a CanonicalIntent,
) -> Result<Prepared<'a>, Error> {
    let intent = canonical.intent();
    check_context(context, &intent.context)?;
    if intent.valid_from_height > intent.expires_at_height {
        return Err(Error::InvalidValidityRange);
    }
    if let Payload::Create(create) = &intent.payload {
        if current.is_some() {
            return Err(Error::InvalidState);
        }
        if context.registered_subjects.contains(&create.subject_id) {
            return Err(Error::SubjectExists);
        }
        if context.registered_subjects.len() == MAX_SUBJECTS {
            return Err(Error::ResourceLimit);
        }
        check_time(context, intent)?;
        if intent.fee_payer.is_some() || intent.exact_fee != 0 {
            return Err(Error::FeeMismatch);
        }
        let target = create_target(&intent.context, create)?;
        return Ok(Prepared {
            binding: Binding {
                context: intent.context.clone(),
                subject_id: create.subject_id,
                reference: None,
                current_recovery_commitment: None,
                target: Some(target.digest),
            },
            policy: None,
            target: Some(target),
        });
    }
    let (subject, role, sequence_kind) = match &intent.payload {
        Payload::Spend(spend) => (
            spend.from_subject,
            AuthorityPurpose::Spend,
            SequenceKind::SpendNonce,
        ),
        Payload::RecoveryBegin(begin) => (
            begin.subject_id,
            AuthorityPurpose::Recovery,
            SequenceKind::RecoverySeq,
        ),
        // Completion requires the accepted pending record and atomic transition
        // from W05; empty signatures cannot authorize it through this API.
        _ => return Err(Error::UnsupportedOperation),
    };
    let current = current.ok_or(Error::UnknownSubject)?;
    if current.subject_id != subject || !context.registered_subjects.contains(&subject) {
        return Err(Error::UnknownSubject);
    }
    let [reference] = intent.authorization_refs.as_slice() else {
        return Err(Error::WrongDomain);
    };
    if reference.purpose != role || reference.sequence_kind != sequence_kind {
        return Err(Error::WrongDomain);
    }
    if reference.subject_id != subject {
        return Err(Error::AuthorizationRefMismatch);
    }
    if current.status != AuthorityStatus::Active {
        return Err(if role == AuthorityPurpose::Spend {
            Error::AccountFrozen
        } else {
            Error::AlreadyPending
        });
    }
    if reference.auth_epoch != current.auth_epoch {
        return Err(Error::StaleEpoch);
    }
    check_time(context, intent)?;
    let (policy, sequence) = match role {
        AuthorityPurpose::AgreementSign => return Err(Error::WrongDomain),
        AuthorityPurpose::Spend => (&current.payment_policy, current.spend_nonce),
        AuthorityPurpose::Recovery => (
            &current.recovery_descriptor.recovery_policy,
            current.recovery_seq,
        ),
    };
    if reference.sequence < sequence {
        return Err(Error::ReplayedNonce);
    }
    if reference.sequence > sequence {
        return Err(Error::NonceMismatch);
    }
    validate_configuration(&current.payment_policy, &current.recovery_descriptor)
        .map_err(|_| Error::InvalidState)?;
    if recovery_commitment(
        &intent.context.chain_id,
        subject,
        &current.recovery_descriptor,
    )? != current.recovery_commitment
    {
        return Err(Error::InvalidState);
    }
    if reference.policy_digest != policy_digest(policy)? {
        return Err(Error::PolicyDigestMismatch);
    }
    let target = match &intent.payload {
        Payload::Spend(spend) => {
            if !context.registered_subjects.contains(&spend.to_subject) {
                return Err(Error::UnknownSubject);
            }
            if spend.asset_id != 0 {
                return Err(Error::InvalidAsset);
            }
            if spend.amount == 0 || spend.from_subject == spend.to_subject {
                return Err(Error::InvalidAmount);
            }
            if intent.fee_payer != Some(subject) || intent.exact_fee != N0_SPEND_FEE {
                return Err(Error::FeeMismatch);
            }
            sequence.checked_add(1).ok_or(Error::ArithmeticOverflow)?;
            spend
                .amount
                .checked_add(N0_SPEND_FEE)
                .ok_or(Error::ArithmeticOverflow)?;
            None
        }
        Payload::RecoveryBegin(begin) => {
            if begin.current_recovery_commitment != current.recovery_commitment {
                return Err(Error::RecoveryCommitmentMismatch);
            }
            if intent.fee_payer != Some(subject)
                || intent.exact_fee != N0_RECOVERY_BEGIN_FEE
                || begin.completion_fee != N0_RECOVERY_COMPLETE_FEE
            {
                return Err(Error::FeeMismatch);
            }
            sequence.checked_add(1).ok_or(Error::ArithmeticOverflow)?;
            let next_epoch = current
                .auth_epoch
                .checked_add(1)
                .ok_or(Error::ArithmeticOverflow)?;
            let next_version = current
                .recovery_descriptor
                .recovery_version
                .checked_add(1)
                .ok_or(Error::ArithmeticOverflow)?;
            context
                .height
                .checked_add(N0_RECOVERY_DELAY_BLOCKS)
                .ok_or(Error::ArithmeticOverflow)?;
            validate_configuration(&begin.next_payment_policy, &begin.next_recovery_descriptor)?;
            if begin.next_recovery_descriptor.recovery_version != next_version {
                return Err(Error::InvalidPolicy);
            }
            check_begin_bindings(&intent.context.chain_id, subject, next_epoch, begin)?;
            let digest = begin.target_digest;
            Some(Target {
                subject,
                payment: &begin.next_payment_policy,
                recovery: &begin.next_recovery_descriptor,
                digest,
            })
        }
        _ => return Err(Error::UnsupportedOperation),
    };
    Ok(Prepared {
        binding: Binding {
            context: intent.context.clone(),
            subject_id: subject,
            reference: Some(reference.clone()),
            current_recovery_commitment: (role == AuthorityPurpose::Recovery)
                .then_some(current.recovery_commitment),
            target: target.as_ref().map(|t| t.digest),
        },
        policy: Some(policy),
        target,
    })
}

pub(crate) fn input_limits(canonical_bytes: usize, witnesses: &WitnessSet) -> Result<(), Error> {
    let count = witnesses
        .authorization
        .len()
        .checked_add(witnesses.key_pop.len())
        .ok_or(Error::ResourceLimit)?;
    if count > MAX_WITNESSES {
        return Err(Error::ResourceLimit);
    }
    let mut total = canonical_bytes;
    for witness in witnesses.authorization.iter().chain(&witnesses.key_pop) {
        total = total
            .checked_add(witness.signature.len())
            .ok_or(Error::ResourceLimit)?;
        if total > MAX_OPERATION_BYTES {
            return Err(Error::ResourceLimit);
        }
    }
    Ok(())
}

/// Resolve distinct members and all required signature components after structural validation.
pub(crate) fn policy_components<'a>(
    policy: &'a Policy,
    votes: &'a [Witness],
) -> Result<Vec<(&'a KeyRequirement, &'a Witness)>, Error> {
    let mut matched = Vec::new();
    for witness in votes {
        if witness.role != policy.purpose {
            return Err(Error::UnexpectedWitness);
        }
        let key = policy
            .participants
            .iter()
            .find(|p| p.participant_id == witness.participant_id)
            .and_then(|p| {
                p.all_of
                    .iter()
                    .find(|k| k.suite == witness.suite && k.key_id == witness.key_id)
            })
            .ok_or(Error::UnexpectedWitness)?;
        matched.push((key, witness));
    }
    let mut members = 0;
    for member in &policy.participants {
        let count = votes
            .iter()
            .filter(|w| w.participant_id == member.participant_id)
            .count();
        if count > 0 {
            if count != member.all_of.len() {
                return Err(Error::PolicyUnsatisfied);
            }
            members += 1;
        }
    }
    if members < usize::from(policy.threshold) {
        return Err(Error::PolicyUnsatisfied);
    }
    Ok(matched)
}

fn build_jobs<'a>(
    chain: &ChainContext,
    operation: Digest,
    policy: Option<&'a Policy>,
    target: Option<&Target<'a>>,
    witnesses: &'a WitnessSet,
) -> Result<Vec<Job<'a>>, Error> {
    validate_witness_structure(witnesses)?;
    let mut jobs = Vec::new();
    if let Some(policy) = policy {
        for (key, witness) in policy_components(policy, &witnesses.authorization)? {
            jobs.push(Job {
                key,
                witness,
                pop_message: None,
            });
        }
    } else if !witnesses.authorization.is_empty() {
        return Err(Error::UnexpectedWitness);
    }
    if let Some(target) = target {
        let mut required = Vec::new();
        for policy in [target.payment, &target.recovery.recovery_policy] {
            for member in &policy.participants {
                for key in &member.all_of {
                    required.push((policy.purpose, member.participant_id, key));
                }
            }
        }
        for witness in &witnesses.key_pop {
            if !required
                .iter()
                .any(|(role, id, key)| (*role, *id, key.suite, key.key_id) == witness.sort_key())
            {
                return Err(Error::UnexpectedWitness);
            }
        }
        if witnesses.key_pop.len() != required.len() {
            return Err(Error::InvalidPop);
        }
        for ((role, participant_id, key), witness) in required.into_iter().zip(&witnesses.key_pop) {
            if (role, participant_id, key.suite, key.key_id) != witness.sort_key() {
                return Err(Error::InvalidPop);
            }
            let pop = KeyPop {
                context: chain.clone(),
                subject_id: target.subject,
                operation_id: operation,
                target_digest: target.digest,
                target_role: role,
                participant_id,
                key: key.clone(),
            };
            jobs.push(Job {
                key,
                witness,
                pop_message: Some(encode_key_pop(&pop)?),
            });
        }
    } else if !witnesses.key_pop.is_empty() {
        return Err(Error::UnexpectedWitness);
    }
    Ok(jobs)
}

fn run_jobs(jobs: &[Job<'_>], ordinary_message: &[u8]) -> Result<(), Error> {
    for job in jobs {
        let (message, context) = job
            .pop_message
            .as_ref()
            .map_or((ordinary_message, SIGNING_CONTEXT), |m| {
                (m.as_slice(), KEY_POP_CONTEXT)
            });
        match verify(
            job.key.suite as u16,
            &job.key.public_key,
            message,
            context,
            &job.witness.signature,
        ) {
            Ok(()) => {}
            Err(CryptoError::SignatureInvalid) => {
                return Err(if job.pop_message.is_some() {
                    Error::InvalidPop
                } else {
                    Error::SignatureInvalid
                });
            }
            Err(_) => return Err(Error::ProviderFailure),
        }
    }
    Ok(())
}

/// Checks CREATE, SPEND and RECOVERY_BEGIN authorization. RECOVERY_COMPLETE
/// is handled by apply using the accepted pending record, not this snapshot API.
/// No caller-supplied validity flags or verifier callbacks are accepted.
pub fn verify_authorization(
    context: &VerificationContext,
    current: Option<&AuthoritySnapshot>,
    canonical: &CanonicalIntent,
    witnesses: &WitnessSet,
) -> Result<AuthorizedIntent, Error> {
    input_limits(canonical.as_bytes().len(), witnesses)?;
    let prepared = prepare(context, current, canonical)?;
    let jobs = build_jobs(
        &context.chain,
        Digest::from_bytes(*canonical.id().as_bytes()),
        prepared.policy,
        prepared.target.as_ref(),
        witnesses,
    )?;
    if encode_witnesses(witnesses)?.len() > MAX_OPERATION_BYTES - canonical.as_bytes().len()
        || jobs.len() > context.remaining_signature_checks
    {
        return Err(Error::ResourceLimit);
    }
    run_jobs(&jobs, canonical.as_bytes())?;
    Ok(AuthorizedIntent {
        canonical: canonical.clone(),
        binding: prepared.binding,
        signature_checks: jobs.len(),
    })
}

fn review_context(state: &crate::LedgerState) -> VerificationContext {
    VerificationContext {
        chain: state.chain().clone(),
        height: state.height(),
        registered_subjects: state.accounts().map(|(id, _)| id).collect(),
        remaining_signature_checks: MAX_WITNESSES,
    }
}

/// Construct the exact proof message for a proposed CREATE or RECOVERY_BEGIN key.
/// A proof of possession binds the target key but supplies no current authority vote.
pub fn registration_message(
    state: &crate::LedgerState,
    canonical: &CanonicalIntent,
    role: AuthorityPurpose,
    member: [u8; 32],
    suite: Suite,
) -> Result<KeyPop, Error> {
    let subject = match &canonical.intent().payload {
        Payload::Create(c) => c.subject_id,
        Payload::RecoveryBegin(b) => b.subject_id,
        _ => return Err(Error::UnsupportedOperation),
    };
    let context = review_context(state);
    let account = state.account(subject).map(|account| &account.authority);
    let prepared = prepare(&context, account, canonical)?;
    let target = prepared.target.ok_or(Error::UnsupportedOperation)?;
    let policy = match role {
        AuthorityPurpose::AgreementSign => return Err(Error::WrongDomain),
        AuthorityPurpose::Spend => target.payment,
        AuthorityPurpose::Recovery => &target.recovery.recovery_policy,
    };
    let key = policy
        .participants
        .iter()
        .find(|p| p.participant_id == member)
        .and_then(|p| p.all_of.iter().find(|key| key.suite == suite))
        .ok_or(Error::UnexpectedWitness)?;
    Ok(KeyPop {
        context: context.chain,
        subject_id: target.subject,
        operation_id: Digest::from_bytes(*canonical.id().as_bytes()),
        target_digest: target.digest,
        target_role: role,
        participant_id: member,
        key: key.clone(),
    })
}

/// Resolve an unsigned SPEND or RECOVERY_BEGIN against a derived snapshot.
/// This checks the same references and target PoPs as authorization. No current
/// member vote, transaction acceptance, or authorization capability is produced.
pub fn signing_policy<'a>(
    state: &'a crate::LedgerState,
    canonical: &'a CanonicalIntent,
    target_proofs: &WitnessSet,
) -> Result<&'a Policy, Error> {
    let subject = match &canonical.intent().payload {
        Payload::Spend(spend) => spend.from_subject,
        Payload::RecoveryBegin(begin) => begin.subject_id,
        _ => return Err(Error::UnsupportedOperation),
    };
    input_limits(canonical.as_bytes().len(), target_proofs)?;
    if !target_proofs.authorization.is_empty() {
        return Err(Error::UnexpectedWitness);
    }
    if encode_witnesses(target_proofs)?.len() > MAX_OPERATION_BYTES - canonical.as_bytes().len() {
        return Err(Error::ResourceLimit);
    }
    let account = state.account(subject).ok_or(Error::UnknownSubject)?;
    let context = review_context(state);
    let prepared = prepare(&context, Some(&account.authority), canonical)?;
    let jobs = build_jobs(
        &context.chain,
        Digest::from_bytes(*canonical.id().as_bytes()),
        None,
        prepared.target.as_ref(),
        target_proofs,
    )?;
    run_jobs(&jobs, canonical.as_bytes())?;
    prepared.policy.ok_or(Error::UnsupportedOperation)
}

/// Shared preflight used by the reducer before balance accounting and signatures.
pub(crate) fn preflight(
    context: &VerificationContext,
    current: Option<&AuthoritySnapshot>,
    canonical: &CanonicalIntent,
) -> Result<(), Error> {
    prepare(context, current, canonical).map(|_| ())
}

pub(crate) fn check_begin_bindings(
    chain_id: &[u8; 32],
    subject: SubjectId,
    next_epoch: u64,
    begin: &RecoveryBegin,
) -> Result<(), Error> {
    if recovery_commitment(chain_id, subject, &begin.next_recovery_descriptor)?
        != begin.next_recovery_commitment
    {
        return Err(Error::RecoveryCommitmentMismatch);
    }
    if target_digest(
        subject,
        next_epoch,
        &begin.next_payment_policy,
        &begin.next_recovery_descriptor,
        begin.next_recovery_commitment,
    )? != begin.target_digest
    {
        return Err(Error::RecoveryTargetMismatch);
    }
    Ok(())
}

/// Validates bootstrap configuration and every genesis PoP against a caller's
/// explicitly trusted digest. It does not create a ledger or trust imported data.
pub fn verify_genesis(
    config: &GenesisConfig,
    trusted_genesis: Digest,
    witnesses: &WitnessSet,
    signature_budget: usize,
) -> Result<VerifiedGenesis, Error> {
    input_limits(0, witnesses)?;
    let digest = genesis_digest(config)?;
    if digest != trusted_genesis {
        return Err(Error::WrongContext);
    }
    let chain = ChainContext {
        chain_id: config.chain_id,
        genesis_digest: digest,
        registry_version: 1,
        registry_digest: registry_digest()?,
    };
    let target = create_target(&chain, &config.bootstrap)?;
    let jobs = build_jobs(&chain, digest, None, Some(&target), witnesses)?;
    if encode_genesis(config)?.len() + encode_witnesses(witnesses)?.len() > MAX_OPERATION_BYTES
        || jobs.len() > signature_budget
    {
        return Err(Error::ResourceLimit);
    }
    run_jobs(&jobs, &[])?;
    Ok(VerifiedGenesis {
        config: config.clone(),
        chain,
        signature_checks: jobs.len(),
    })
}

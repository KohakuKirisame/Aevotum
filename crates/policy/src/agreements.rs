//! Pure two-party transitions over the existing local account state.
use crate::{
    AuthorityStatus, LedgerState, Registry, authorization::policy_components, validate_policy,
};
use aevotum_core::{agreement::*, *};
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Failure {
    pub stage: &'static str,
    pub code: &'static str,
}
impl Failure {
    pub const fn new(stage: &'static str, code: &'static str) -> Self {
        Self { stage, code }
    }
}
impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.stage, self.code)
    }
}
impl std::error::Error for Failure {}
impl From<aevotum_core::Error> for Failure {
    fn from(e: aevotum_core::Error) -> Self {
        Self::new("format", e.code())
    }
}
impl From<crate::Error> for Failure {
    fn from(e: crate::Error) -> Self {
        Self::new(e.stage(), e.code())
    }
}
pub type Result<T> = std::result::Result<T, Failure>;
fn require(ok: bool, stage: &'static str, code: &'static str) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(Failure::new(stage, code))
    }
}

#[derive(Clone, Debug)]
pub enum Event {
    Height(u64),
    Spend {
        intent: Vec<u8>,
        witnesses: Vec<u8>,
    },
    Record {
        intent: Box<AgreementIntent>,
        approvals: [Vec<Witness>; 2],
        sponsor: Vec<Witness>,
    },
    Rotate {
        intent: Box<Rotation>,
        current: Vec<Witness>,
        recovery: Vec<Witness>,
        proofs: Vec<Witness>,
    },
}
const EVENT: &[u8] = b"AEVOTUM/AGREEMENT_EVENT/v1\n";
impl Event {
    pub fn encode(&self) -> Result<Vec<u8>> {
        let parts = match self {
            Self::Height(h) => vec![vec![1], h.to_be_bytes().to_vec()],
            Self::Spend { intent, witnesses } => {
                require(
                    intent.len() <= MAX_INTENT_BYTES
                        && intent
                            .len()
                            .checked_add(witnesses.len())
                            .is_some_and(|n| n <= MAX_OPERATION_BYTES),
                    "limits",
                    "RESOURCE_LIMIT",
                )?;
                vec![vec![2], intent.clone(), witnesses.clone()]
            }
            Self::Record {
                intent,
                approvals: [a, b],
                sponsor,
            } => signed_parts(3, intent.encode()?, [a, b, sponsor])?,
            Self::Rotate {
                intent,
                current,
                recovery,
                proofs,
            } => signed_parts(4, intent.encode()?, [current, recovery, proofs])?,
        };
        Ok(frame(
            EVENT,
            &parts.iter().map(Vec::as_slice).collect::<Vec<_>>(),
            MAX_OPERATION_BYTES,
        )?)
    }
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let fields = unframe(EVENT, bytes, MAX_OPERATION_BYTES, 5)?;
        Ok(match fields.as_slice() {
            [b"\x01", h] => Self::Height(u64::from_be_bytes(
                (*h).try_into()
                    .map_err(|_| Failure::new("format", "INVALID_HEIGHT"))?,
            )),
            [b"\x02", i, w] => Self::Spend {
                intent: i.to_vec(),
                witnesses: w.to_vec(),
            },
            [b"\x03", i, a, b, s] => Self::Record {
                intent: Box::new(AgreementIntent::decode(i)?),
                approvals: [decode_votes(a)?, decode_votes(b)?],
                sponsor: decode_votes(s)?,
            },
            [b"\x04", i, a, b, p] => Self::Rotate {
                intent: Box::new(Rotation::decode(i)?),
                current: decode_votes(a)?,
                recovery: decode_votes(b)?,
                proofs: decode_votes(p)?,
            },
            _ => return Err(Failure::new("format", "UNSUPPORTED_EVENT")),
        })
    }
}
fn signed_parts(tag: u8, intent: Vec<u8>, groups: [&Vec<Witness>; 3]) -> Result<Vec<Vec<u8>>> {
    require(
        groups.iter().all(|g| g.len() <= MAX_WITNESSES)
            && groups.iter().map(|g| g.len()).sum::<usize>() <= MAX_WITNESSES,
        "limits",
        "RESOURCE_LIMIT",
    )?;
    let mut parts = vec![vec![tag], intent];
    for g in groups {
        parts.push(encode_votes(g)?);
    }
    Ok(parts)
}

// The same membership planner serves SPEND, RECOVERY and these application domains.
fn check_votes(p: &Policy, w: &[Witness], msg: &[u8], domain: &[u8]) -> Result<usize> {
    validate_policy(p, p.purpose)?;
    encode_votes(w)?;
    let jobs = policy_components(p, w)?;
    for (key, vote) in &jobs {
        aevotum_crypto::verify(
            key.suite as u16,
            &key.public_key,
            msg,
            domain,
            &vote.signature,
        )
        .map_err(|e| Failure::new("authorization", e.code()))?;
    }
    Ok(jobs.len())
}
pub fn verify_claimed_signatures(
    intent: &AgreementIntent,
    policies: [&Policy; 2],
    approvals: &[Vec<Witness>; 2],
) -> Result<usize> {
    let msg = intent.encode()?;
    let mut total = 0;
    for ((party, policy), votes) in intent.parties.iter().zip(policies).zip(approvals) {
        require(
            policy.purpose == AuthorityPurpose::AgreementSign
                && policy_digest(policy)? == party.authority.policy_digest,
            "authorization",
            "POLICY_MISMATCH",
        )?;
        total += check_votes(policy, votes, &msg, RECORD_CONTEXT)?;
    }
    Ok(total)
}
fn all_proofs(
    root: Digest,
    op: Digest,
    id: SubjectId,
    p: &Policy,
    proofs: &[Witness],
) -> Result<()> {
    validate_policy(p, AuthorityPurpose::AgreementSign)?;
    encode_votes(proofs)?;
    let jobs = policy_components(p, proofs)?;
    require(
        jobs.len() == p.participants.iter().map(|m| m.all_of.len()).sum::<usize>(),
        "authorization",
        "MISSING_KEY_POP",
    )?;
    let digest = policy_digest(p)?;
    for (key, vote) in jobs {
        let msg = proof_message(root, op, id, digest, vote.participant_id, key)?;
        aevotum_crypto::verify(
            key.suite as u16,
            &key.public_key,
            &msg,
            POP_CONTEXT,
            &vote.signature,
        )
        .map_err(|_| Failure::new("authorization", "INVALID_KEY_POP"))?;
    }
    Ok(())
}
fn keys(p: &Policy) -> impl Iterator<Item = KeyId> + '_ {
    p.participants
        .iter()
        .flat_map(|m| m.all_of.iter().map(|k| k.key_id))
}
fn disjoint(policy: &Policy, others: &[&Policy]) -> Result<()> {
    for other in others {
        require(
            !keys(policy).any(|k| keys(other).any(|v| v == k)),
            "structure",
            "KEY_REUSE",
        )?;
    }
    Ok(())
}
#[derive(Clone, Debug)]
pub struct ConfirmedRecord {
    pub intent: AgreementIntent,
    pub digest: Digest,
    pub height: u64,
    pub index: u64,
}
#[derive(Clone, Debug)]
struct BusinessAuthority {
    policy: Policy,
    nonce: u64,
}
#[derive(Clone, Debug)]
pub struct State {
    root: Digest,
    namespace: [u8; 32],
    ledger: LedgerState,
    business: BTreeMap<SubjectId, BusinessAuthority>,
    records: Vec<ConfirmedRecord>,
    count: u64,
    head: Digest,
}
impl State {
    /// The caller authenticates the N0 ledger and opening endpoint. Evidence consumers use the verified-history entry point.
    pub fn from_opening(
        ledger: &LedgerState,
        g: &Genesis,
        proofs: &[Vec<Witness>; 2],
    ) -> Result<Self> {
        let root = g.anchor()?;
        require(
            ledger.chain().genesis_digest == g.base_genesis && ledger.height() == g.base_height,
            "trust",
            "OPENING_MISMATCH",
        )?;
        let mut others = Vec::new();
        for (id, _) in &g.authorities {
            let a = ledger
                .account(*id)
                .ok_or(Failure::new("trust", "UNKNOWN_SUBJECT"))?;
            require(
                a.authority.status == AuthorityStatus::Active,
                "state",
                "ACCOUNT_FROZEN",
            )?;
            others.push(&a.authority.payment_policy);
            others.push(&a.authority.recovery_descriptor.recovery_policy);
        }
        let mut business = BTreeMap::new();
        for ((id, p), votes) in g.authorities.iter().zip(proofs) {
            disjoint(p, &others)?;
            others.push(p);
            all_proofs(root, root, *id, p, votes)?;
            business.insert(
                *id,
                BusinessAuthority {
                    policy: p.clone(),
                    nonce: 0,
                },
            );
        }
        Ok(Self {
            root,
            namespace: g.namespace,
            ledger: ledger.clone(),
            business,
            records: vec![],
            count: 0,
            head: root,
        })
    }
    pub fn ledger(&self) -> &LedgerState {
        &self.ledger
    }
    pub fn root(&self) -> Digest {
        self.root
    }
    pub fn namespace(&self) -> [u8; 32] {
        self.namespace
    }
    pub fn count(&self) -> u64 {
        self.count
    }
    pub fn head(&self) -> Digest {
        self.head
    }
    pub fn records(&self) -> &[ConfirmedRecord] {
        &self.records
    }
    pub fn policy(&self, id: SubjectId, role: AuthorityPurpose) -> Result<&Policy> {
        let a = self
            .ledger
            .account(id)
            .ok_or(Failure::new("state", "UNKNOWN_SUBJECT"))?;
        require(
            a.authority.status == AuthorityStatus::Active,
            "state",
            "ACCOUNT_FROZEN",
        )?;
        Ok(match role {
            AuthorityPurpose::Spend => &a.authority.payment_policy,
            AuthorityPurpose::Recovery => &a.authority.recovery_descriptor.recovery_policy,
            AuthorityPurpose::AgreementSign => {
                &self
                    .business
                    .get(&id)
                    .ok_or(Failure::new("state", "UNKNOWN_SUBJECT"))?
                    .policy
            }
        })
    }
    pub fn reference(&self, id: SubjectId, role: AuthorityPurpose) -> Result<AuthorizationRef> {
        let digest = policy_digest(self.policy(id, role)?)?;
        let a = &self
            .ledger
            .account(id)
            .ok_or(Failure::new("state", "UNKNOWN_SUBJECT"))?
            .authority;
        let (kind, sequence) = match role {
            AuthorityPurpose::Spend => (SequenceKind::SpendNonce, a.spend_nonce),
            AuthorityPurpose::Recovery => (SequenceKind::RecoverySeq, a.recovery_seq),
            AuthorityPurpose::AgreementSign => {
                (SequenceKind::ActionNonce, self.business[&id].nonce)
            }
        };
        Ok(AuthorizationRef {
            subject_id: id,
            purpose: role,
            auth_epoch: a.auth_epoch,
            sequence_kind: kind,
            sequence,
            policy_digest: digest,
        })
    }
    fn check_ref(&self, r: &AuthorizationRef) -> Result<()> {
        require(
            self.reference(r.subject_id, r.purpose)? == *r,
            "state",
            "STALE_AUTHORIZATION",
        )
    }
    fn window(&self, from: u64, until: u64) -> Result<()> {
        require(
            from <= self.ledger.height() && self.ledger.height() <= until,
            "validity",
            "OUTSIDE_WINDOW",
        )
    }
    /// Prepare a first round or amendment from the last confirmed record and current authorities.
    pub fn propose(
        &self,
        agreement_id: [u8; 32],
        commitment: Digest,
        mut parties: [(u32, SubjectId); 2],
        payer: SubjectId,
        expires: u64,
    ) -> Result<AgreementIntent> {
        parties.sort();
        let party = |(role, id)| -> Result<Party> {
            Ok(Party {
                role,
                authority: self.reference(id, AuthorityPurpose::AgreementSign)?,
            })
        };
        let last = self
            .records
            .iter()
            .rev()
            .find(|r| r.intent.agreement_id == agreement_id);
        let round = match last {
            Some(r) => r
                .intent
                .round
                .checked_add(1)
                .ok_or(Failure::new("state", "OVERFLOW"))?,
            None => 1,
        };
        let intent = AgreementIntent {
            root: self.root,
            namespace: self.namespace,
            agreement_id,
            round,
            previous: last.map(|r| r.digest),
            commitment,
            parties: [party(parties[0])?, party(parties[1])?],
            valid_from: self.ledger.height(),
            expires,
            payer: self.reference(payer, AuthorityPurpose::Spend)?,
            exact_fee: RECORD_FEE,
        };
        self.review(&intent)?;
        Ok(intent)
    }
    pub fn review(&self, i: &AgreementIntent) -> Result<()> {
        i.encode()?;
        require(
            i.root == self.root && i.namespace == self.namespace,
            "context",
            "WRONG_APPLICATION",
        )?;
        self.window(i.valid_from, i.expires)?;
        let last = self
            .records
            .iter()
            .rev()
            .find(|r| r.intent.agreement_id == i.agreement_id);
        let round = match last {
            Some(r) => r
                .intent
                .round
                .checked_add(1)
                .ok_or(Failure::new("state", "OVERFLOW"))?,
            None => 1,
        };
        require(
            i.round == round && i.previous == last.map(|r| r.digest),
            "state",
            "REVISION_MISMATCH",
        )?;
        for p in &i.parties {
            self.check_ref(&p.authority)?;
        }
        self.check_ref(&i.payer)?;
        require(i.exact_fee == RECORD_FEE, "accounting", "FEE_MISMATCH")?;
        Ok(())
    }
    pub fn review_rotation(&self, intent: &Rotation) -> Result<()> {
        intent.encode()?;
        validate_policy(&intent.next, AuthorityPurpose::AgreementSign)?;
        require(intent.root == self.root, "context", "WRONG_APPLICATION")?;
        self.window(intent.valid_from, intent.expires)?;
        self.check_ref(&intent.current)?;
        self.check_ref(&intent.recovery)?;
        let mut old = Vec::new();
        for id in self.business.keys() {
            for role in [
                AuthorityPurpose::Spend,
                AuthorityPurpose::Recovery,
                AuthorityPurpose::AgreementSign,
            ] {
                old.push(self.policy(*id, role)?);
            }
        }
        disjoint(&intent.next, &old)?;
        Ok(())
    }
    pub fn apply(&self, event: &Event) -> Result<Self> {
        require(self.count < MAX_EVENTS as u64, "limits", "EVENT_LIMIT")?;
        let bytes = event.encode()?;
        let hash = tagged_digest(b"AEVOTUM/AGREEMENT_EVENT/v1", &bytes);
        let mut receipt = self.head.as_bytes().to_vec();
        receipt.extend(self.count.to_be_bytes());
        receipt.extend(self.ledger.height().to_be_bytes());
        receipt.extend(hash.as_bytes());
        let id = tagged_digest(b"AEVOTUM/AGREEMENT_RECEIPT/v1", &receipt);
        let mut next = self.clone();
        match event {
            Event::Height(h) => next.ledger = crate::advance_height(&self.ledger, u128::from(*h))?,
            Event::Spend { intent, witnesses } => {
                require(
                    decode_intent(intent)?.intent().purpose == Purpose::Spend,
                    "format",
                    "UNSUPPORTED_NATIVE_OPERATION",
                )?;
                next.ledger = crate::apply_encoded(
                    &self.ledger,
                    intent,
                    witnesses,
                    self.ledger.height(),
                    &Registry::n0_v1()?,
                )?
                .next_state;
            }
            Event::Record {
                intent,
                approvals,
                sponsor,
            } => {
                self.review(intent)?;
                let [a, b] = &intent.parties;
                verify_claimed_signatures(
                    intent,
                    [
                        self.policy(a.authority.subject_id, AuthorityPurpose::AgreementSign)?,
                        self.policy(b.authority.subject_id, AuthorityPurpose::AgreementSign)?,
                    ],
                    approvals,
                )?;
                check_votes(
                    self.policy(intent.payer.subject_id, AuthorityPurpose::Spend)?,
                    sponsor,
                    &intent.fee_message()?,
                    FEE_CONTEXT,
                )?;
                next.ledger
                    .charge_sponsor(intent.payer.subject_id, intent.exact_fee)?;
                for p in &intent.parties {
                    let a = next
                        .business
                        .get_mut(&p.authority.subject_id)
                        .ok_or(Failure::new("state", "UNKNOWN_SUBJECT"))?;
                    a.nonce = a
                        .nonce
                        .checked_add(1)
                        .ok_or(Failure::new("state", "OVERFLOW"))?;
                }
                next.records.push(ConfirmedRecord {
                    intent: (**intent).clone(),
                    digest: id,
                    height: self.ledger.height(),
                    index: self.count,
                });
            }
            Event::Rotate {
                intent,
                current,
                recovery,
                proofs,
            } => {
                let msg = intent.encode()?;
                self.review_rotation(intent)?;
                let subject = intent.current.subject_id;
                check_votes(
                    self.policy(subject, AuthorityPurpose::AgreementSign)?,
                    current,
                    &msg,
                    ROTATE_CONTEXT,
                )?;
                check_votes(
                    self.policy(subject, AuthorityPurpose::Recovery)?,
                    recovery,
                    &msg,
                    RECOVERY_CONTEXT,
                )?;
                all_proofs(self.root, intent.id()?, subject, &intent.next, proofs)?;
                next.ledger.advance_business_epoch(subject, intent.id()?)?;
                let a = next
                    .business
                    .get_mut(&subject)
                    .ok_or(Failure::new("state", "UNKNOWN_SUBJECT"))?;
                a.nonce = a
                    .nonce
                    .checked_add(1)
                    .ok_or(Failure::new("state", "OVERFLOW"))?;
                a.policy = intent.next.clone();
            }
        }
        next.ledger.check_invariants()?;
        let state = crate::execution::state_digest(&next.ledger)
            .map_err(|_| Failure::new("state", "INVALID_STATE"))?;
        let mut projection = id.as_bytes().to_vec();
        projection.extend(state.as_bytes());
        for (subject, authority) in &next.business {
            projection.extend(subject.as_bytes());
            projection.extend(authority.nonce.to_be_bytes());
            projection.extend(policy_digest(&authority.policy)?.as_bytes());
        }
        next.head = tagged_digest(b"AEVOTUM/AGREEMENT_STATE/v1", &projection);
        next.count += 1;
        Ok(next)
    }
}

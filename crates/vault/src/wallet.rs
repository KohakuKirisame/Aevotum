//! Offline N1 account observation and payment custody bound to an independently
//! acquired header. The host chooses trust and transports public proof files.
use crate::{keystore::BoundKey, request::hex};
use aevotum_sdk::{
    client::n1::{
        self, Query,
        account::{Account, Meta},
    },
    core::*,
    policy::{self, AuthoritySnapshot, AuthorityStatus, VerificationContext},
};

type Result<T> = std::result::Result<T, &'static str>;
const PROOF: &str = "WALLET_PROOF_REJECTED";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Checkpoint {
    pub chain_id: [u8; 32],
    pub genesis: Digest,
    pub header_height: u64,
    pub app_hash: n1::Hash,
}

#[derive(Clone)]
pub struct Observation {
    checkpoint: Checkpoint,
    meta: Meta,
    account: Option<Account>,
    authority: Option<AuthoritySnapshot>,
}

impl Observation {
    pub fn open(
        checkpoint: &Checkpoint,
        subject: SubjectId,
        meta_proof: &[u8],
        account_proof: &[u8],
        authority_intent: Option<&[u8]>,
    ) -> Result<Self> {
        let height = checkpoint.header_height.checked_sub(1).ok_or(PROOF)?;
        let meta_bytes = n1::verify(
            checkpoint.header_height,
            &checkpoint.app_hash,
            height,
            &Query::Meta,
            meta_proof,
        )
        .map_err(|_| PROOF)?
        .ok_or(PROOF)?;
        let meta = Meta::decode(meta_bytes).map_err(|_| PROOF)?;
        if meta.height != height
            || meta.chain.chain_id != checkpoint.chain_id
            || meta.chain.genesis_digest != checkpoint.genesis
            || meta.chain.registry_version != 1
            || meta.chain.registry_digest != registry_digest().map_err(|_| PROOF)?
        {
            return Err("WALLET_NETWORK_MISMATCH");
        }
        let account = n1::verify(
            checkpoint.header_height,
            &checkpoint.app_hash,
            height,
            &Query::Account(*subject.as_bytes()),
            account_proof,
        )
        .map_err(|_| PROOF)?
        .map(Account::decode)
        .transpose()
        .map_err(|_| PROOF)?;
        if account.as_ref().is_some_and(|a| a.subject != subject) {
            return Err(PROOF);
        }
        let authority = authority_intent
            .map(|carrier| {
                let a = account.as_ref().ok_or(PROOF)?;
                let canonical = decode_intent(carrier).map_err(|_| PROOF)?;
                let intent = canonical.intent();
                if intent.context != meta.chain {
                    return Err("WALLET_NETWORK_MISMATCH");
                }
                let (id, payment, recovery) = match &intent.payload {
                    Payload::Create(c) => (c.subject_id, &c.payment_policy, &c.recovery_descriptor),
                    Payload::RecoveryBegin(b) => (
                        b.subject_id,
                        &b.next_payment_policy,
                        &b.next_recovery_descriptor,
                    ),
                    _ => return Err(PROOF),
                };
                // Only these committed preimages are used. No operation history or
                // successful registration is inferred from this untrusted carrier.
                if id != subject
                    || policy_digest(payment).map_err(|_| PROOF)? != a.payment_policy
                    || recovery_commitment(&meta.chain.chain_id, subject, recovery)
                        .map_err(|_| PROOF)?
                        != a.recovery_commitment
                {
                    return Err(PROOF);
                }
                policy::validate_configuration(payment, recovery).map_err(|_| PROOF)?;
                Ok(AuthoritySnapshot {
                    subject_id: subject,
                    auth_epoch: a.epoch,
                    spend_nonce: a.payment_nonce,
                    recovery_seq: a.recovery_sequence,
                    status: if a.pending.is_none() {
                        AuthorityStatus::Active
                    } else {
                        AuthorityStatus::RecoveryPending
                    },
                    payment_policy: payment.clone(),
                    recovery_descriptor: recovery.clone(),
                    recovery_commitment: a.recovery_commitment,
                })
            })
            .transpose()?;
        Ok(Self {
            checkpoint: checkpoint.clone(),
            meta,
            account,
            authority,
        })
    }
    pub fn account(&self) -> Option<&Account> {
        self.account.as_ref()
    }
    pub fn authority(&self) -> Option<&AuthoritySnapshot> {
        self.authority.as_ref()
    }
    pub fn height(&self) -> u64 {
        self.meta.height
    }
}

#[derive(Clone)]
pub struct Payment {
    checkpoint: Checkpoint,
    intent: CanonicalIntent,
    authority: AuthoritySnapshot,
    context: VerificationContext,
    sender_balance: u64,
}
impl Payment {
    pub fn prepare(
        sender: &Observation,
        recipient: &Observation,
        amount: u64,
        expires: u64,
    ) -> Result<Self> {
        if sender.checkpoint != recipient.checkpoint {
            return Err("WALLET_NETWORK_MISMATCH");
        }
        let a = sender.account().ok_or("WALLET_ACCOUNT_REQUIRED")?;
        let b = recipient.account().ok_or("WALLET_ACCOUNT_REQUIRED")?;
        if a.pending.is_some() {
            return Err("WALLET_FROZEN");
        }
        if a.subject == b.subject || amount == 0 {
            return Err("WALLET_AMOUNT");
        }
        let from = sender.checkpoint.header_height;
        if expires < from {
            return Err("WALLET_EXPIRY");
        }
        if amount
            .checked_add(N0_SPEND_FEE)
            .is_none_or(|debit| debit > a.balance)
            || b.balance.checked_add(amount).is_none()
            || sender.meta.fee_pool.checked_add(N0_SPEND_FEE).is_none()
        {
            return Err("WALLET_BALANCE");
        }
        a.payment_nonce.checked_add(1).ok_or("WALLET_AMOUNT")?;
        let authority = sender.authority().ok_or("WALLET_POLICY_REQUIRED")?.clone();
        let chain = sender.meta.chain.clone();
        let intent = encode_intent(&Intent {
            protocol_version: PROTOCOL_VERSION,
            purpose: Purpose::Spend,
            context: chain.clone(),
            authorization_refs: vec![AuthorizationRef {
                subject_id: a.subject,
                purpose: AuthorityPurpose::Spend,
                auth_epoch: a.epoch,
                sequence_kind: SequenceKind::SpendNonce,
                sequence: a.payment_nonce,
                policy_digest: a.payment_policy,
            }],
            valid_from_height: from,
            expires_at_height: expires,
            fee_payer: Some(a.subject),
            exact_fee: N0_SPEND_FEE,
            payload: Payload::Spend(Spend {
                from_subject: a.subject,
                to_subject: b.subject,
                asset_id: 0,
                amount,
            }),
        })
        .map_err(|_| "INTENT_REJECTED")?;
        Ok(Self {
            checkpoint: sender.checkpoint.clone(),
            intent,
            authority,
            context: VerificationContext {
                chain,
                height: from,
                registered_subjects: vec![a.subject, b.subject],
                remaining_signature_checks: MAX_WITNESSES,
            },
            sender_balance: a.balance,
        })
    }
    pub fn id(&self) -> IntentId {
        self.intent.id()
    }
    pub fn review(&self) -> String {
        let intent = self.intent.intent();
        let Payload::Spend(s) = &intent.payload else {
            unreachable!("constructed by Payment::prepare")
        };
        let network = hex(&self.checkpoint.chain_id);
        format!(
            "N1 · native test asset 0\nNetwork aevotum-n1-{}\nChain {}\nGenesis {}\nPinned header {} · AppHash {}\nProven state height {} · sender balance {}\nFrom {}\nTo {}\nAmount {} · fee {} · total {}\nPayment epoch {} · nonce {} · policy {}\nThreshold {} of {} · all keys of each selected member required\nValid heights {} through {}\nIntent {}",
            &network[..32],
            network,
            self.checkpoint.genesis,
            self.checkpoint.header_height,
            hex(&self.checkpoint.app_hash),
            self.checkpoint.header_height - 1,
            self.sender_balance,
            s.from_subject,
            s.to_subject,
            s.amount,
            intent.exact_fee,
            u128::from(s.amount) + u128::from(intent.exact_fee),
            self.authority.auth_epoch,
            self.authority.spend_nonce,
            intent.authorization_refs[0].policy_digest,
            self.authority.payment_policy.threshold,
            self.authority.payment_policy.participants.len(),
            intent.valid_from_height,
            intent.expires_at_height,
            self.id()
        )
    }
    /// Export only after every selected member is complete and the shared
    /// authorization verifier accepts the entire signature set for this intent.
    pub fn sign(&self, approved: IntentId, keys: &[BoundKey]) -> Result<Vec<u8>> {
        if self.id() != approved {
            return Err("REQUEST_MISMATCH");
        }
        let policy = &self.authority.payment_policy;
        if keys.is_empty() || keys.len() > MAX_PARTICIPANTS * MAX_KEYS_PER_PARTICIPANT {
            return Err("KEY_COUNT");
        }
        let mut complete_members = 0;
        let mut matched = 0;
        for member in &policy.participants {
            let group: Vec<_> = keys
                .iter()
                .filter(|k| k.binding().participant == member.participant_id)
                .collect();
            if group.is_empty() {
                continue;
            }
            if group.len() != member.all_of.len() {
                return Err("MEMBER_MISMATCH");
            }
            for requirement in &member.all_of {
                if !group.iter().any(|k| {
                    let bind = k.binding();
                    bind.role == AuthorityPurpose::Spend
                        && bind.subject == self.authority.subject_id
                        && bind.chain_id == self.checkpoint.chain_id
                        && bind.genesis == self.checkpoint.genesis
                        && bind.epoch == self.authority.auth_epoch
                        && k.suite() == requirement.suite
                        && k.id() == requirement.key_id
                        && k.public_key() == requirement.public_key
                }) {
                    return Err("KEY_MISMATCH");
                }
            }
            complete_members += 1;
            matched += group.len();
        }
        if matched != keys.len() {
            return Err("KEY_MISMATCH");
        }
        if complete_members < usize::from(policy.threshold) {
            return Err("AUTHORIZATION_REJECTED");
        }
        let mut witnesses = WitnessSet::default();
        for key in keys {
            witnesses.authorization.push(Witness {
                role: AuthorityPurpose::Spend,
                participant_id: key.binding().participant,
                suite: key.suite(),
                key_id: key.id(),
                signature: key.sign(&self.intent).map_err(|e| e.code())?,
            });
        }
        witnesses.authorization.sort_by_key(Witness::sort_key);
        policy::verify_authorization(
            &self.context,
            Some(&self.authority),
            &self.intent,
            &witnesses,
        )
        .map_err(|e| e.code())?;
        let bytes = encode_witnesses(&witnesses).map_err(|_| "WITNESSES_REJECTED")?;
        n1::transaction::encode(self.intent.as_bytes(), &bytes).map_err(|_| "RESOURCE_LIMIT")
    }
}

#[cfg(test)]
mod tests;

//! Native session of explicitly pinned public account proofs. No private keys
//! or RPC endpoints are accepted by the wallet window.
use crate::workspace::{Result, scoped_path};
use aevotum_sdk::{client::n1::MAX_PROOF, core::*};
use aevotum_vault::{
    files::read_exchange,
    wallet::{Checkpoint, Observation, Payment},
};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, path::Path};

const INVALID: &str = "WALLET_PROOF_REJECTED";
const MAX_BUNDLE: usize = MAX_PROOF * 4 + MAX_INTENT_BYTES * 2 + 4096;
const MAX_WATCH: usize = 32;
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Pin {
    pub network: String,
    pub chain_id: String,
    pub genesis: String,
    pub header_height: String,
    pub app_hash: String,
}
impl Pin {
    fn parse(&self) -> Result<Checkpoint> {
        let invalid = "INVALID_CHECKPOINT";
        let chain_id = decode_lower_hex::<32>(&self.chain_id).ok_or(invalid)?;
        if self.network != format!("aevotum-n1-{}", &self.chain_id[..32]) {
            return Err("WALLET_NETWORK_MISMATCH");
        }
        let header_height = decimal(&self.header_height, invalid)?;
        if header_height < 2 || header_height > i64::MAX as u64 {
            return Err(invalid);
        }
        Ok(Checkpoint {
            chain_id,
            genesis: Digest::from_bytes(decode_lower_hex(&self.genesis).ok_or(invalid)?),
            header_height,
            app_hash: decode_lower_hex(&self.app_hash).ok_or(invalid)?,
        })
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProofFile<'a> {
    meta_proof: &'a str,
    account_proof: &'a str,
    authority_intent: Option<&'a str>,
}
pub fn decimal(s: &str, err: &'static str) -> Result<u64> {
    if s.len() > 20 {
        return Err(err);
    }
    s.parse::<u64>()
        .ok()
        .filter(|n| n.to_string() == s)
        .ok_or(err)
}
fn subject(s: &str) -> Result<SubjectId> {
    decode_lower_hex(s)
        .map(SubjectId::from_bytes)
        .ok_or("INVALID_SUBJECT")
}
fn unhex(s: &str, limit: usize) -> Result<Vec<u8>> {
    if s.len() > limit * 2 || !s.len().is_multiple_of(2) {
        return Err(INVALID);
    }
    s.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|p| {
            let nibble = |b| match b {
                b'0'..=b'9' => Ok(b - b'0'),
                b'a'..=b'f' => Ok(b - b'a' + 10),
                _ => Err(INVALID),
            };
            Ok((nibble(p[0])? << 4) | nibble(p[1])?)
        })
        .collect()
}
#[derive(Serialize)]
pub struct PublicKeyView {
    pub suite: &'static str,
    pub key_id: String,
}

#[derive(Serialize)]
pub struct MemberView {
    pub participant: String,
    pub keys: Vec<PublicKeyView>,
}
fn members(policy: &Policy) -> Vec<MemberView> {
    policy
        .participants
        .iter()
        .map(|member| MemberView {
            participant: aevotum_sdk::request::hex(&member.participant_id),
            keys: member
                .all_of
                .iter()
                .map(|k| PublicKeyView {
                    suite: k.suite.parameters().name,
                    key_id: k.key_id.to_string(),
                })
                .collect(),
        })
        .collect()
}
#[derive(Serialize)]
pub struct AccountView {
    pub subject: String,
    pub state_height: String,
    pub present: bool,
    pub balance: Option<String>,
    pub reserved_fee: Option<String>,
    pub spend_nonce: Option<String>,
    pub recovery_seq: Option<String>,
    pub auth_epoch: Option<String>,
    pub status: &'static str,
    pub payment_policy: Option<String>,
    pub recovery_commitment: Option<String>,
    pub threshold: Option<u8>,
    pub participants: Option<usize>,
    pub ready_height: Option<String>,
    pub target_digest: Option<String>,
    pub payment_members: Option<Vec<MemberView>>,
    pub recovery_members: Option<Vec<MemberView>>,
    pub recovery_threshold: Option<u8>,
}
#[derive(Serialize)]
pub struct Draft {
    pub intent_id: String,
}

#[derive(Default)]
pub struct Wallet {
    pin: Option<Checkpoint>,
    accounts: BTreeMap<SubjectId, Observation>,
    draft: Option<Payment>,
}
impl Wallet {
    pub fn stage_payment(&self, custody: &mut crate::custody::Custody) {
        custody.set_payment(self.draft.clone());
    }
    #[cfg(any(
        test,
        feature = "windows-service-probe",
        target_os = "macos",
        target_os = "windows"
    ))]
    pub(crate) fn finish_payment(&mut self) {
        self.draft = None;
    }
    pub fn clear(&mut self) {
        *self = Self::default();
    }
    pub fn load_pin(&mut self, path: &Path) -> Result<Pin> {
        self.clear();
        scoped_path(path, "json")?;
        let data = read_exchange(path, 4096).map_err(|e| e.code())?;
        let pin: Pin = serde_json::from_slice(&data).map_err(|_| "INVALID_CHECKPOINT")?;
        self.pin = Some(pin.parse()?);
        Ok(pin)
    }
    pub fn forget(&mut self, address: &str) -> Result<()> {
        self.draft = None;
        self.accounts.remove(&subject(address)?);
        self.pin.as_ref().map(|_| ()).ok_or("WALLET_PIN_REQUIRED")
    }
    pub fn verify(&mut self, address: &str, path: &Path) -> Result<AccountView> {
        self.forget(address)?;
        let id = subject(address)?;
        if self.accounts.len() >= MAX_WATCH {
            return Err("WALLET_WATCH_LIMIT");
        }
        scoped_path(path, "avproof")?;
        let data = read_exchange(path, MAX_BUNDLE).map_err(|e| e.code())?;
        let file: ProofFile = serde_json::from_slice(&data).map_err(|_| INVALID)?;
        let obs = Observation::open(
            self.pin.as_ref().ok_or("WALLET_PIN_REQUIRED")?,
            id,
            &unhex(file.meta_proof, MAX_PROOF)?,
            &unhex(file.account_proof, MAX_PROOF)?,
            file.authority_intent
                .map(|s| unhex(s, MAX_INTENT_BYTES))
                .transpose()?
                .as_deref(),
        )?;
        let a = obs.account();
        let policy = obs.authority().map(|s| &s.payment_policy);
        let recovery = obs
            .authority()
            .map(|s| &s.recovery_descriptor.recovery_policy);
        let pending = a.and_then(|a| a.pending.as_ref());
        let view = AccountView {
            subject: address.to_string(),
            state_height: obs.height().to_string(),
            present: a.is_some(),
            balance: a.map(|a| a.balance.to_string()),
            reserved_fee: a.map(|a| a.reserved_fee.to_string()),
            spend_nonce: a.map(|a| a.payment_nonce.to_string()),
            recovery_seq: a.map(|a| a.recovery_sequence.to_string()),
            auth_epoch: a.map(|a| a.epoch.to_string()),
            status: if a.is_none() {
                "absent"
            } else if pending.is_some() {
                "recovery_pending"
            } else {
                "active"
            },
            payment_policy: a.map(|a| a.payment_policy.to_string()),
            recovery_commitment: a.map(|a| a.recovery_commitment.to_string()),
            threshold: policy.map(|p| p.threshold),
            participants: policy.map(|p| p.participants.len()),
            payment_members: policy.map(members),
            recovery_members: recovery.map(members),
            recovery_threshold: recovery.map(|p| p.threshold),
            ready_height: pending.map(|p| p.ready.to_string()),
            target_digest: pending.map(|p| p.target.to_string()),
        };
        self.accounts.insert(id, obs);
        Ok(view)
    }
    pub fn prepare(
        &mut self,
        source: &str,
        recipient: &str,
        amount: &str,
        expires: &str,
    ) -> Result<Draft> {
        self.draft = None;
        let account = |s| {
            self.accounts
                .get(&subject(s)?)
                .ok_or("WALLET_ACCOUNT_REQUIRED")
        };
        let p = Payment::prepare(
            account(source)?,
            account(recipient)?,
            decimal(amount, "WALLET_AMOUNT")?,
            decimal(expires, "WALLET_EXPIRY")?,
        )?;
        let intent_id = p.id().to_string();
        self.draft = Some(p);
        Ok(Draft { intent_id })
    }
}

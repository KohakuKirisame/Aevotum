//! Native custody session. Paths come only from the platform picker; responses and checkpoints are public.
use crate::workspace::{Checkpoint, Result, scoped_path};
use aevotum_sdk::{
    agreements as app,
    core::*,
    evidence,
    policy::execution::{Command, Submission},
};
use aevotum_vault::{
    agreements as vault,
    files::{read_agreement_file, read_keyfile},
    keystore::LockedKey,
    request,
};
use serde::{Deserialize, Serialize};
use std::{io::Write, path::Path, sync::Arc};
use zeroize::Zeroizing;

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Slot {
    Payment,
    Agreement,
    Documents,
    Recovery,
    Evidence,
    Checkpoint,
    Key,
    N1Key,
    PartyResponse,
    RecoveryResponse,
}
impl Slot {
    pub fn extension(self) -> &'static str {
        match self {
            Self::Agreement => "agreq",
            Self::Documents => "agdoc",
            Self::Payment | Self::Recovery => "avreq",
            Self::Evidence => "evidence",
            Self::Checkpoint => "json",
            Self::Key | Self::N1Key => "avkey",
            Self::PartyResponse => "agsig",
            Self::RecoveryResponse => "avsig",
        }
    }
    fn limit(self) -> usize {
        match self {
            Self::Agreement => app::MAX_REQUEST_BYTES,
            Self::Documents => vault::MAX_DELIVERY_BYTES,
            Self::Payment | Self::Recovery => request::MAX_REQUEST_BYTES,
            Self::Evidence => evidence::MAX_BUNDLE_BYTES,
            Self::Checkpoint => 4096,
            Self::Key | Self::N1Key => aevotum_vault::keystore::MAX_KEYFILE_BYTES,
            Self::PartyResponse | Self::RecoveryResponse => MAX_OPERATION_BYTES,
        }
    }
}
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    PaymentSign,
    N1Payment,
    PartyOne,
    PartyTwo,
    Sponsor,
    Register,
    RecoverySign,
    Begin,
    Complete,
}
impl Action {
    pub fn output(self) -> (&'static str, &'static str) {
        match self {
            Self::PartyOne | Self::PartyTwo | Self::Sponsor => ("agsig", "agreement-member.agsig"),
            Self::Register => ("agledger", "confirmed.agledger"),
            Self::N1Payment => ("n1tx", "payment.n1tx"),
            Self::PaymentSign => ("avsig", "payment-member.avsig"),
            Self::RecoverySign => ("avsig", "recovery-member.avsig"),
            Self::Begin => ("evidence", "pending.evidence"),
            Self::Complete => ("evidence", "recovered.evidence"),
        }
    }
    fn verb(self) -> &'static str {
        match self {
            Self::PartyOne
            | Self::PartyTwo
            | Self::Sponsor
            | Self::RecoverySign
            | Self::N1Payment
            | Self::PaymentSign => "SIGN",
            Self::Register => "REGISTER",
            Self::Begin => "BEGIN",
            Self::Complete => "COMPLETE",
        }
    }
}
#[derive(Serialize)]
pub struct Preview {
    pub ticket: String,
    pub summary: String,
    pub(crate) lines: crate::review_copy::Lines,
    pub confirmation: &'static str,
}
#[derive(Serialize)]
pub struct Saved {
    pub state: &'static str,
    pub checkpoint: Option<Checkpoint>,
}
#[derive(Default)]
pub struct Custody {
    revision: u64,
    proposal: Option<Arc<Vec<u8>>>,
    private: Option<Vec<u8>>,
    recovery: Option<Vec<u8>>,
    evidence: Option<Vec<u8>>,
    checkpoint: Option<Checkpoint>,
    keys: Vec<Vec<u8>>,
    n1_keys: Vec<Vec<u8>>,
    n1_payment: Option<aevotum_vault::wallet::Payment>,
    responses: Vec<Vec<u8>>,
    response_kind: Option<&'static str>,
    ticket: Option<Ticket>,
    last: Option<Checkpoint>,
}
struct Ticket {
    action: Action,
    private: Option<vault::PrivateDocuments>,
    subject: Option<SubjectId>,
    height: u64,
    id: String,
}
pub fn save_new(path: &Path, ext: &str, data: &[u8]) -> Result<()> {
    scoped_path(path, ext)?;
    let mut t = tempfile::NamedTempFile::new_in(path.parent().ok_or("FILE_SCOPE")?)
        .map_err(|_| "EXPORT_IO")?;
    t.write_all(data)
        .and_then(|_| t.as_file().sync_all())
        .map_err(|_| "EXPORT_IO")?;
    t.persist_noclobber(path).map_err(|e| {
        if e.error.kind() == std::io::ErrorKind::AlreadyExists {
            "OUTPUT_EXISTS"
        } else {
            "EXPORT_IO"
        }
    })?;
    Ok(())
}
impl Custody {
    pub(crate) fn set_payment(&mut self, draft: Option<aevotum_vault::wallet::Payment>) {
        if self
            .ticket
            .as_ref()
            .is_some_and(|t| t.action == Action::N1Payment)
        {
            self.ticket = None;
        }
        self.n1_payment = draft;
    }
    #[cfg(any(
        test,
        feature = "windows-service-probe",
        target_os = "macos",
        target_os = "windows"
    ))]
    pub(crate) fn n1_review(&self) -> Result<String> {
        self.n1_payment
            .as_ref()
            .map(|p| p.review())
            .ok_or("WALLET_DRAFT_REQUIRED")
    }
    #[cfg(any(
        test,
        feature = "windows-service-probe",
        target_os = "macos",
        target_os = "windows"
    ))]
    pub(crate) fn n1_key_count(&self) -> usize {
        self.n1_keys.len()
    }
    pub fn revision(&self) -> u64 {
        self.revision
    }
    pub fn begin_slot(&mut self, slot: Slot) -> Result<u64> {
        self.invalidate()?;
        match slot {
            Slot::Agreement => self.proposal = None,
            Slot::Documents => self.private = None,
            Slot::Payment | Slot::Recovery => self.recovery = None,
            Slot::Evidence => self.evidence = None,
            Slot::Checkpoint => self.checkpoint = None,
            _ => {}
        }
        Ok(self.revision)
    }
    pub fn invalidate(&mut self) -> Result<()> {
        self.ticket = None;
        self.last = None;
        self.revision = self.revision.checked_add(1).ok_or("SESSION_LIMIT")?;
        Ok(())
    }
    pub fn reset(&mut self) -> Result<()> {
        self.invalidate()?;
        let revision = self.revision;
        *self = Self {
            revision,
            ..Default::default()
        };
        Ok(())
    }
    pub fn select(&mut self, slot: Slot, path: &Path) -> Result<String> {
        self.invalidate()?;
        scoped_path(path, slot.extension())?;
        let data = if matches!(slot, Slot::Key | Slot::N1Key) {
            read_keyfile(path)
        } else {
            read_agreement_file(path, slot.limit())
        }
        .map_err(|e| e.code())?;
        match slot {
            Slot::Agreement => self.proposal = Some(Arc::new(data)),
            Slot::Documents => self.private = Some(data),
            Slot::Payment | Slot::Recovery => self.recovery = Some(data),
            Slot::Evidence => self.evidence = Some(data),
            Slot::Checkpoint => {
                let cp: Checkpoint =
                    serde_json::from_slice(&data).map_err(|_| "INVALID_CHECKPOINT")?;
                cp.context()?;
                self.checkpoint = Some(cp);
            }
            Slot::Key | Slot::N1Key => {
                LockedKey::parse(&data).map_err(|e| e.code())?;
                let (keys, limit) = if matches!(slot, Slot::N1Key) {
                    (
                        &mut self.n1_keys,
                        MAX_PARTICIPANTS * MAX_KEYS_PER_PARTICIPANT,
                    )
                } else {
                    (&mut self.keys, MAX_KEYS_PER_PARTICIPANT)
                };
                if keys.len() >= limit {
                    return Err("KEY_LIMIT");
                }
                keys.push(data);
            }
            Slot::PartyResponse | Slot::RecoveryResponse => {
                if self.response_kind.is_some_and(|k| k != slot.extension())
                    || self.responses.len() >= MAX_WITNESSES
                    || self.responses.iter().map(Vec::len).sum::<usize>() + data.len()
                        > MAX_OPERATION_BYTES
                {
                    return Err("RESPONSE_LIMIT");
                }
                self.response_kind = Some(slot.extension());
                self.responses.push(data);
            }
        }
        Ok(path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("Selected file")
            .chars()
            .filter(|c| !c.is_control())
            .take(160)
            .collect())
    }
    fn cp(&self) -> Result<&Checkpoint> {
        self.checkpoint.as_ref().ok_or("CHECKPOINT_REQUIRED")
    }
    fn agreement(&self) -> Result<app::Reviewed<'_>> {
        let cp = self.cp()?;
        app::review_request(
            self.proposal.as_deref().ok_or("REQUEST_REQUIRED")?,
            app::Trust::from_text(&cp.trusted_genesis, &cp.expected_endpoint)
                .map_err(|e| e.code)?,
        )
        .map_err(|e| e.code)
    }
    fn native_request(&self, action: Action) -> Result<(request::ReviewedRequest, &[u8])> {
        let r = request::ReviewedRequest::open_with_evidence(
            self.recovery.as_deref().ok_or("REQUEST_REQUIRED")?,
            self.cp()?.context()?,
        )
        .map_err(|e| e.code())?;
        if r.0.intent().intent().purpose
            != if action == Action::PaymentSign {
                Purpose::Spend
            } else {
                Purpose::RecoveryBegin
            }
        {
            return Err("WRONG_REQUEST_PURPOSE");
        }
        Ok(r)
    }
    fn who(r: &app::Reviewed<'_>, action: Action) -> (SubjectId, app::Capacity) {
        match action {
            Action::Sponsor => (r.intent().payer.subject_id, app::Capacity::Sponsor),
            Action::PartyTwo => (
                r.intent().parties[1].authority.subject_id,
                app::Capacity::Party,
            ),
            _ => (
                r.intent().parties[0].authority.subject_id,
                app::Capacity::Party,
            ),
        }
    }
    fn files(&self) -> Vec<&[u8]> {
        self.responses.iter().map(Vec::as_slice).collect()
    }
    pub fn prepare(
        &mut self,
        action: Action,
        password: Zeroizing<String>,
        height: &str,
        subject: &str,
    ) -> Result<Preview> {
        self.invalidate()?;
        let mut private = None;
        let mut target = None;
        let mut at = 0;
        let (id, summary) = match action {
            Action::N1Payment => {
                let draft = self.n1_payment.as_ref().ok_or("WALLET_DRAFT_REQUIRED")?;
                if self.n1_keys.is_empty() {
                    return Err("KEY_REQUIRED");
                }
                (draft.id().to_string(), draft.review())
            }
            Action::PartyOne | Action::PartyTwo | Action::Sponsor => {
                let r = self.agreement()?;
                let d = vault::unseal(
                    self.private.as_deref().ok_or("DOCUMENT_REQUIRED")?,
                    password.as_bytes(),
                )
                .map_err(|e| e.code())?;
                let (id, cap) = Self::who(&r, action);
                let summary = vault::review(&r, d.opening()).map_err(|e| e.code())?;
                let (reference, _) = r.signer(id, cap).map_err(|e| e.code)?;
                let role = if cap == app::Capacity::Sponsor {
                    format!("FEE_SPONSOR · spend nonce {}", reference.sequence)
                } else {
                    let party = r
                        .intent()
                        .parties
                        .iter()
                        .find(|p| p.authority.subject_id == id)
                        .ok_or("UNKNOWN_SUBJECT")?;
                    format!(
                        "AGREEMENT_SIGN · role {} · epoch {}",
                        party.role, reference.auth_epoch
                    )
                };
                if self.keys.is_empty() {
                    return Err("KEY_REQUIRED");
                }
                private = Some(d);
                (
                    r.intent().id().map_err(|e| e.code())?.to_string(),
                    format!("{role}\n{summary}"),
                )
            }
            Action::Register => {
                let r = self.agreement()?;
                let e = r.collect(&self.files()).map_err(|e| e.code)?;
                let checked = r.history().state().apply(&e).map_err(|e| e.code)?;
                let record = checked.records().last().ok_or("INVALID_STATE")?;
                (
                    record.digest.to_string(),
                    format!(
                        "AGREEMENT_RECORD · round {}\nDocument {}\nParties {} / {}\nPayer {} · fee {}\nLocal height {} · record {}",
                        record.intent.round,
                        record.intent.commitment,
                        record.intent.parties[0].authority.subject_id,
                        record.intent.parties[1].authority.subject_id,
                        record.intent.payer.subject_id,
                        record.intent.exact_fee,
                        record.height,
                        record.digest
                    ),
                )
            }
            Action::PaymentSign | Action::RecoverySign | Action::Begin => {
                let (r, _) = self.native_request(action)?;
                if action == Action::Begin {
                    r.assemble(&self.files()).map_err(|e| e.code())?;
                } else if self.keys.is_empty() {
                    return Err("KEY_REQUIRED");
                }
                (r.id().to_string(), r.review())
            }
            Action::Complete => {
                at = height.parse::<u64>().map_err(|_| "INVALID_HEIGHT")?;
                if at.to_string() != height {
                    return Err("INVALID_HEIGHT");
                }
                let bytes = self.evidence.as_deref().ok_or("EVIDENCE_REQUIRED")?;
                let ctx = self.cp()?.context()?;
                let h = evidence::verify(bytes, ctx).map_err(|e| e.code)?;
                let id = if subject.is_empty() {
                    let mut pending = h.state().accounts().filter(|(_, a)| a.pending.is_some());
                    let (id, _) = pending.next().ok_or("NO_PENDING_RECOVERY")?;
                    if pending.next().is_some() {
                        return Err("CHOOSE_SUBJECT");
                    }
                    id
                } else {
                    SubjectId::from_bytes(decode_lower_hex(subject).ok_or("INVALID_SUBJECT")?)
                };
                let a = h.state().account(id).ok_or("UNKNOWN_SUBJECT")?;
                let pending = a.pending.as_ref().ok_or("NO_PENDING_RECOVERY")?;
                if at < pending.ready_height || at < h.state().height() {
                    return Err("RECOVERY_TOO_EARLY");
                }
                target = Some(id);
                (
                    pending.target_digest.to_string(),
                    format!(
                        "RECOVERY_COMPLETE\nSubject {id}\nFrozen target {}\nOld epoch {} · ready height {}\nLocal inclusion height {at} · reserved fee {}",
                        pending.target_digest,
                        pending.old_auth_epoch,
                        pending.ready_height,
                        pending.completion_fee
                    ),
                )
            }
        };
        let token = format!("{}-{}-{id}", self.revision, action.verb());
        self.ticket = Some(Ticket {
            action,
            private,
            subject: target,
            height: at,
            id: token.clone(),
        });
        Ok(Preview {
            ticket: token,
            lines: crate::review_copy::lines(&summary),
            summary,
            confirmation: action.verb(),
        })
    }
    pub fn authorized_output(&self, ticket: &str, answer: &str) -> Result<Action> {
        let r = self.ticket.as_ref().ok_or("REVIEW_REQUIRED")?;
        if r.id != ticket {
            return Err("STALE_REQUEST");
        }
        if r.action.verb() != answer {
            return Err("CONFIRMATION");
        }
        Ok(r.action)
    }
    pub fn execute(
        &mut self,
        ticket: &str,
        answer: &str,
        passwords: Vec<Zeroizing<String>>,
        path: &Path,
    ) -> Result<Saved> {
        let action = self.authorized_output(ticket, answer)?;
        let r = self.ticket.take().ok_or("REVIEW_REQUIRED")?;
        scoped_path(path, action.output().0)?;
        let mut keys = Vec::new();
        if matches!(
            action,
            Action::PartyOne
                | Action::PartyTwo
                | Action::Sponsor
                | Action::RecoverySign
                | Action::PaymentSign
        ) {
            if self.keys.len() != passwords.len() || self.keys.len() > MAX_KEYS_PER_PARTICIPANT {
                return Err("KEY_COUNT");
            }
            for (file, pw) in self.keys.iter().zip(&passwords) {
                keys.push(
                    LockedKey::parse(file)
                        .and_then(|k| k.unlock(pw.as_bytes()))
                        .map_err(|e| e.code())?,
                );
            }
        } else if action == Action::N1Payment {
            if passwords.len() != self.n1_keys.len() {
                return Err("KEY_COUNT");
            }
            for (file, pw) in self.n1_keys.iter().zip(&passwords) {
                keys.push(
                    LockedKey::parse(file)
                        .and_then(|k| k.unlock(pw.as_bytes()))
                        .map_err(|e| e.code())?,
                );
            }
        } else if !passwords.is_empty() {
            return Err("KEY_COUNT");
        }
        let (bytes, cp, state) = match action {
            Action::N1Payment => {
                let p = self.n1_payment.take().ok_or("WALLET_DRAFT_REQUIRED")?;
                (p.sign(p.id(), &keys)?, None, "transaction_exported")
            }
            Action::PartyOne | Action::PartyTwo | Action::Sponsor => {
                let req = self.agreement()?;
                let (id, cap) = Self::who(&req, action);
                let confirm = vault::approval(&req, id, cap).map_err(|e| e.code())?;
                (
                    vault::sign(
                        &req,
                        r.private.ok_or("DOCUMENT_REQUIRED")?.opening(),
                        id,
                        cap,
                        &confirm,
                        &keys,
                    )
                    .map_err(|e| e.code())?,
                    None,
                    "signature",
                )
            }
            Action::Register => {
                let req = self.agreement()?;
                let event = req.collect(&self.files()).map_err(|e| e.code)?;
                let (data, t) = req.history().append(&event).map_err(|e| e.code)?;
                (
                    data,
                    Some(Checkpoint {
                        trusted_genesis: t.genesis.to_string(),
                        expected_endpoint: t.endpoint.to_string(),
                    }),
                    "agreement_confirmed",
                )
            }
            Action::PaymentSign | Action::RecoverySign => {
                let (req, _) = self.native_request(action)?;
                (
                    req.confirm(&req.approval_text())
                        .and_then(|c| c.sign(&keys))
                        .map_err(|e| e.code())?,
                    None,
                    "signature",
                )
            }
            Action::Begin | Action::Complete => {
                let ctx = self.cp()?.context()?;
                let export = if action == Action::Begin {
                    let (req, base) = self.native_request(action)?;
                    let w = req.assemble(&self.files()).map_err(|e| e.code())?;
                    app::extend_recovery(
                        base,
                        ctx,
                        &[Command::Submit(Submission::capture(
                            req.intent().as_bytes(),
                            &w,
                        ))],
                    )
                } else {
                    app::complete_recovery(
                        self.evidence.as_deref().ok_or("EVIDENCE_REQUIRED")?,
                        ctx,
                        r.subject.ok_or("INVALID_SUBJECT")?,
                        r.height,
                    )
                }
                .map_err(|e| e.code)?;
                (
                    export.bytes().to_vec(),
                    Some(Checkpoint {
                        trusted_genesis: ctx.trusted_genesis.to_string(),
                        expected_endpoint: export.endpoint().to_string(),
                    }),
                    if action == Action::Begin {
                        "recovery_pending"
                    } else {
                        "recovery_complete"
                    },
                )
            }
        };
        save_new(path, action.output().0, &bytes)?;
        self.last = cp.clone();
        Ok(Saved {
            state,
            checkpoint: cp,
        })
    }
    pub fn save_checkpoint(&self, path: &Path) -> Result<()> {
        let cp = self.last.as_ref().ok_or("NO_CHECKPOINT")?;
        save_new(
            path,
            "json",
            &serde_json::to_vec_pretty(cp).map_err(|_| "EXPORT_IO")?,
        )
    }
}

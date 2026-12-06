//! A bounded projection of checked execution steps. No witness or raw submission is retained.
use super::*;
use crate::execution::Command;
use crate::{AuthorityStatus, LedgerState};

#[derive(Clone, Debug)]
pub struct HistoryEvent {
    pub index: u64,
    pub height: u64,
    action: &'static str,
    pub subject: Option<SubjectId>,
    pub intent_id: Option<IntentId>,
    pub epoch_before: Option<u64>,
    pub epoch_after: Option<u64>,
    pub authority_after: Option<AuthorityStatus>,
    rejection: Option<(&'static str, &'static str)>,
    pub receipt_digest: Digest,
}

impl HistoryEvent {
    pub fn action(&self) -> &'static str {
        self.action
    }
    pub fn rejection(&self) -> Option<(&'static str, &'static str)> {
        self.rejection
    }
    pub(super) fn project(before: &LedgerState, receipt: &Receipt, after: &LedgerState) -> Self {
        // A rejected canonical proposal can identify its subject, but its claimed epoch
        // is never the observed epoch. Read both generations from the reducer's states.
        let (action, subject, intent_id) = match &receipt.command {
            Command::AdvanceHeight(_) => ("height", None, None),
            Command::Submit(s) => {
                let intent = (!s.oversized())
                    .then(|| decode_intent(s.intent()).ok())
                    .flatten();
                match intent {
                    None => ("submission", None, None),
                    Some(i) => {
                        let (action, subject) = match &i.intent().payload {
                            Payload::Create(v) => ("create", v.subject_id),
                            Payload::Spend(v) => ("spend", v.from_subject),
                            Payload::RecoveryBegin(v) => ("recovery_begin", v.subject_id),
                            Payload::RecoveryComplete(v) => ("recovery_complete", v.subject_id),
                        };
                        (action, Some(subject), Some(i.id()))
                    }
                }
            }
        };
        let previous = subject.and_then(|id| before.account(id));
        let current = subject.and_then(|id| after.account(id));
        let rejection = match receipt.outcome {
            Outcome::Accepted { .. } => None,
            Outcome::Rejected(e) => Some((e.stage(), e.code())),
            Outcome::BudgetExceeded => Some(("admission", "HEIGHT_BUDGET_EXCEEDED")),
        };
        Self {
            index: receipt.index,
            height: after.height(),
            action,
            subject,
            intent_id,
            epoch_before: previous.map(|a| a.authority.auth_epoch),
            epoch_after: current.map(|a| a.authority.auth_epoch),
            authority_after: current.map(|a| a.authority.status),
            rejection,
            receipt_digest: receipt.digest,
        }
    }

    /// JSON for offline consumers. Dynamic values are typed digests or decimal integers;
    /// string labels originate exclusively in the closed enums of the reducer.
    pub fn to_json(&self) -> String {
        fn value(v: Option<impl std::fmt::Display>) -> String {
            v.map_or_else(|| "null".into(), |v| format!(r#""{v}""#))
        }
        let status = self.authority_after.map(|s| match s {
            AuthorityStatus::Active => "active",
            AuthorityStatus::RecoveryPending => "frozen",
        });
        let (outcome, stage, code) = match self.rejection {
            Some((stage, code)) => ("rejected", Some(stage), code),
            None => ("accepted", None, "OK"),
        };
        format!(
            concat!(
                r#"{{"index":"{}","height":"{}","action":"{}","subject":{},"intent_id":{},"#,
                r#""epoch_before":{},"epoch_after":{},"authority_after":{},"outcome":"{}","stage":{},"code":"{}","receipt_digest":"{}"}}"#
            ),
            self.index,
            self.height,
            self.action,
            value(self.subject),
            value(self.intent_id),
            value(self.epoch_before),
            value(self.epoch_after),
            value(status),
            outcome,
            value(stage),
            code,
            self.receipt_digest
        )
    }
}

use aevotum_sdk::evidence::{
    MAX_BUNDLE_BYTES, ReportInput, VerificationContext, VerificationReport,
};
use aevotum_vault::{
    files::read_exchange,
    request::{MAX_REQUEST_BYTES, ReviewedRequest},
};
use serde::{Deserialize, Serialize};
use std::{io::Write, path::Path, sync::Arc};

pub type Result<T> = std::result::Result<T, &'static str>;
pub const MAX_CHECKPOINT_BYTES: usize = 4096;

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Evidence,
    Request,
}

impl Kind {
    pub fn extension(self) -> &'static str {
        match self {
            Self::Evidence => "evidence",
            Self::Request => "avreq",
        }
    }
    fn limit(self) -> usize {
        match self {
            Self::Evidence => MAX_BUNDLE_BYTES,
            Self::Request => MAX_REQUEST_BYTES,
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Checkpoint {
    pub trusted_genesis: String,
    pub expected_endpoint: String,
}

impl Checkpoint {
    pub fn load(path: &Path) -> Result<Self> {
        scoped_path(path, "json")?;
        let bytes = read_exchange(path, MAX_CHECKPOINT_BYTES).map_err(|e| e.code())?;
        let values: Self = serde_json::from_slice(&bytes).map_err(|_| "INVALID_CHECKPOINT")?;
        values.context()?;
        Ok(values)
    }
    fn context(&self) -> Result<VerificationContext> {
        VerificationContext::from_text(&self.trusted_genesis, &self.expected_endpoint)
            .map_err(|_| "INVALID_CHECKPOINT")
    }
}

fn scoped_path(path: &Path, extension: &str) -> Result<()> {
    use std::path::Component;
    if !path.is_absolute()
        || path.components().any(|c| matches!(c, Component::ParentDir))
        || !path
            .extension()
            .is_some_and(|s| s.eq_ignore_ascii_case(extension))
    {
        return Err("FILE_SCOPE");
    }
    #[cfg(windows)]
    {
        use std::path::Prefix;
        // A local drive selection has one drive prefix. Exclude network/device namespaces and streams.
        let mut parts = path.components();
        if !matches!(parts.next(), Some(Component::Prefix(p)) if matches!(p.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_)))
            || parts.any(|p| p.as_os_str().to_string_lossy().contains(':'))
        {
            return Err("FILE_SCOPE");
        }
    }
    Ok(())
}

#[derive(Serialize)]
pub struct Selection {
    pub id: String,
    pub name: String,
    pub bytes: String,
    pub kind: Kind,
}

#[derive(Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Review {
    Evidence {
        request_id: String,
        report: String,
    },
    Request {
        request_id: String,
        #[serde(flatten)]
        details: Box<RequestDetails>,
    },
}

#[derive(Serialize)]
pub struct RequestDetails {
    exchange_id: String,
    intent_id: String,
    review: String,
    subject: String,
    purpose: &'static str,
    epoch: String,
    sequence: String,
    fee: String,
}

#[derive(Default)]
pub struct Workspace {
    revision: u64,
    selected: Option<(u64, Kind, Arc<Vec<u8>>)>,
    report: Option<(u64, String)>,
}
pub struct Job {
    revision: u64,
    kind: Kind,
    bytes: Arc<Vec<u8>>,
}

impl Workspace {
    pub fn invalidate(&mut self) -> Result<u64> {
        self.report = None;
        self.revision = self.revision.checked_add(1).ok_or("RESOURCE_LIMIT")?;
        Ok(self.revision)
    }
    pub fn begin_selection(&mut self) -> Result<u64> {
        self.selected = None;
        self.invalidate()
    }
    pub fn read_selection(kind: Kind, path: &Path) -> Result<Vec<u8>> {
        scoped_path(path, kind.extension())?;
        read_exchange(path, kind.limit()).map_err(|e| e.code())
    }
    pub fn select(
        &mut self,
        ticket: u64,
        kind: Kind,
        path: &Path,
        bytes: Vec<u8>,
    ) -> Result<Selection> {
        self.current(ticket)?;
        let name = path
            .file_name()
            .and_then(|v| v.to_str())
            .ok_or("FILE_SCOPE")?
            .to_owned();
        let size = bytes.len().to_string();
        self.selected = Some((ticket, kind, Arc::new(bytes)));
        Ok(Selection {
            id: ticket.to_string(),
            name,
            bytes: size,
            kind,
        })
    }
    fn current(&self, ticket: u64) -> Result<()> {
        if ticket != self.revision {
            return Err("STALE_REQUEST");
        }
        Ok(())
    }
    pub fn begin_review(&mut self, id: &str) -> Result<Job> {
        let (ticket, kind, bytes) = self.selected.as_ref().ok_or("NO_SELECTION")?;
        if ticket.to_string() != id {
            return Err("STALE_REQUEST");
        }
        let (kind, bytes) = (*kind, Arc::clone(bytes));
        Ok(Job {
            revision: self.invalidate()?,
            kind,
            bytes,
        })
    }
    pub fn finish(&mut self, job: &Job, review: Review) -> Result<Review> {
        self.current(job.revision)?;
        if let Review::Evidence { report, .. } = &review {
            self.report = Some((job.revision, report.clone()));
        }
        Ok(review)
    }
    pub fn report(&self, id: &str) -> Result<&str> {
        let (ticket, json) = self.report.as_ref().ok_or("NO_REPORT")?;
        if ticket.to_string() != id {
            return Err("STALE_REQUEST");
        }
        Ok(json)
    }
    pub fn save(&self, id: &str, path: &Path) -> Result<()> {
        let report = self.report(id)?;
        scoped_path(path, "json")?;
        let mut temp = tempfile::NamedTempFile::new_in(path.parent().ok_or("FILE_SCOPE")?)
            .map_err(|_| "EXPORT_IO")?;
        temp.write_all(report.as_bytes())
            .and_then(|_| temp.write_all(b"\n"))
            .and_then(|_| temp.as_file().sync_all())
            .map_err(|_| "EXPORT_IO")?;
        temp.persist_noclobber(path).map_err(|e| {
            if e.error.kind() == std::io::ErrorKind::AlreadyExists {
                "FILE_EXISTS"
            } else {
                "EXPORT_IO"
            }
        })?;
        Ok(())
    }
}

impl Job {
    pub fn run(&self, trust: &Checkpoint) -> Result<Review> {
        if trust.trusted_genesis.len() > 96 || trust.expected_endpoint.len() > 138 {
            return Err("RESOURCE_LIMIT");
        }
        let request_id = self.revision.to_string();
        match self.kind {
            Kind::Evidence => {
                let report = VerificationReport::from_input(
                    ReportInput::Bytes(&self.bytes),
                    &trust.trusted_genesis,
                    &trust.expected_endpoint,
                );
                Ok(Review::Evidence {
                    request_id,
                    report: report.to_json(),
                })
            }
            Kind::Request => {
                let request =
                    ReviewedRequest::open(&self.bytes, trust.context()?).map_err(|e| e.code())?;
                let intent = request.intent().intent();
                let reference = intent.authorization_refs.first().ok_or("INTENT_REJECTED")?;
                let purpose = match intent.purpose {
                    aevotum_sdk::core::Purpose::Spend => "spend",
                    aevotum_sdk::core::Purpose::RecoveryBegin => "recovery",
                    _ => return Err("UNSUPPORTED_PROFILE"),
                };
                Ok(Review::Request {
                    request_id,
                    details: Box::new(RequestDetails {
                        subject: reference.subject_id.to_string(),
                        purpose,
                        epoch: reference.auth_epoch.to_string(),
                        sequence: reference.sequence.to_string(),
                        fee: intent.exact_fee.to_string(),
                        exchange_id: request.id().to_string(),
                        intent_id: request.intent().id().to_string(),
                        review: request.review(),
                    }),
                })
            }
        }
    }
}

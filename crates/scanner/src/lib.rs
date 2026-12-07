//! Read-only, bounded local observations. Findings never authorize state changes.
//! SDK dependency direction is Scanner -> SDK; the offline SDK excludes Scanner.
use aevotum_sdk::{core, evidence};
use serde_json::{Value, json};
use sha3::{Digest as HashDigest, Sha3_384};
use std::{collections::BTreeMap, fmt};
pub mod cbom;
pub mod cbom_cli;
mod decode;
mod model;
mod report;
pub mod repository;
mod rules;
pub use report::InventoryDiff;

pub const MAX_MANIFEST_BYTES: usize = 256 * 1024;
pub const MAX_INVENTORY_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_SUBJECTS: usize = 64;
pub const RULESET: &str = "aevotum-scanner-rules-v1";

/// Errors contain static codes and safe schema paths or numeric positions only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Error {
    code: &'static str,
    location: String,
}
impl Error {
    pub fn new(code: &'static str, location: impl Into<String>) -> Self {
        Self {
            code,
            location: location.into(),
        }
    }
    pub fn code(&self) -> &'static str {
        self.code
    }
    pub fn to_json(&self) -> String {
        json!({"outcome":"rejected","code":self.code,"location":self.location}).to_string()
    }
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_json())
    }
}
impl std::error::Error for Error {}

pub(crate) fn canonical(value: &Value) -> Vec<u8> {
    fn ordered(value: &mut Value) {
        match value {
            Value::Object(o) => {
                o.sort_keys();
                for v in o.values_mut() {
                    ordered(v);
                }
            }
            Value::Array(a) => {
                for v in a {
                    ordered(v);
                }
            }
            _ => {}
        }
    }
    let mut value = value.clone();
    ordered(&mut value);
    value.to_string().into_bytes()
}
pub(crate) fn hash(tag: &str, bytes: &[u8]) -> String {
    let mut h = Sha3_384::new();
    h.update(tag.as_bytes());
    h.update([0]);
    h.update(bytes);
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}
pub(crate) fn hash_json(tag: &str, value: &Value) -> String {
    hash(tag, &canonical(value))
}
fn manifest(bytes: &[u8]) -> Result<model::Manifest, Error> {
    let value = decode::parse(
        bytes,
        decode::Limits {
            bytes: MAX_MANIFEST_BYTES,
            nodes: 16384,
            entries: 256,
        },
    )?;
    model::parse(&value)
}

/// Only scan functions create an inventory. It is an observation, not an
/// authorization capability or a substitute for the original evidence bundle.
#[derive(Clone, Debug)]
pub struct Inventory {
    value: Value,
}
impl Inventory {
    pub fn to_json(&self) -> String {
        String::from_utf8(canonical(&self.value)).expect("JSON is UTF-8") + "\n"
    }
    pub fn digest(&self) -> &str {
        self.value["inventory_digest"]
            .as_str()
            .expect("constructed digest")
    }
    pub fn report_markdown(&self) -> String {
        report::markdown(&self.value)
    }
}
pub(crate) fn assemble(m: &model::Manifest, source: Value) -> Result<Inventory, Error> {
    let policy_source = source["kind"]
        .as_str()
        .ok_or_else(|| Error::new("SOURCE", "/source"))?;
    let findings = rules::evaluate(m, policy_source);
    let counts = |label: &str| {
        findings
            .iter()
            .filter(|f| f["observation"] == label)
            .count()
    };
    let mut value = json!({"schema":"aevotum-inventory-v1","ruleset":RULESET,"source":source,"observed_height":m.height.to_string(),"capabilities":m.capabilities.value(),"subjects":m.subjects.iter().map(|s|s.value()).collect::<Vec<_>>(),"summary":{"subjects":m.subjects.len(),"observed":counts("observed"),"not_observed_in_scope":counts("not_observed_in_scope"),"unknown":counts("unknown")},"findings":findings,"coverage":{"policy_scope":"installed_or_declared_policy_definitions","custody_fields":["device","backup","seed_group"],"capabilities":"declared_target_environment","latest_state":"not_established","confirmation_model":if policy_source=="verified_local_replay"{"local_replay"}else{"declaration_only"},"authorization":"not_evaluated_by_scanner","custody_independence":"declarations_only"}});
    value["inventory_digest"] = hash_json("AEVOTUM/INVENTORY/v1", &value).into();
    if canonical(&value).len() + 1 > MAX_INVENTORY_BYTES {
        return Err(Error::new("OUTPUT_LIMIT", "/"));
    }
    Ok(Inventory { value })
}
/// Check the declaration boundary before adapters open an evidence bundle.
pub fn validate_manifest(bytes: &[u8]) -> Result<(), Error> {
    manifest(bytes).map(|_| ())
}
pub fn scan_manifest(bytes: &[u8]) -> Result<Inventory, Error> {
    let model = manifest(bytes)?;
    let source = json!({"kind":"declared_manifest","source_id":model.source_id,"manifest_digest":hash("AEVOTUM/SCAN_INPUT/v1",bytes),"evidence":null});
    assemble(&model, source)
}
pub fn scan_evidence(
    manifest_bytes: &[u8],
    bundle: &[u8],
    context: evidence::VerificationContext,
) -> Result<Inventory, Error> {
    // Reject secrets and oversized declarations BEFORE any cryptographic work.
    let mut model = manifest(manifest_bytes)?;
    if model
        .subjects
        .iter()
        .any(|s| s.payment != model::Policy::Unknown || s.recovery != model::Policy::Unknown)
    {
        return Err(Error::new("POLICY_OVERRIDE", "/subjects"));
    }
    let verified = evidence::verify(bundle, context)
        .map_err(|_| Error::new("EVIDENCE_REJECTED", "/evidence"))?;
    if model.height != verified.report().terminal().height {
        return Err(Error::new(
            "OBSERVATION_HEIGHT_MISMATCH",
            "/observed_height",
        ));
    }
    let mut metadata = model
        .subjects
        .into_iter()
        .map(|s| (s.id.clone(), s))
        .collect::<BTreeMap<_, _>>();
    let mut subjects = Vec::new();
    for (id, account) in verified.state().accounts() {
        let id = id.to_string();
        let custody = metadata.remove(&id).map_or_else(Vec::new, |s| s.custody);
        let subject = model::Subject {
            id,
            payment: model::Policy::from_verified(&account.authority.payment_policy),
            recovery: model::Policy::from_verified(
                &account.authority.recovery_descriptor.recovery_policy,
            ),
            custody,
        };
        subject.validate_custody("/subjects")?;
        subjects.push(subject);
    }
    if !metadata.is_empty() {
        return Err(Error::new("UNKNOWN_SUBJECT", "/subjects"));
    }
    model.subjects = subjects;
    model.subjects.sort_by(|a, b| a.id.cmp(&b.id));
    let source = json!({"kind":"verified_local_replay","source_id":model.source_id,"manifest_digest":hash("AEVOTUM/SCAN_INPUT/v1",manifest_bytes),"evidence":{"bundle_digest":hash("AEVOTUM/SCAN_INPUT/v1",bundle),"trusted_genesis":context.trusted_genesis.to_string(),"expected_endpoint":context.expected_endpoint.to_string()}});
    assemble(&model, source)
}
// Keep the public signature anchored to SDK's core type as well as its verifier.
pub fn parse_genesis(text: &str) -> Result<core::Digest, Error> {
    let value = Value::String(text.into());
    model::digest(&value, "/trusted_genesis")?;
    let mut bytes = [0; 48];
    for (i, b) in bytes.iter_mut().enumerate() {
        *b = u8::from_str_radix(&text[i * 2..i * 2 + 2], 16)
            .map_err(|_| Error::new("DIGEST", "/trusted_genesis"))?;
    }
    Ok(core::Digest::from_bytes(bytes))
}
pub fn diff(old: &[u8], new: &[u8]) -> Result<InventoryDiff, Error> {
    report::diff(old, new)
}

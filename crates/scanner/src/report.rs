use crate::{
    Error, Inventory, MAX_INVENTORY_BYTES, RULESET, assemble, canonical, decode, hash_json, model,
};
use aevotum_sdk::evidence::ExpectedEndpoint;
use serde_json::{Value, json};
use std::collections::BTreeMap;

pub(crate) fn imported(bytes: &[u8]) -> Result<Inventory, Error> {
    let value = decode::parse(
        bytes,
        decode::Limits {
            bytes: MAX_INVENTORY_BYTES,
            nodes: 131072,
            entries: 4096,
        },
    )?;
    let o = model::object(
        &value,
        "",
        &[
            "schema",
            "ruleset",
            "source",
            "observed_height",
            "capabilities",
            "subjects",
            "findings",
            "summary",
            "coverage",
            "inventory_digest",
        ],
    )?;
    if model::field(o, "schema", "")? != "aevotum-inventory-v1"
        || model::field(o, "ruleset", "")? != RULESET
    {
        return Err(Error::new("UNSUPPORTED_REPORT", "/"));
    }
    let source = model::field(o, "source", "")?;
    let s = model::object(
        source,
        "/source",
        &["kind", "source_id", "manifest_digest", "evidence"],
    )?;
    let source_id = model::label(
        model::field(s, "source_id", "/source")?,
        "/source/source_id",
        64,
    )?;
    model::digest(
        model::field(s, "manifest_digest", "/source")?,
        "/source/manifest_digest",
    )?;
    let kind = model::string(model::field(s, "kind", "/source")?, "/source/kind")?;
    match kind {
        "declared_manifest" => {
            if !model::field(s, "evidence", "/source")?.is_null() {
                return Err(Error::new("SOURCE", "/source/evidence"));
            }
        }
        "verified_local_replay" => {
            let e = model::object(
                model::field(s, "evidence", "/source")?,
                "/source/evidence",
                &["bundle_digest", "trusted_genesis", "expected_endpoint"],
            )?;
            for k in ["bundle_digest", "trusted_genesis"] {
                model::digest(model::field(e, k, "/source/evidence")?, "/source/evidence")?;
            }
            let endpoint = model::string(
                model::field(e, "expected_endpoint", "/source/evidence")?,
                "/source/evidence",
            )?
            .parse::<ExpectedEndpoint>()
            .map_err(|_| Error::new("SOURCE", "/source/evidence"))?;
            if endpoint.height
                != model::height(model::field(o, "observed_height", "")?, "/observed_height")?
            {
                return Err(Error::new("SOURCE", "/source/evidence"));
            }
        }
        _ => return Err(Error::new("SOURCE", "/source/kind")),
    }
    let m = model::parse(
        &json!({"schema":"aevotum-scan-manifest-v1","source_id":source_id,"observed_height":model::field(o,"observed_height","")?,"capabilities":model::field(o,"capabilities","")?,"subjects":model::field(o,"subjects","")?}),
    )?;
    let rebuilt = assemble(&m, source.clone())?;
    model::digest(
        model::field(o, "inventory_digest", "")?,
        "/inventory_digest",
    )?;
    if rebuilt.value != value {
        return Err(Error::new("REPORT_MISMATCH", "/"));
    }
    Ok(rebuilt)
}
#[derive(Clone, Debug)]
pub struct InventoryDiff {
    value: Value,
}
impl InventoryDiff {
    pub fn to_json(&self) -> String {
        String::from_utf8(canonical(&self.value)).expect("JSON is UTF-8") + "\n"
    }
    pub fn digest(&self) -> &str {
        self.value["diff_digest"]
            .as_str()
            .expect("constructed digest")
    }
    pub fn report_markdown(&self) -> String {
        let mut text = format!(
            "# Inventory comparison\n\nSources are claims in the supplied reports; original evidence was not reverified.\n\nBefore height: {}. After height: {}. Context changed: {}.\n\n",
            self.value["before"]["observed_height"].as_str().unwrap(),
            self.value["after"]["observed_height"].as_str().unwrap(),
            self.value["context_changed"]
        );
        for (kind, title) in [
            ("added", "Added to scope"),
            ("removed", "Removed from scope"),
            ("changed", "Changed findings"),
        ] {
            text.push_str(&format!("## {title}\n\n"));
            for item in self.value[kind].as_array().unwrap() {
                let f = if kind == "changed" {
                    &item["after"]
                } else {
                    item
                };
                text.push_str(&format!(
                    "- {} / {} / {}: {}\n",
                    f["subject_id"].as_str().unwrap(),
                    f["rule_id"].as_str().unwrap(),
                    f["purpose"].as_str().unwrap(),
                    f["observation"].as_str().unwrap()
                ));
            }
            text.push('\n');
        }
        text.push_str("Removal from scope is not a remediation claim.\n");
        text
    }
}
pub(crate) fn diff(old: &[u8], new: &[u8]) -> Result<InventoryDiff, Error> {
    let old = imported(old)?;
    let new = imported(new)?;
    let indexed = |v: &Value| {
        v["findings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| (f["finding_id"].as_str().unwrap().to_string(), f.clone()))
            .collect::<BTreeMap<_, _>>()
    };
    let a = indexed(&old.value);
    let b = indexed(&new.value);
    let mut added = Vec::new();
    let mut removed = Vec::new();
    let mut changed = Vec::new();
    for (id, f) in &b {
        match a.get(id) {
            None => added.push(f.clone()),
            Some(before) if before != f => {
                changed.push(json!({"finding_id":id,"before":before,"after":f}))
            }
            _ => {}
        }
    }
    for (id, f) in &a {
        if !b.contains_key(id) {
            removed.push(f.clone());
        }
    }
    let context = |i: &Inventory| json!({"inventory_digest":i.digest(),"observed_height":i.value["observed_height"],"source":i.value["source"]});
    let mut value = json!({"schema":"aevotum-inventory-diff-v1","ruleset":RULESET,"source_validation":"source_claims_not_reverified","before":context(&old),"after":context(&new),"context_changed":old.value["source"]!=new.value["source"]||old.value["observed_height"]!=new.value["observed_height"],"added":added,"removed":removed,"changed":changed});
    value["diff_digest"] = hash_json("AEVOTUM/INVENTORY_DIFF/v1", &value).into();
    Ok(InventoryDiff { value })
}
pub(crate) fn markdown(value: &Value) -> String {
    let mut text = format!(
        "# Local security inventory\n\nObserved height: {}. Policy source: {}. Latest state: not established.\n\nCustody and target capabilities are declarations. Rules assess policy definitions; this report does not authorize an operation.\n\n| Subject | Rule | Purpose | Observation | Reason |\n|---|---|---|---|---|\n",
        value["observed_height"].as_str().unwrap(),
        value["source"]["kind"].as_str().unwrap()
    );
    for f in value["findings"].as_array().unwrap() {
        text.push_str(&format!(
            "| {} | {} | {} | {} | {} |\n",
            f["subject_id"].as_str().unwrap(),
            f["rule_id"].as_str().unwrap(),
            f["purpose"].as_str().unwrap(),
            f["observation"].as_str().unwrap(),
            f["reason_code"].as_str().unwrap()
        ));
    }
    text.push_str("\n## Actions\n\n");
    for f in value["findings"].as_array().unwrap() {
        text.push_str(&format!(
            "- {} / {} / {}: {}\n",
            f["subject_id"].as_str().unwrap(),
            f["rule_id"].as_str().unwrap(),
            f["purpose"].as_str().unwrap(),
            f["recommended_action"].as_str().unwrap()
        ));
    }
    text
}

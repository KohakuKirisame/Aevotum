use crate::{
    hash_json,
    model::{Capabilities, Manifest, Policy, Subject},
};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
const OBSERVED: &str = "observed";
const ABSENT: &str = "not_observed_in_scope";
const UNKNOWN: &str = "unknown";
fn family(suite: u16) -> Option<&'static str> {
    match suite {
        1 => Some("lattice"),
        2 => Some("hash_based"),
        _ => None,
    }
}
fn single(policy: &Policy) -> (&'static str, &'static str, Value) {
    let (threshold, members) = match policy {
        Policy::Unknown => return (UNKNOWN, "POLICY_UNKNOWN", json!({})),
        Policy::Absent => return (ABSENT, "NO_POLICY_IN_SCOPE", json!({})),
        Policy::Known { threshold, members } => (*threshold, members),
    };
    let mut witnesses = Vec::new();
    let mut possible = false;
    for f in ["hash_based", "lattice"] {
        let count = members
            .iter()
            .filter(|m| m.keys.iter().all(|k| family(k.suite) == Some(f)))
            .count();
        if count >= threshold {
            witnesses.push(f);
        }
        if members
            .iter()
            .filter(|m| {
                m.keys
                    .iter()
                    .all(|k| family(k.suite).is_none_or(|v| v == f))
            })
            .count()
            >= threshold
        {
            possible = true;
        }
    }
    if !witnesses.is_empty() {
        return (
            OBSERVED,
            "SINGLE_FAMILY_AUTHORIZING_SUBSET",
            json!({"families":witnesses}),
        );
    }
    if possible
        || members
            .iter()
            .filter(|m| m.keys.iter().all(|k| family(k.suite).is_none()))
            .count()
            >= threshold
    {
        return (UNKNOWN, "ALGORITHM_FAMILY_UNKNOWN", json!({}));
    }
    (ABSENT, "NO_SINGLE_FAMILY_SUBSET", json!({}))
}
fn unavailable(policy: &Policy, cap: &Capabilities) -> (&'static str, &'static str, Value) {
    if *policy == Policy::Absent {
        return (ABSENT, "NO_POLICY_IN_SCOPE", json!({}));
    }
    if *policy == Policy::Unknown {
        return (UNKNOWN, "POLICY_UNKNOWN", json!({}));
    }
    let Some(suites) = &cap.suites else {
        return (UNKNOWN, "CAPABILITIES_UNKNOWN", json!({}));
    };
    let missing = policy
        .keys()
        .iter()
        .filter(|k| !suites.contains(&k.suite))
        .map(|k| k.suite)
        .collect::<BTreeSet<_>>();
    if missing.is_empty() {
        (
            ABSENT,
            "DECLARED_CAPABILITIES_COVER_REQUIREMENTS",
            json!({}),
        )
    } else {
        (
            OBSERVED,
            "DECLARED_SUITE_UNAVAILABLE",
            json!({"suites":missing}),
        )
    }
}
fn colocated(subject: &Subject) -> (&'static str, &'static str, Value) {
    if subject.payment == Policy::Absent || subject.recovery == Policy::Absent {
        return (ABSENT, "NO_CROSS_ROLE_PAIR", json!({}));
    }
    if subject.payment == Policy::Unknown || subject.recovery == Policy::Unknown {
        return (UNKNOWN, "POLICY_UNKNOWN", json!({}));
    }
    let pay = subject
        .payment
        .keys()
        .iter()
        .map(|k| k.id.as_str())
        .collect::<BTreeSet<_>>();
    let rec = subject
        .recovery
        .keys()
        .iter()
        .map(|k| k.id.as_str())
        .collect::<BTreeSet<_>>();
    let mut shared = Vec::new();
    for (i, kind) in ["device", "backup", "seed_group"].iter().enumerate() {
        let mut groups: BTreeMap<&str, (Vec<&str>, Vec<&str>)> = BTreeMap::new();
        for c in &subject.custody {
            if let Some(group) = &c.groups[i] {
                let pair = groups.entry(group).or_default();
                if pay.contains(c.key_id.as_str()) {
                    pair.0.push(&c.key_id);
                }
                if rec.contains(c.key_id.as_str()) {
                    pair.1.push(&c.key_id);
                }
            }
        }
        for (group, (p, r)) in groups {
            if !p.is_empty() && !r.is_empty() {
                shared
                    .push(json!({"kind":kind,"group_id":group,"payment_keys":p,"recovery_keys":r}));
            }
        }
    }
    if !shared.is_empty() {
        return (
            OBSERVED,
            "DECLARED_SHARED_CUSTODY",
            json!({"shared_groups":shared}),
        );
    }
    let complete = pay.union(&rec).all(|key| {
        subject
            .custody
            .iter()
            .any(|c| c.key_id == *key && c.groups.iter().all(Option::is_some))
    });
    if complete {
        (ABSENT, "NO_SHARED_GROUP_IN_DECLARED_SCOPE", json!({}))
    } else {
        (UNKNOWN, "CUSTODY_INCOMPLETE", json!({}))
    }
}
fn action(rule: &str, observation: &str) -> &'static str {
    if observation == UNKNOWN {
        return "Obtain the missing policy, custody or environment evidence before drawing a conclusion.";
    }
    if observation == ABSENT {
        return "Retain the scoped observation and re-scan after policy, custody or environment changes.";
    }
    match rule {
        "SINGLE-FAMILY" => {
            "Review sufficient authorization subsets and plan independent algorithm families without weakening member AND requirements."
        }
        "RECOVERY-MISSING" => {
            "Establish recovery through the authorized registration workflow and verify its evidence."
        }
        "RECOVERY-COLOCATED" => {
            "Separate the declared cross-role custody failure domains and verify the resulting records."
        }
        _ => {
            "Provision every required suite in the target environment; do not drop an AND component."
        }
    }
}
pub(crate) fn evaluate(manifest: &Manifest, policy_source: &str) -> Vec<Value> {
    let mut findings = Vec::new();
    for s in &manifest.subjects {
        let mut add = |rule: &str, purpose: &str, result: (&str, &str, Value)| {
            let (observation, reason, details) = result;
            findings.push(json!({"finding_id":hash_json("AEVOTUM/FINDING/v1",&json!([s.id,rule,purpose])),"subject_id":s.id,"rule_id":rule,"rule_version":"1","purpose":purpose,"observation":observation,"reason_code":reason,"details":details,"evidence_locator":{"subject_id":s.id,"field":if purpose=="cross_role"{"custody"}else{purpose}},"source_scope":{"policy":policy_source,"custody":"declared_manifest","capabilities":"declared_manifest"},"recommended_action":action(rule,observation)}));
        };
        for (purpose, policy) in [("payment", &s.payment), ("recovery", &s.recovery)] {
            add("SINGLE-FAMILY", purpose, single(policy));
            add(
                "SUITE-UNAVAILABLE",
                purpose,
                unavailable(policy, &manifest.capabilities),
            );
        }
        add(
            "RECOVERY-MISSING",
            "recovery",
            match s.recovery {
                Policy::Absent => (OBSERVED, "RECOVERY_EXPLICITLY_ABSENT", json!({})),
                Policy::Unknown => (UNKNOWN, "RECOVERY_UNKNOWN", json!({})),
                Policy::Known { .. } => (ABSENT, "RECOVERY_CONFIGURED", json!({})),
            },
        );
        add("RECOVERY-COLOCATED", "cross_role", colocated(s));
    }
    findings.sort_by(|a, b| a["finding_id"].as_str().cmp(&b["finding_id"].as_str()));
    findings
}

use crate::{Error, MAX_SUBJECTS};
use aevotum_sdk::core;
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Key {
    pub id: String,
    pub suite: u16,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Member {
    pub id: String,
    pub keys: Vec<Key>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Policy {
    Unknown,
    Absent,
    Known {
        threshold: usize,
        members: Vec<Member>,
    },
}
impl Policy {
    pub fn keys(&self) -> Vec<&Key> {
        match self {
            Self::Known { members, .. } => members.iter().flat_map(|m| &m.keys).collect(),
            _ => vec![],
        }
    }
    pub fn value(&self) -> Value {
        match self {
            Self::Unknown => json!({"knowledge":"unknown"}),
            Self::Absent => json!({"knowledge":"absent"}),
            Self::Known { threshold, members } => {
                json!({"knowledge":"known","threshold":threshold,"members":members.iter().map(|m|json!({"id":m.id,"all_of":m.keys.iter().map(|k|json!({"id":k.id,"suite":k.suite})).collect::<Vec<_>>()})).collect::<Vec<_>>()})
            }
        }
    }
    pub fn from_verified(policy: &core::Policy) -> Self {
        let mut members = policy
            .participants
            .iter()
            .map(|m| Member {
                id: m
                    .participant_id
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect(),
                keys: m
                    .all_of
                    .iter()
                    .map(|k| Key {
                        id: k.key_id.to_string(),
                        suite: k.suite as u16,
                    })
                    .collect(),
            })
            .collect::<Vec<_>>();
        for m in &mut members {
            m.keys.sort_by(|a, b| a.id.cmp(&b.id));
        }
        members.sort_by(|a, b| a.id.cmp(&b.id));
        Self::Known {
            threshold: policy.threshold as usize,
            members,
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Custody {
    pub key_id: String,
    pub groups: [Option<String>; 3],
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Subject {
    pub id: String,
    pub payment: Policy,
    pub recovery: Policy,
    pub custody: Vec<Custody>,
}
impl Subject {
    pub fn value(&self) -> Value {
        json!({"id":self.id,"payment":self.payment.value(),"recovery":self.recovery.value(),"custody":self.custody.iter().map(|c|json!({"key_id":c.key_id,"device":c.groups[0],"backup":c.groups[1],"seed_group":c.groups[2]})).collect::<Vec<_>>()})
    }
    pub fn validate_custody(&self, path: &str) -> Result<(), Error> {
        let mut suites = BTreeMap::new();
        for key in self.payment.keys().into_iter().chain(self.recovery.keys()) {
            if let Some(old) = suites.insert(&key.id, key.suite)
                && old != key.suite
            {
                return Err(Error::new("KEY_CONFLICT", path));
            }
        }
        if self.payment != Policy::Unknown && self.recovery != Policy::Unknown {
            for c in &self.custody {
                if !suites.contains_key(&c.key_id) {
                    return Err(Error::new("UNKNOWN_KEY", format!("{path}/custody")));
                }
            }
        }
        Ok(())
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Capabilities {
    pub environment: Option<String>,
    pub suites: Option<BTreeSet<u16>>,
}
impl Capabilities {
    pub fn value(&self) -> Value {
        match &self.suites {
            None => json!({"knowledge":"unknown"}),
            Some(s) => json!({"knowledge":"known","environment_id":self.environment,"suites":s}),
        }
    }
}
#[derive(Clone, Debug)]
pub(crate) struct Manifest {
    pub source_id: String,
    pub height: u64,
    pub capabilities: Capabilities,
    pub subjects: Vec<Subject>,
}

pub(crate) fn object<'a>(
    v: &'a Value,
    path: &str,
    allowed: &[&str],
) -> Result<&'a Map<String, Value>, Error> {
    let o = v.as_object().ok_or_else(|| Error::new("SCHEMA", path))?;
    if o.keys().any(|k| !allowed.contains(&k.as_str())) {
        return Err(Error::new("UNKNOWN_FIELD", path));
    }
    Ok(o)
}
pub(crate) fn field<'a>(
    o: &'a Map<String, Value>,
    key: &str,
    path: &str,
) -> Result<&'a Value, Error> {
    o.get(key)
        .ok_or_else(|| Error::new("MISSING_FIELD", format!("{path}/{key}")))
}
pub(crate) fn string<'a>(v: &'a Value, path: &str) -> Result<&'a str, Error> {
    v.as_str().ok_or_else(|| Error::new("SCHEMA", path))
}
pub(crate) fn label(v: &Value, path: &str, max: usize) -> Result<String, Error> {
    let s = string(v, path)?;
    if s.is_empty()
        || s.len() > max
        || !s
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        return Err(Error::new("IDENTIFIER", path));
    }
    Ok(s.into())
}
pub(crate) fn digest(v: &Value, path: &str) -> Result<String, Error> {
    let s = string(v, path)?;
    if s.len() != 96
        || !s
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(Error::new("DIGEST", path));
    }
    Ok(s.into())
}
pub(crate) fn height(v: &Value, path: &str) -> Result<u64, Error> {
    let s = string(v, path)?;
    if s.is_empty()
        || s.len() > 20
        || !s.bytes().all(|b| b.is_ascii_digit())
        || (s.len() > 1 && s.starts_with('0'))
    {
        return Err(Error::new("HEIGHT", path));
    }
    s.parse().map_err(|_| Error::new("HEIGHT", path))
}
fn array<'a>(v: &'a Value, path: &str, max: usize) -> Result<&'a Vec<Value>, Error> {
    let a = v.as_array().ok_or_else(|| Error::new("SCHEMA", path))?;
    if a.len() > max {
        return Err(Error::new("OBJECT_LIMIT", path));
    }
    Ok(a)
}
fn integer(v: &Value, path: &str, max: u64) -> Result<u64, Error> {
    v.as_u64()
        .filter(|n| *n <= max)
        .ok_or_else(|| Error::new("INTEGER", path))
}
fn policy(v: Option<&Value>, path: &str) -> Result<Policy, Error> {
    let Some(v) = v else {
        return Ok(Policy::Unknown);
    };
    let o = object(v, path, &["knowledge", "threshold", "members"])?;
    match string(field(o, "knowledge", path)?, path)? {
        "unknown" | "absent" => {
            if o.len() != 1 {
                return Err(Error::new("SCHEMA", path));
            }
            Ok(if o["knowledge"] == "unknown" {
                Policy::Unknown
            } else {
                Policy::Absent
            })
        }
        "known" => {
            let threshold = integer(field(o, "threshold", path)?, path, 8)? as usize;
            let raw = array(field(o, "members", path)?, path, 8)?;
            if threshold == 0 || threshold > raw.len() {
                return Err(Error::new("THRESHOLD", path));
            }
            let mut ids = BTreeSet::new();
            let mut keys = BTreeSet::new();
            let mut members = Vec::new();
            for (i, v) in raw.iter().enumerate() {
                let p = format!("{path}/members/{i}");
                let m = object(v, &p, &["id", "all_of"])?;
                let id = label(field(m, "id", &p)?, &p, 96)?;
                if !ids.insert(id.clone()) {
                    return Err(Error::new("DUPLICATE_MEMBER", &p));
                }
                let all = array(field(m, "all_of", &p)?, &p, 2)?;
                if all.is_empty() {
                    return Err(Error::new("EMPTY_AND", &p));
                }
                let mut requirements = Vec::new();
                for (j, k) in all.iter().enumerate() {
                    let q = format!("{p}/all_of/{j}");
                    let k = object(k, &q, &["id", "suite"])?;
                    let id = digest(field(k, "id", &q)?, &q)?;
                    if !keys.insert(id.clone()) {
                        return Err(Error::new("DUPLICATE_KEY", &q));
                    }
                    let suite = integer(field(k, "suite", &q)?, &q, u16::MAX as u64)? as u16;
                    if suite == 0 {
                        return Err(Error::new("SUITE_ID", &q));
                    }
                    requirements.push(Key { id, suite });
                }
                requirements.sort_by(|a, b| a.id.cmp(&b.id));
                members.push(Member {
                    id,
                    keys: requirements,
                });
            }
            members.sort_by(|a, b| a.id.cmp(&b.id));
            Ok(Policy::Known { threshold, members })
        }
        _ => Err(Error::new("KNOWLEDGE", path)),
    }
}
pub(crate) fn parse(value: &Value) -> Result<Manifest, Error> {
    let root = object(
        value,
        "",
        &[
            "schema",
            "source_id",
            "observed_height",
            "capabilities",
            "subjects",
        ],
    )?;
    if field(root, "schema", "")? != "aevotum-scan-manifest-v1" {
        return Err(Error::new("UNSUPPORTED_SCHEMA", "/schema"));
    }
    let source_id = label(field(root, "source_id", "")?, "/source_id", 64)?;
    let height = height(field(root, "observed_height", "")?, "/observed_height")?;
    let capabilities = match root.get("capabilities") {
        None => Capabilities {
            environment: None,
            suites: None,
        },
        Some(v) => {
            let c = object(
                v,
                "/capabilities",
                &["knowledge", "environment_id", "suites"],
            )?;
            match string(field(c, "knowledge", "/capabilities")?, "/capabilities")? {
                "unknown" if c.len() == 1 => Capabilities {
                    environment: None,
                    suites: None,
                },
                "known" => {
                    let environment = label(
                        field(c, "environment_id", "/capabilities")?,
                        "/capabilities/environment_id",
                        64,
                    )?;
                    let mut suites = BTreeSet::new();
                    for v in array(
                        field(c, "suites", "/capabilities")?,
                        "/capabilities/suites",
                        64,
                    )? {
                        let n = integer(v, "/capabilities/suites", u16::MAX as u64)? as u16;
                        if n == 0 || !suites.insert(n) {
                            return Err(Error::new("CAPABILITY_SUITE", "/capabilities/suites"));
                        }
                    }
                    Capabilities {
                        environment: Some(environment),
                        suites: Some(suites),
                    }
                }
                _ => return Err(Error::new("KNOWLEDGE", "/capabilities")),
            }
        }
    };
    let mut subjects = Vec::new();
    let mut ids = BTreeSet::new();
    for (i, v) in array(field(root, "subjects", "")?, "/subjects", MAX_SUBJECTS)?
        .iter()
        .enumerate()
    {
        let p = format!("/subjects/{i}");
        let o = object(v, &p, &["id", "payment", "recovery", "custody"])?;
        let id = label(field(o, "id", &p)?, &p, 96)?;
        if !ids.insert(id.clone()) {
            return Err(Error::new("DUPLICATE_SUBJECT", &p));
        }
        let payment = policy(o.get("payment"), &format!("{p}/payment"))?;
        let recovery = policy(o.get("recovery"), &format!("{p}/recovery"))?;
        let mut custody = Vec::new();
        let mut key_ids = BTreeSet::new();
        if let Some(v) = o.get("custody") {
            for (j, v) in array(v, &format!("{p}/custody"), 64)?.iter().enumerate() {
                let q = format!("{p}/custody/{j}");
                let c = object(v, &q, &["key_id", "device", "backup", "seed_group"])?;
                let key_id = digest(field(c, "key_id", &q)?, &q)?;
                if !key_ids.insert(key_id.clone()) {
                    return Err(Error::new("DUPLICATE_CUSTODY", &q));
                }
                let mut groups = [None, None, None];
                for (n, key) in ["device", "backup", "seed_group"].iter().enumerate() {
                    if let Some(v) = c.get(*key)
                        && !v.is_null()
                    {
                        groups[n] = Some(label(v, &format!("{q}/{key}"), 64)?);
                    }
                }
                custody.push(Custody { key_id, groups });
            }
        }
        custody.sort_by(|a, b| a.key_id.cmp(&b.key_id));
        let subject = Subject {
            id,
            payment,
            recovery,
            custody,
        };
        subject.validate_custody(&p)?;
        subjects.push(subject);
    }
    let mut suites = BTreeMap::new();
    for subject in &subjects {
        for key in subject
            .payment
            .keys()
            .into_iter()
            .chain(subject.recovery.keys())
        {
            if let Some(old) = suites.insert(&key.id, key.suite)
                && old != key.suite
            {
                return Err(Error::new("KEY_CONFLICT", "/subjects"));
            }
        }
    }
    subjects.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(Manifest {
        source_id,
        height,
        capabilities,
        subjects,
    })
}

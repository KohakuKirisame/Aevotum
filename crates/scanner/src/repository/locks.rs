use crate::{
    Error,
    cbom::{Algorithm, Document},
    hash_json,
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::BTreeMap;

fn invalid() -> Error {
    Error::new("INVALID_LOCKFILE", "/repository/lockfile")
}
fn limit() -> Error {
    Error::new("SCAN_LIMIT", "/repository/dependencies")
}
const MAX_PACKAGES: usize = 32_000;
const MAX_REQUESTS: usize = 131_072;

fn package_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 214
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"/@-._+".contains(&c))
        && s.split('/').all(|part| !matches!(part, "" | "." | ".."))
}
fn safe_version(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b".-+_".contains(&c))
}
fn package_id(ecosystem: &str, path: &str, identity: &[&str]) -> String {
    format!(
        "library:{ecosystem}:{}",
        hash_json("AEVOTUM/CBOM_PACKAGE/v1", &json!([path, identity]))
    )
}
// A provider package is evidence of a family declaration only. Parameter sets
// and actual runtime use cannot be inferred from a generic library name.
fn provider(doc: &mut Document, id: &str, ecosystem: &str, name: &str) -> Result<(), Error> {
    let (family, primitive) = match (ecosystem, name) {
        ("cargo", "ml-dsa") => ("ML-DSA", "signature"),
        ("cargo", "slh-dsa") => ("SLH-DSA", "signature"),
        ("cargo", "ml-kem") => ("ML-KEM", "kem"),
        ("cargo", "sha2") => ("SHA-2", "hash"),
        ("cargo", "sha3") | ("npm", "js-sha3") => ("SHA-3", "hash"),
        ("cargo", "aes") => ("AES", "block-cipher"),
        ("cargo", "aes-gcm") => ("AES-GCM", "ae"),
        ("cargo", "rsa") => ("RSA", "other"),
        ("cargo", "ed25519-dalek") | ("npm", "@stablelib/ed25519") => ("Ed25519", "signature"),
        ("cargo", "x25519-dalek") | ("npm", "@stablelib/x25519") => ("X25519", "key-agree"),
        ("npm", "js-sha256") => ("SHA-2", "hash"),
        _ => return Ok(()),
    };
    let target = doc.algorithm(Algorithm {
        name: family,
        primitive,
        oid: None,
        category: None,
    })?;
    doc.edge(id, &target)
}
#[derive(Deserialize)]
struct CargoLock {
    version: Option<u32>,
    #[serde(default)]
    package: Vec<CargoPackage>,
    root: Option<CargoPackage>,
}
#[derive(Deserialize)]
struct CargoPackage {
    name: String,
    version: String,
    source: Option<String>,
    #[serde(default)]
    dependencies: Vec<String>,
}

/// Map the three forms Cargo actually writes (name, name/version, fully qualified)
/// to a unique lock entry. Ambiguous or absent references stay unresolved.
pub(super) fn cargo(doc: &mut Document, path: &str, text: &str) -> Result<usize, Error> {
    let mut lock: CargoLock = toml::from_str(text).map_err(|_| invalid())?;
    if !(1..=4).contains(&lock.version.unwrap_or(1)) {
        return Err(Error::new("UNSUPPORTED_LOCKFILE", "/repository/lockfile"));
    }
    if let Some(root) = lock.root.take() {
        lock.package.push(root);
    }
    if lock.package.len() > MAX_PACKAGES {
        return Err(limit());
    }
    let file = doc.file(path)?;
    let mut ids = Vec::with_capacity(lock.package.len());
    let mut identities = std::collections::BTreeSet::new();
    let mut lookup: BTreeMap<String, Option<String>> = BTreeMap::new();
    let mut requests = 0;
    for p in &lock.package {
        if !package_name(&p.name) || !safe_version(&p.version) {
            return Err(invalid());
        }
        requests += p.dependencies.len();
        if requests > MAX_REQUESTS {
            return Err(limit());
        }
        let source = p.source.as_deref().unwrap_or("");
        let id = package_id("cargo", path, &[&p.name, &p.version, source]);
        if !identities.insert(id.clone()) {
            return Err(invalid());
        }
        doc.component(&id, "library", &p.name, Some(&p.version))?;
        provider(doc, &id, "cargo", &p.name)?;
        doc.edge(&file, &id)?;
        let versioned = format!("{} {}", p.name, p.version);
        let mut keys = vec![p.name.clone(), versioned.clone()];
        if !source.is_empty() {
            keys.push(format!("{versioned} ({source})"));
        }
        for key in keys {
            lookup
                .entry(key)
                .and_modify(|previous| *previous = None)
                .or_insert_with(|| Some(id.clone()));
        }
        ids.push(id);
    }
    let mut unresolved = 0;
    for (p, id) in lock.package.iter().zip(ids) {
        for dep in &p.dependencies {
            if let Some(Some(target)) = lookup.get(dep) {
                doc.edge(&id, target)?;
            } else {
                unresolved += 1;
            }
        }
    }
    Ok(unresolved)
}

fn npm_name<'a>(location: &'a str, value: &'a Value) -> Result<&'a str, Error> {
    let fallback = location.rsplit_once("node_modules/").map_or_else(
        || location.rsplit('/').next().unwrap_or(location),
        |(_, n)| n,
    );
    let name = value
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or(fallback);
    if !package_name(name) {
        return Err(invalid());
    }
    Ok(name)
}
fn npm_resolve<'a>(
    ids: &'a BTreeMap<&str, String>,
    mut location: &str,
    name: &str,
) -> Option<&'a str> {
    loop {
        // Node skips a node_modules ancestor itself during upwards resolution.
        if location.rsplit('/').next() != Some("node_modules") {
            let candidate = if location.is_empty() {
                format!("node_modules/{name}")
            } else {
                format!("{location}/node_modules/{name}")
            };
            if let Some(id) = ids.get(candidate.as_str()) {
                return Some(id);
            }
        }
        if location.is_empty() {
            return None;
        }
        location = location.rsplit_once('/').map_or("", |(parent, _)| parent);
    }
}
pub(super) fn npm(doc: &mut Document, path: &str, text: &str) -> Result<usize, Error> {
    let lock = crate::decode::parse_lockfile(
        text.as_bytes(),
        crate::decode::Limits {
            bytes: super::MAX_FILE_BYTES as usize,
            nodes: 1_000_000,
            entries: MAX_PACKAGES,
        },
    )
    .map_err(|e| {
        if e.code() == "JSON_INVALID" {
            invalid()
        } else {
            e
        }
    })?;
    if !matches!(lock["lockfileVersion"].as_u64(), Some(2 | 3)) {
        return Err(Error::new(
            "UNSUPPORTED_LOCKFILE",
            "/repository/lockfileVersion",
        ));
    }
    let packages = lock["packages"].as_object().ok_or_else(invalid)?;
    if packages.len() > MAX_PACKAGES {
        return Err(limit());
    }
    let file = doc.file(path)?;
    let mut ids = BTreeMap::new();
    for (location, p) in packages {
        if !p.is_object()
            || location.len() > 2048
            || location.split('/').count() > 64
            || location.contains('\\')
            || (!location.is_empty()
                && (location.starts_with('/')
                    || location.split('/').any(|s| matches!(s, "." | ""))))
        {
            return Err(invalid());
        }
        if location.is_empty() {
            ids.insert("", file.clone());
            continue;
        }
        let name = npm_name(location, p)?;
        let version = p["version"].as_str().filter(|v| safe_version(v));
        let id = package_id("npm", path, &[location, name, version.unwrap_or("")]);
        doc.component(&id, "library", name, version)?;
        provider(doc, &id, "npm", name)?;
        doc.edge(&file, &id)?;
        ids.insert(location.as_str(), id);
    }
    let mut unresolved = 0;
    let mut requests = 0;
    for (location, p) in packages {
        let id = &ids[location.as_str()];
        if p["link"] == true {
            if let Some(target) = p["resolved"].as_str().and_then(|v| ids.get(v)) {
                doc.edge(id, target)?;
            } else {
                unresolved += 1;
            }
        }
        for field in [
            "dependencies",
            "optionalDependencies",
            "peerDependencies",
            "devDependencies",
        ] {
            if field == "devDependencies" && location.contains("node_modules/") {
                continue;
            }
            let Some(deps) = p.get(field) else { continue };
            let deps = deps.as_object().ok_or_else(invalid)?;
            requests += deps.len();
            if requests > MAX_REQUESTS {
                return Err(limit());
            }
            for name in deps.keys() {
                if !package_name(name) {
                    return Err(invalid());
                }
                if let Some(target) = npm_resolve(&ids, location, name) {
                    doc.edge(id, target)?;
                } else {
                    unresolved += 1;
                }
            }
        }
    }
    Ok(unresolved)
}

//! CycloneDX JSON export shared by the inventory and repository adapters.
use crate::{Error, Inventory, report};
use aevotum_sdk::core::{Suite, registry};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Write};
use std::str::FromStr;

pub const MAX_CBOM_BYTES: usize = 32 * 1024 * 1024;
const MAX_COMPONENTS: usize = 32_768;
const MAX_EDGES: usize = 131_072;
const MAX_OCCURRENCES: usize = 100_000;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SpecVersion {
    #[default]
    V1_6,
    V1_7,
}
impl SpecVersion {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::V1_6 => "1.6",
            Self::V1_7 => "1.7",
        }
    }
}
impl FromStr for SpecVersion {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self, Error> {
        match s {
            "1.6" => Ok(Self::V1_6),
            "1.7" => Ok(Self::V1_7),
            _ => Err(Error::new("UNSUPPORTED_CBOM_VERSION", "/specVersion")),
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) struct Algorithm {
    pub name: &'static str,
    pub primitive: &'static str,
    pub oid: Option<&'static str>,
    pub category: Option<u8>,
}
impl Algorithm {
    fn family(self) -> Option<&'static str> {
        match self.name {
            "ML-DSA" | "ML-DSA-44" | "ML-DSA-65" | "ML-DSA-87" => Some("ML-DSA"),
            "ML-KEM" | "ML-KEM-512" | "ML-KEM-768" | "ML-KEM-1024" => Some("ML-KEM"),
            "SLH-DSA" | "SLH-DSA-SHA2-192s" => Some("SLH-DSA"),
            "SHA-256" | "SHA-384" | "SHA-512" | "SHA-2" => Some("SHA-2"),
            "SHA3-384" | "SHA-3" => Some("SHA-3"),
            "AES" | "AES-256" | "AES-GCM" | "AES-256-GCM" => Some("AES"),
            "ECDSA" | "MD5" | "SHA-1" => Some(self.name),
            _ => None,
        }
    }
}
impl From<registry::SignatureParameters> for Algorithm {
    fn from(p: registry::SignatureParameters) -> Self {
        Self {
            name: p.name,
            primitive: "signature",
            oid: Some(p.oid),
            category: Some(p.nist_category),
        }
    }
}
impl From<registry::KemParameters> for Algorithm {
    fn from(p: registry::KemParameters) -> Self {
        Self {
            name: p.name,
            primitive: "kem",
            oid: Some(p.oid),
            category: Some(p.nist_category),
        }
    }
}
impl From<registry::HashParameters> for Algorithm {
    fn from(p: registry::HashParameters) -> Self {
        Self {
            name: p.name,
            primitive: "hash",
            oid: Some(p.oid),
            category: None,
        }
    }
}

pub(crate) fn property(name: &str, value: impl ToString) -> Value {
    json!({"name":format!("aevotum:{name}"),"value":value.to_string()})
}
pub(crate) struct Document {
    version: SpecVersion,
    root_name: &'static str,
    components: BTreeMap<String, Value>,
    edges: BTreeMap<String, BTreeSet<String>>,
    occurrences: BTreeMap<String, BTreeSet<(String, u32)>>,
    edge_count: usize,
    occurrence_count: usize,
    occurrence_path_bytes: usize,
    pub properties: Vec<Value>,
}
fn limit() -> Error {
    Error::new("CBOM_LIMIT", "/components")
}
impl Document {
    pub fn new(version: SpecVersion, root_name: &'static str, origin: &str) -> Self {
        Self {
            version,
            root_name,
            components: BTreeMap::new(),
            edges: BTreeMap::new(),
            occurrences: BTreeMap::new(),
            edge_count: 0,
            occurrence_count: 0,
            occurrence_path_bytes: 0,
            properties: vec![property("evidence-source", origin)],
        }
    }
    pub fn component(
        &mut self,
        id: &str,
        kind: &str,
        name: &str,
        version: Option<&str>,
    ) -> Result<(), Error> {
        if !self.components.contains_key(id) {
            if self.components.len() >= MAX_COMPONENTS {
                return Err(limit());
            }
            let mut item = json!({"bom-ref":id,"type":kind,"name":name});
            if let Some(v) = version {
                item["version"] = v.into();
            }
            self.components.insert(id.into(), item);
        }
        Ok(())
    }
    pub fn edge(&mut self, from: &str, to: &str) -> Result<(), Error> {
        if self.edges.entry(from.into()).or_default().insert(to.into()) {
            self.edge_count += 1;
        }
        if self.edge_count > MAX_EDGES {
            return Err(limit());
        }
        Ok(())
    }
    pub fn algorithm(&mut self, a: Algorithm) -> Result<String, Error> {
        let id = format!("algorithm:{}", a.name);
        if self
            .components
            .get(&id)
            .is_none_or(|c| a.oid.is_some() && c["cryptoProperties"].get("oid").is_none())
        {
            self.component(&id, "cryptographic-asset", a.name, None)?;
            let mut params = json!({"primitive":a.primitive});
            if self.version == SpecVersion::V1_7
                && let Some(family) = a.family()
            {
                params["algorithmFamily"] = family.into();
            }
            if let Some(level) = a.category {
                params["nistQuantumSecurityLevel"] = level.into();
                params["parameterSetIdentifier"] = a.name.into();
            }
            let mut crypto = json!({"assetType":"algorithm","algorithmProperties":params});
            if let Some(oid) = a.oid {
                crypto["oid"] = oid.into();
            }
            self.components.get_mut(&id).expect("inserted component")["cryptoProperties"] = crypto;
        }
        Ok(id)
    }
    pub fn occurrence(&mut self, id: &str, file: &str, line: u32) -> Result<(), Error> {
        if self
            .occurrences
            .entry(id.into())
            .or_default()
            .insert((file.into(), line))
        {
            self.occurrence_count += 1;
            self.occurrence_path_bytes += file.len();
        }
        if self.occurrence_count > MAX_OCCURRENCES
            || self.occurrence_path_bytes > MAX_CBOM_BYTES / 2
        {
            return Err(limit());
        }
        Ok(())
    }
    pub fn file(&mut self, file: &str) -> Result<String, Error> {
        let id = format!("file:{file}");
        self.component(&id, "file", file, None)?;
        self.edge("root", &id)?;
        Ok(id)
    }
    pub fn finish(mut self) -> Result<Vec<u8>, Error> {
        for (id, locations) in self.occurrences {
            let entries = locations
                .into_iter()
                .map(|(location, line)| json!({"location":location,"line":line}))
                .collect::<Vec<_>>();
            self.components.get_mut(&id).expect("known algorithm")["evidence"] =
                json!({"occurrences":entries});
        }
        let edges = self
            .edges
            .into_iter()
            .map(|(r, d)| json!({"ref":r,"dependsOn":d}))
            .collect::<Vec<_>>();
        let version = self.version.as_str();
        let bom = json!({"$schema":format!("http://cyclonedx.org/schema/bom-{version}.schema.json"),"bomFormat":"CycloneDX","specVersion":version,"version":1,
            "metadata":{"component":{"type":"application","bom-ref":"root","name":self.root_name},"properties":self.properties},
            "components":self.components.into_values().collect::<Vec<_>>(),"dependencies":edges});
        let mut writer = BoundedJson(Vec::new());
        serde_json::to_writer(&mut writer, &bom).map_err(|_| limit())?;
        writer.write_all(b"\n").map_err(|_| limit())?;
        Ok(writer.0)
    }
}
struct BoundedJson(Vec<u8>);
impl Write for BoundedJson {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > MAX_CBOM_BYTES - self.0.len() {
            return Err(io::Error::other("CBOM size limit"));
        }
        self.0.extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Inventory {
    /// Export the policy algorithms visible in this scanner observation.
    pub fn to_cbom(&self, version: SpecVersion) -> Result<Vec<u8>, Error> {
        export(
            self,
            version,
            self.value["source"]["kind"]
                .as_str()
                .expect("scanner source"),
        )
    }
}
/// Validate the inventory's structure/digest before interpreting its declared provenance.
pub fn from_inventory(bytes: &[u8], version: SpecVersion) -> Result<Vec<u8>, Error> {
    let inventory = report::imported(bytes)?;
    export(&inventory, version, "imported-inventory")
}
fn export(inventory: &Inventory, version: SpecVersion, origin: &str) -> Result<Vec<u8>, Error> {
    let mut doc = Document::new(version, "Aevotum policy inventory", origin);
    doc.properties
        .push(property("inventory-digest", inventory.digest()));
    for subject in inventory.value["subjects"]
        .as_array()
        .expect("validated subjects")
    {
        let id = subject["id"].as_str().expect("validated subject");
        for role in ["payment", "recovery"] {
            let policy = &subject[role];
            let reference = format!("policy:{id}/{role}");
            doc.component(&reference, "data", &format!("{role} policy for {id}"), None)?;
            doc.components
                .get_mut(&reference)
                .expect("policy component")["properties"] = json!([property(
                "policy-knowledge",
                policy["knowledge"].as_str().expect("validated knowledge")
            )]);
            doc.edge("root", &reference)?;
            for member in policy["members"].as_array().into_iter().flatten() {
                for key in member["all_of"].as_array().expect("validated member") {
                    let suite = key["suite"].as_u64().expect("validated suite");
                    let target = if let Ok(s) = Suite::try_from(suite) {
                        doc.algorithm(s.parameters().into())?
                    } else {
                        let target = format!("algorithm:unknown-suite-{suite}");
                        doc.component(
                            &target,
                            "cryptographic-asset",
                            &format!("Unknown signature suite {suite}"),
                            None,
                        )?;
                        doc.components.get_mut(&target).expect("suite component")["cryptoProperties"] = json!({"assetType":"algorithm","algorithmProperties":{"primitive":"signature"}});
                        target
                    };
                    doc.edge(&reference, &target)?;
                }
            }
        }
    }
    doc.finish()
}

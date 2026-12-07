//! Versioned parameter selection. Only N0 signature suites have ledger wire IDs.
use crate::Suite;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SignatureParameters {
    pub name: &'static str,
    pub oid: &'static str,
    pub nist_category: u8,
    pub public_key_bytes: usize,
    pub signature_bytes: usize,
}

pub const ML_DSA_65: SignatureParameters = SignatureParameters {
    name: "ML-DSA-65",
    oid: "2.16.840.1.101.3.4.3.18",
    nist_category: 3,
    public_key_bytes: 1952,
    signature_bytes: 3309,
};
pub const SLH_DSA_SHA2_192S: SignatureParameters = SignatureParameters {
    name: "SLH-DSA-SHA2-192s",
    oid: "2.16.840.1.101.3.4.3.22",
    nist_category: 3,
    public_key_bytes: 48,
    signature_bytes: 16224,
};
pub const ML_DSA_87: SignatureParameters = SignatureParameters {
    name: "ML-DSA-87",
    oid: "2.16.840.1.101.3.4.3.19",
    nist_category: 5,
    public_key_bytes: 2592,
    signature_bytes: 4627,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KemParameters {
    pub name: &'static str,
    pub oid: &'static str,
    pub nist_category: u8,
    pub encapsulation_key_bytes: usize,
    pub ciphertext_bytes: usize,
    pub shared_secret_bytes: usize,
}
pub const ML_KEM_1024: KemParameters = KemParameters {
    name: "ML-KEM-1024",
    oid: "2.16.840.1.101.3.4.4.3",
    nist_category: 5,
    encapsulation_key_bytes: 1568,
    ciphertext_bytes: 1568,
    shared_secret_bytes: 32,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HashParameters {
    pub name: &'static str,
    pub oid: &'static str,
    pub output_bytes: usize,
}
pub const SHA3_384: HashParameters = HashParameters {
    name: "SHA3-384",
    oid: "2.16.840.1.101.3.4.2.9",
    output_bytes: 48,
};
pub const SHA_384: HashParameters = HashParameters {
    name: "SHA-384",
    oid: "2.16.840.1.101.3.4.2.2",
    output_bytes: 48,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParameterProfile {
    pub id: &'static str,
    pub signatures: &'static [SignatureParameters],
    pub key_establishment: Option<KemParameters>,
    pub hash: HashParameters,
}

pub(crate) const N0_SIGNATURE_SUITES: [Suite; 2] = [Suite::MlDsa65, Suite::SlhDsaSha2_192s];
pub const N0_V1: ParameterProfile = ParameterProfile {
    id: "n0-v1",
    signatures: &[
        N0_SIGNATURE_SUITES[0].parameters(),
        N0_SIGNATURE_SUITES[1].parameters(),
    ],
    key_establishment: None,
    hash: SHA3_384,
};
pub const CNSA2_V1: ParameterProfile = ParameterProfile {
    id: "cnsa2-parameters-v1",
    signatures: &[ML_DSA_87],
    key_establishment: Some(ML_KEM_1024),
    hash: SHA_384,
};

pub fn profile(id: &str) -> Option<&'static ParameterProfile> {
    [&N0_V1, &CNSA2_V1].into_iter().find(|p| p.id == id)
}

use crate::{
    Error,
    cbom::{Algorithm, Document},
};
use aevotum_sdk::core::registry;

fn identify(token: &str) -> Option<Algorithm> {
    if token.len() > 48 || token.len() < 3 {
        return None;
    }
    let mut normalized = [0u8; 48];
    let mut len = 0;
    for b in token.bytes().filter(|b| !matches!(b, b'_' | b'-')) {
        normalized[len] = b.to_ascii_lowercase();
        len += 1;
    }
    let ident = &normalized[..len];
    let (name, primitive, oid) = match ident {
        b"mldsa44" => {
            return Some(Algorithm {
                name: "ML-DSA-44",
                primitive: "signature",
                oid: Some("2.16.840.1.101.3.4.3.17"),
                category: Some(2),
            });
        }
        b"mldsa65" => return Some(registry::ML_DSA_65.into()),
        b"mldsa87" => return Some(registry::ML_DSA_87.into()),
        b"slhdsasha2192s" | b"sha2192s" => return Some(registry::SLH_DSA_SHA2_192S.into()),
        b"mlkem1024" => return Some(registry::ML_KEM_1024.into()),
        b"sha3384" | b"evpsha3384" => return Some(registry::SHA3_384.into()),
        b"sha384" | b"sha2384" | b"evpsha384" => return Some(registry::SHA_384.into()),
        b"sha256" | b"sha2256" | b"evpsha256" => {
            ("SHA-256", "hash", Some("2.16.840.1.101.3.4.2.1"))
        }
        b"sha512" | b"sha2512" | b"evpsha512" => {
            ("SHA-512", "hash", Some("2.16.840.1.101.3.4.2.3"))
        }
        b"md5" | b"evpmd5" => ("MD5", "hash", Some("1.2.840.113549.2.5")),
        b"sha1" | b"evpsha1" => ("SHA-1", "hash", Some("1.3.14.3.2.26")),
        b"ed25519" => ("Ed25519", "signature", Some("1.3.101.112")),
        b"x25519" => ("X25519", "key-agree", Some("1.3.101.110")),
        b"ecdsa" => ("ECDSA", "signature", None),
        b"rsa" => ("RSA", "other", None),
        b"aes256gcm" | b"evpaes256gcm" => ("AES-256-GCM", "ae", Some("2.16.840.1.101.3.4.1.46")),
        b"aes256" => ("AES-256", "block-cipher", None),
        b"mlkem768" => {
            return Some(Algorithm {
                name: "ML-KEM-768",
                primitive: "kem",
                oid: Some("2.16.840.1.101.3.4.4.2"),
                category: Some(3),
            });
        }
        b"mlkem512" => {
            return Some(Algorithm {
                name: "ML-KEM-512",
                primitive: "kem",
                oid: Some("2.16.840.1.101.3.4.4.1"),
                category: Some(1),
            });
        }
        _ => return None,
    };
    Some(Algorithm {
        name,
        primitive,
        oid,
        category: None,
    })
}

pub(super) fn scan(doc: &mut Document, path: &str, text: &str) -> Result<(), Error> {
    let mut file_id = None;
    for (index, line) in text.lines().enumerate() {
        for token in line.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-')) {
            if let Some(algorithm) = identify(token) {
                if file_id.is_none() {
                    file_id = Some(doc.file(path)?);
                }
                let id = doc.algorithm(algorithm)?;
                doc.edge(file_id.as_deref().expect("source file"), &id)?;
                doc.occurrence(&id, path, index as u32 + 1)?;
            }
        }
    }
    Ok(())
}

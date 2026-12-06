//! PUBLIC SYNTHETIC interop inputs. No generated key files are checked into Git.
use super::*;

const FLOOR: Cost = Cost {
    memory_kib: 32768,
    passes: 2,
    lanes: 1,
};
const PASSWORD: &[u8] = b"public synthetic testing";
fn binding() -> Binding {
    Binding {
        chain_id: [1; 32],
        genesis: Digest::from_bytes([2; 48]),
        subject: SubjectId::from_bytes([3; 48]),
        role: AuthorityPurpose::Recovery,
        epoch: 7,
        participant: [4; 32],
    }
}

#[test]
fn rust_kdf_and_aead_match_independent_openssl_vector() {
    // OpenSSL EVP_KDF ARGON2ID v19 + EVP AES-256-GCM. Independent input is
    // ASCII password/AAD/plaintext and ascending raw salt/nonce bytes.
    let salt = std::array::from_fn(|i| i as u8);
    let nonce: [u8; 12] = std::array::from_fn(|i| i as u8);
    let cipher = cipher(b"PUBLIC SYNTHETIC interop", &salt, FLOOR.params().unwrap()).unwrap();
    let mut block = *b"public test text";
    let tag = cipher
        .encrypt_inout_detached((&nonce).into(), b"public aad", block.as_mut_slice().into())
        .unwrap();
    assert_eq!(
        crate::request::hex(&[block.as_slice(), tag.as_slice()].concat()),
        "bd3402244ff0aa7423392585b16f0b8f4900eb3b6aa1a3f9705f73dfc8a55f70"
    );
}
#[test]
fn independent_salt_and_nonce_and_authenticated_roundtrip() {
    for suite in [Suite::MlDsa65, Suite::SlhDsaSha2_192s] {
        let key = BoundKey::generate(binding(), suite).unwrap();
        let a = key.seal_with_cost(PASSWORD, FLOOR).unwrap();
        let b = key.seal_with_cost(PASSWORD, FLOOR).unwrap();
        let first = LockedKey::parse(&a).unwrap();
        let second = LockedKey::parse(&b).unwrap();
        assert_ne!(first.salt, second.salt);
        assert_ne!(first.nonce, second.nonce);
        let restored = first.unlock(PASSWORD).unwrap();
        assert_eq!(restored.id(), key.id());
        assert_eq!(restored.public_key(), key.public_key());
        assert_eq!(restored.binding(), binding());
        assert_eq!(restored.suite(), suite);
    }
}
#[test]
fn passwords_ciphertext_tags_and_header_edits_fail_closed() {
    let key = BoundKey::generate(binding(), Suite::MlDsa65).unwrap();
    let bytes = key.seal_with_cost(PASSWORD, FLOOR).unwrap();
    assert_eq!(
        LockedKey::parse(&bytes)
            .unwrap()
            .unlock(b"wrong public canary")
            .err(),
        Some(Error::Unlock)
    );
    for offset in [MAGIC.len() + 3 + 12, HEADER - 51, HEADER, bytes.len() - 1] {
        let mut bad = bytes.clone();
        bad[offset] ^= 1;
        assert_eq!(
            LockedKey::parse(&bad).unwrap().unlock(PASSWORD).err(),
            Some(Error::Unlock)
        );
    }
    assert_eq!(key.seal(b"short").err(), Some(Error::Password));
    assert_eq!(
        key.seal(&vec![42; MAX_PASSWORD_BYTES + 1]).err(),
        Some(Error::Password)
    );
}
#[test]
fn kdf_bounds_are_checked_when_parsing_untrusted_headers() {
    let key = BoundKey::generate(binding(), Suite::MlDsa65).unwrap();
    let raw = key.seal_with_cost(PASSWORD, FLOOR).unwrap();
    let offset = MAGIC.len() + ALGORITHMS.len();
    for (m, t, p) in [
        (0, 2, 1),
        (32767, 2, 1),
        (131073, 2, 1),
        (u32::MAX, 2, 1),
        (65536, 1, 1),
        (65536, 7, 1),
        (65536, u32::MAX, 1),
        (65536, 2, 0),
        (65536, 2, 5),
        (65536, 2, u32::MAX),
        (131072, 4, 1),
        (32769, 2, 4),
    ] {
        let mut altered = raw.clone();
        for (i, n) in [m, t, p].into_iter().enumerate() {
            altered[offset + 4 * i..offset + 4 * i + 4].copy_from_slice(&n.to_be_bytes());
        }
        assert!(matches!(LockedKey::parse(&altered), Err(Error::KdfLimit)));
    }
    for (m, t, p) in [(32768, 2, 1), (65536, 6, 4), (131072, 3, 4)] {
        assert!(
            Cost {
                memory_kib: m,
                passes: t,
                lanes: p
            }
            .params()
            .is_ok()
        );
    }
}
#[test]
fn file_version_sizes_and_eof_are_exact() {
    let key = BoundKey::generate(binding(), Suite::SlhDsaSha2_192s).unwrap();
    let bytes = key.seal_with_cost(PASSWORD, FLOOR).unwrap();
    for size in [0, MAGIC.len() - 1, HEADER, HEADER + 1, bytes.len() - 1] {
        assert!(LockedKey::parse(&bytes[..size]).is_err());
    }
    let mut extra = bytes.clone();
    extra.push(0);
    assert!(matches!(LockedKey::parse(&extra), Err(Error::Limit)));
    for offset in [0, MAGIC.len(), MAGIC.len() + 1, MAGIC.len() + 2] {
        let mut bad = bytes.clone();
        bad[offset] ^= 32;
        assert!(matches!(LockedKey::parse(&bad), Err(Error::Unsupported)));
    }
}

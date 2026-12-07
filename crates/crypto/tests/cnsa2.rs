#![cfg(feature = "cnsa2")]
use aevotum_core::{Suite, registry};
use aevotum_crypto::{CryptoError, TryCryptoRng, TryRng, cnsa2::*};
use serde_json::Value;

fn vectors() -> Value {
    serde_json::from_str(include_str!("fixtures/cnsa2/acvp.json")).unwrap()
}
fn hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}
fn field(v: &Value, key: &str) -> Vec<u8> {
    hex(v[key].as_str().unwrap())
}

// Only for the public ACVP fixture. An empty reader injects entropy failure.
struct VectorRandom<'a>(&'a [u8]);
impl TryRng for VectorRandom<'_> {
    type Error = std::io::Error;
    fn try_fill_bytes(&mut self, out: &mut [u8]) -> Result<(), Self::Error> {
        std::io::Read::read_exact(&mut self.0, out)
    }
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut b = [0; 4];
        self.try_fill_bytes(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut b = [0; 8];
        self.try_fill_bytes(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }
}
impl TryCryptoRng for VectorRandom<'_> {}

#[test]
fn profiles_and_signature_domains() {
    let old = registry::profile("n0-v1").unwrap();
    let new = registry::profile("cnsa2-parameters-v1").unwrap();
    assert_eq!(
        old.signatures,
        [
            Suite::MlDsa65.parameters(),
            Suite::SlhDsaSha2_192s.parameters()
        ]
    );
    assert_eq!(old.hash, registry::SHA3_384);
    assert_eq!(new.signatures, [registry::ML_DSA_87]);
    assert_eq!(new.key_establishment, Some(registry::ML_KEM_1024));
    assert_eq!(
        sha384(b"abc").as_slice(),
        hex(
            "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"
        )
    );
    assert!(registry::profile("cnsa2-parameters-v2").is_none());
    assert!(Suite::try_from(3).is_err());
    let v = &vectors()["sigVer"];
    let (key, msg, ctx, sig) = (
        field(v, "pk"),
        field(v, "message"),
        field(v, "context"),
        field(v, "signature"),
    );
    verify_signature(&key, &msg, &ctx, &sig).unwrap();
    assert_eq!(
        verify_signature(&key, &msg, b"different", &sig),
        Err(CryptoError::SignatureInvalid)
    );
    assert_eq!(
        verify_signature(&key, &msg, &ctx, &sig[..3309]),
        Err(CryptoError::InvalidSignatureLength)
    );
    assert_eq!(
        verify_signature(&key, &msg, &[0; 256], &sig),
        Err(CryptoError::InvalidContextLength)
    );
    assert_eq!(
        aevotum_crypto::verify(1, &key, &msg, &ctx, &sig),
        Err(CryptoError::InvalidKeyLength)
    );
    let key = SigningKey::generate(&mut getrandom::SysRng).unwrap();
    let sig = key
        .sign_with_rng(b"release", b"Example/App/v1", &mut getrandom::SysRng)
        .unwrap();
    verify_signature(&key.public_key(), b"release", b"Example/App/v1", &sig).unwrap();
    assert!(SigningKey::generate(&mut VectorRandom(&[])).is_err());
}
#[test]
fn kem_known_answers_and_implicit_rejection() {
    let all = vectors();
    let v = &all["kemKeyGen"];
    let key = DecapsulationKey::from_seed(&field(v, "seed")).unwrap();
    assert_eq!(
        sha384(&key.encapsulation_key()).as_slice(),
        field(v, "ekSha384")
    );
    assert_eq!(
        key.decapsulate(&[0; 1568]).unwrap().as_bytes(),
        field(v, "zeroCiphertextSecret")
    );
    let v = &all["kemEncap"];
    let (c, k) = encapsulate(&field(v, "ek"), &mut VectorRandom(&field(v, "m"))).unwrap();
    assert_eq!(sha384(&c).as_slice(), field(v, "ciphertextSha384"));
    assert_eq!(k.as_bytes(), field(v, "secret"));
    let (mut ciphertext, shared) =
        encapsulate(&key.encapsulation_key(), &mut getrandom::SysRng).unwrap();
    assert_eq!(
        key.decapsulate(&ciphertext).unwrap().as_bytes(),
        shared.as_bytes()
    );
    ciphertext[0] ^= 1;
    assert_ne!(
        key.decapsulate(&ciphertext).unwrap().as_bytes(),
        shared.as_bytes()
    );
    assert!(matches!(
        key.decapsulate(&ciphertext[..1567]),
        Err(CryptoError::InvalidCiphertextLength)
    ));
    assert!(matches!(
        encapsulate(&[255; 1568], &mut VectorRandom(&[])),
        Err(CryptoError::InvalidEncapsulationKey)
    ));
    assert!(matches!(
        encapsulate(&key.encapsulation_key(), &mut VectorRandom(&[])),
        Err(CryptoError::EntropyFailure)
    ));
    assert!(matches!(
        DecapsulationKey::generate(&mut VectorRandom(&[])),
        Err(CryptoError::EntropyFailure)
    ));
}

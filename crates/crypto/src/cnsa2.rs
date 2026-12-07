//! Application primitives selected by the CNSA 2.0 parameter profile.
use super::{CryptoError, TryCryptoRng, check_message, verify_ml_dsa};
use aevotum_core::registry::{ML_DSA_87, ML_KEM_1024};
use ml_dsa::{Keypair, MlDsa87};
use ml_kem::{Decapsulate, Generate, KeyExport, MlKem1024};
use sha2::{Digest, Sha384};
use zeroize::Zeroizing;

pub fn sha384(bytes: &[u8]) -> [u8; 48] {
    Sha384::digest(bytes).into()
}

pub fn verify_signature(
    public_key: &[u8],
    message: &[u8],
    context: &[u8],
    signature: &[u8],
) -> Result<(), CryptoError> {
    check_message(message.len(), context.len())?;
    if public_key.len() != ML_DSA_87.public_key_bytes {
        return Err(CryptoError::InvalidKeyLength);
    }
    if signature.len() != ML_DSA_87.signature_bytes {
        return Err(CryptoError::InvalidSignatureLength);
    }
    verify_ml_dsa::<MlDsa87>(public_key, message, context, signature)
}

/// An ML-DSA-87 application signing key. Callers supply entropy and signature context.
pub struct SigningKey(ml_dsa::SigningKey<MlDsa87>);
impl SigningKey {
    pub fn from_seed(seed: &[u8]) -> Result<Self, CryptoError> {
        let seed = Zeroizing::new(
            ml_dsa::Seed::try_from(seed).map_err(|_| CryptoError::InvalidSecretKeyLength)?,
        );
        Ok(Self(ml_dsa::SigningKey::from_seed(&seed)))
    }
    pub fn generate<R: TryCryptoRng + ?Sized>(rng: &mut R) -> Result<Self, CryptoError> {
        ml_dsa::SigningKey::try_generate_from_rng(rng)
            .map(Self)
            .map_err(|_| CryptoError::EntropyFailure)
    }
    pub fn public_key(&self) -> Vec<u8> {
        self.0.verifying_key().encode().to_vec()
    }
    pub fn sign_with_rng<R: TryCryptoRng + ?Sized>(
        &self,
        message: &[u8],
        context: &[u8],
        rng: &mut R,
    ) -> Result<Vec<u8>, CryptoError> {
        check_message(message.len(), context.len())?;
        self.0
            .expanded_key()
            .sign_randomized(message, context, rng)
            .map(|s| s.encode().to_vec())
            .map_err(|_| CryptoError::ProviderFailure)
    }
}

/// The 32-byte KEM output. The host protocol provides authentication and key confirmation.
pub struct SharedSecret(Zeroizing<ml_kem::SharedKey>);
impl SharedSecret {
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_slice()
    }
}

pub struct DecapsulationKey(ml_kem::DecapsulationKey1024);
impl DecapsulationKey {
    pub fn generate<R: TryCryptoRng + ?Sized>(rng: &mut R) -> Result<Self, CryptoError> {
        ml_kem::DecapsulationKey1024::try_generate_from_rng(rng)
            .map(Self)
            .map_err(|_| CryptoError::EntropyFailure)
    }
    /// FIPS 203 compact secret encoding, d || z.
    pub fn from_seed(seed: &[u8]) -> Result<Self, CryptoError> {
        let seed = Zeroizing::new(
            ml_kem::Seed::try_from(seed).map_err(|_| CryptoError::InvalidSecretKeyLength)?,
        );
        Ok(Self(ml_kem::DecapsulationKey1024::from_seed(*seed)))
    }
    pub fn encapsulation_key(&self) -> Vec<u8> {
        self.0.encapsulation_key().to_bytes().to_vec()
    }
    /// Correctly sized invalid ciphertexts follow the provider's FIPS 203 implicit rejection.
    pub fn decapsulate(&self, ciphertext: &[u8]) -> Result<SharedSecret, CryptoError> {
        let ciphertext = <&ml_kem::Ciphertext<MlKem1024>>::try_from(ciphertext)
            .map_err(|_| CryptoError::InvalidCiphertextLength)?;
        Ok(SharedSecret(Zeroizing::new(self.0.decapsulate(ciphertext))))
    }
}

/// Validate the encoded key before obtaining fresh randomness from the caller.
pub fn encapsulate<R: TryCryptoRng + ?Sized>(
    public_key: &[u8],
    rng: &mut R,
) -> Result<(Vec<u8>, SharedSecret), CryptoError> {
    if public_key.len() != ML_KEM_1024.encapsulation_key_bytes {
        return Err(CryptoError::InvalidKeyLength);
    }
    let bytes = public_key
        .try_into()
        .map_err(|_| CryptoError::InvalidKeyLength)?;
    let key = ml_kem::EncapsulationKey1024::new(bytes)
        .map_err(|_| CryptoError::InvalidEncapsulationKey)?;
    let mut m = Zeroizing::new(ml_kem::B32::default());
    rng.try_fill_bytes(m.as_mut_slice())
        .map_err(|_| CryptoError::EntropyFailure)?;
    let (ciphertext, shared) = key.encapsulate_deterministic(&m);
    Ok((ciphertext.to_vec(), SharedSecret(Zeroizing::new(shared))))
}

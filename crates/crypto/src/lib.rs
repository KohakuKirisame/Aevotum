//! Bounded pure-message ML-DSA-65 and SLH-DSA-SHA2-192s primitives.
//!
//! Successful verification establishes a signature under the supplied public
//! key, message and context. It does not establish a policy or ledger authority.

use std::fmt;

#[cfg(feature = "cnsa2")]
pub mod cnsa2;

use aevotum_core::{
    CanonicalIntent, KEY_POP_CONTEXT, KeyPop, MAX_INTENT_BYTES, SIGNING_CONTEXT, Suite,
};
use ml_dsa::{Keypair as _, MlDsa65};
use slh_dsa::Sha2_192s;
use zeroize::Zeroizing;

pub use rand_core::{TryCryptoRng, TryRng};

pub const MAX_MESSAGE_BYTES: usize = MAX_INTENT_BYTES;
pub const MAX_CONTEXT_BYTES: usize = 255;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CryptoError {
    UnknownSuite,
    ResourceLimit,
    InvalidContextLength,
    InvalidKeyLength,
    InvalidSignatureLength,
    InvalidSecretKeyLength,
    InvalidEncapsulationKey,
    InvalidCiphertextLength,
    SignatureInvalid,
    KeyMismatch,
    EntropyFailure,
    ProviderFailure,
    InvalidMessageEncoding,
}

impl CryptoError {
    pub const fn code(self) -> &'static str {
        match self {
            Self::UnknownSuite => "UNKNOWN_SUITE",
            Self::ResourceLimit => "RESOURCE_LIMIT",
            Self::InvalidContextLength => "INVALID_CONTEXT_LENGTH",
            Self::InvalidKeyLength => "INVALID_KEY_LENGTH",
            Self::InvalidSignatureLength => "INVALID_SIGNATURE_LENGTH",
            Self::InvalidEncapsulationKey => "INVALID_ENCAPSULATION_KEY",
            Self::InvalidCiphertextLength => "INVALID_CIPHERTEXT_LENGTH",
            Self::InvalidSecretKeyLength => "INVALID_SECRET_KEY_LENGTH",
            Self::SignatureInvalid => "SIGNATURE_INVALID",
            Self::KeyMismatch => "KEY_MISMATCH",
            Self::EntropyFailure => "ENTROPY_FAILURE",
            Self::ProviderFailure => "PROVIDER_FAILURE",
            Self::InvalidMessageEncoding => "INVALID_MESSAGE_ENCODING",
        }
    }
}

impl fmt::Display for CryptoError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.code())
    }
}
impl std::error::Error for CryptoError {}

fn check_message(message_len: usize, context_len: usize) -> Result<(), CryptoError> {
    if message_len > MAX_MESSAGE_BYTES {
        return Err(CryptoError::ResourceLimit);
    }
    if context_len > MAX_CONTEXT_BYTES {
        return Err(CryptoError::InvalidContextLength);
    }
    Ok(())
}

/// Check the primitive's complete size contract before a foreign adapter copies any bytes.
pub fn check_signature_lengths(
    suite_id: u16,
    key_len: usize,
    message_len: usize,
    context_len: usize,
    signature_len: usize,
) -> Result<Suite, CryptoError> {
    let suite = Suite::try_from(u64::from(suite_id)).map_err(|_| CryptoError::UnknownSuite)?;
    check_message(message_len, context_len)?;
    if key_len != suite.public_key_bytes() {
        return Err(CryptoError::InvalidKeyLength);
    }
    if signature_len != suite.signature_bytes() {
        return Err(CryptoError::InvalidSignatureLength);
    }
    Ok(suite)
}

/// Verify raw standard encodings, without interpreting a policy or state.
pub fn verify(
    suite_id: u16,
    public_key: &[u8],
    message: &[u8],
    context: &[u8],
    signature: &[u8],
) -> Result<(), CryptoError> {
    let suite = check_signature_lengths(
        suite_id,
        public_key.len(),
        message.len(),
        context.len(),
        signature.len(),
    )?;
    match suite {
        Suite::MlDsa65 => verify_ml_dsa::<MlDsa65>(public_key, message, context, signature),
        Suite::SlhDsaSha2_192s => {
            let key = slh_dsa::VerifyingKey::<Sha2_192s>::try_from(public_key)
                .map_err(|_| CryptoError::InvalidKeyLength)?;
            let signature = slh_dsa::Signature::<Sha2_192s>::try_from(signature)
                .map_err(|_| CryptoError::SignatureInvalid)?;
            key.try_verify_with_context(message, context, &signature)
                .map_err(|_| CryptoError::SignatureInvalid)
        }
    }
}

fn verify_ml_dsa<P: ml_dsa::MlDsaParams>(
    public_key: &[u8],
    message: &[u8],
    context: &[u8],
    signature: &[u8],
) -> Result<(), CryptoError> {
    let encoded = ml_dsa::EncodedVerifyingKey::<P>::try_from(public_key)
        .map_err(|_| CryptoError::InvalidKeyLength)?;
    let key = ml_dsa::VerifyingKey::<P>::decode(&encoded);
    let signature =
        ml_dsa::Signature::<P>::try_from(signature).map_err(|_| CryptoError::SignatureInvalid)?;
    if key.verify_with_context(message, context, &signature) {
        Ok(())
    } else {
        Err(CryptoError::SignatureInvalid)
    }
}

/// Verify a signature on complete canonical bytes with the fixed N0 context.
pub fn verify_intent(
    suite_id: u16,
    public_key: &[u8],
    intent: &CanonicalIntent,
    signature: &[u8],
) -> Result<(), CryptoError> {
    verify(
        suite_id,
        public_key,
        intent.as_bytes(),
        SIGNING_CONTEXT,
        signature,
    )
}

pub const fn seed_bytes(suite: Suite) -> usize {
    match suite {
        Suite::MlDsa65 => 32,
        Suite::SlhDsaSha2_192s => 72,
    }
}

/// Explicitly exported secret material. Debug is redacted; owned bytes are
/// zeroized on drop. Callers must protect any copies they make.
pub struct SeedMaterial(Zeroizing<Vec<u8>>);

impl SeedMaterial {
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}
impl fmt::Debug for SeedMaterial {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SeedMaterial([REDACTED])")
    }
}

enum Inner {
    Ml(Box<ml_dsa::SigningKey<MlDsa65>>),
    Slh(Box<slh_dsa::SigningKey<Sha2_192s>>),
}

/// An owned signing key with explicit entropy and seed import/export.
/// No file, network, OS entropy or key-store access occurs in this type.
pub struct SecretKey {
    suite: Suite,
    seed: SeedMaterial,
    inner: Inner,
}

impl fmt::Debug for SecretKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SecretKey")
            .field("suite", &self.suite)
            .finish_non_exhaustive()
    }
}

impl SecretKey {
    /// Generate from a caller-owned cryptographic RNG. Separate calls consume
    /// fresh entropy; an RNG failure never falls back to a deterministic seed.
    pub fn generate<R: TryCryptoRng + ?Sized>(
        suite: Suite,
        rng: &mut R,
    ) -> Result<Self, CryptoError> {
        let mut seed = Zeroizing::new(vec![0u8; seed_bytes(suite)]);
        rng.try_fill_bytes(&mut seed)
            .map_err(|_| CryptoError::EntropyFailure)?;
        Self::from_seed(suite, &seed)
    }

    /// Import 32-byte ML-DSA seed or 72-byte SLH-DSA SK.seed || SK.prf || PK.seed.
    /// These are sensitive seed formats, not expanded private-key encodings.
    pub fn from_seed(suite: Suite, seed: &[u8]) -> Result<Self, CryptoError> {
        if seed.len() != seed_bytes(suite) {
            return Err(CryptoError::InvalidSecretKeyLength);
        }
        let inner = match suite {
            Suite::MlDsa65 => {
                let seed_array = Zeroizing::new(
                    ml_dsa::Seed::try_from(seed)
                        .map_err(|_| CryptoError::InvalidSecretKeyLength)?,
                );
                Inner::Ml(Box::new(ml_dsa::SigningKey::<MlDsa65>::from_seed(
                    &seed_array,
                )))
            }
            Suite::SlhDsaSha2_192s => {
                // This standard seeded keygen helper requires exactly n bytes
                // per argument. The 72-byte check above guarantees all three.
                Inner::Slh(Box::new(
                    slh_dsa::SigningKey::<Sha2_192s>::slh_keygen_internal(
                        &seed[..24],
                        &seed[24..48],
                        &seed[48..],
                    ),
                ))
            }
        };
        Ok(Self {
            suite,
            seed: SeedMaterial(Zeroizing::new(seed.to_vec())),
            inner,
        })
    }

    pub const fn suite(&self) -> Suite {
        self.suite
    }

    pub fn export_seed(&self) -> SeedMaterial {
        SeedMaterial(Zeroizing::new(self.seed.as_bytes().to_vec()))
    }

    pub fn public_key(&self) -> Vec<u8> {
        match &self.inner {
            Inner::Ml(key) => key.verifying_key().encode().to_vec(),
            Inner::Slh(key) => key.verifying_key().to_bytes().to_vec(),
        }
    }

    /// Standard optional deterministic variant, still signing the full message
    /// and explicit context with the pure-message interface.
    pub fn sign_deterministic(
        &self,
        message: &[u8],
        context: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        check_message(message.len(), context.len())?;
        match &self.inner {
            Inner::Ml(key) => key
                .expanded_key()
                .sign_deterministic(message, context)
                .map(|signature| signature.encode().to_vec())
                .map_err(|_| CryptoError::ProviderFailure),
            Inner::Slh(key) => key
                .try_sign_with_context(message, context, None)
                .map(|signature| signature.to_bytes().to_vec())
                .map_err(|_| CryptoError::ProviderFailure),
        }
    }

    /// Randomized signing. Provider/RNG errors are returned without fallback.
    pub fn sign_with_rng<R: TryCryptoRng + ?Sized>(
        &self,
        message: &[u8],
        context: &[u8],
        rng: &mut R,
    ) -> Result<Vec<u8>, CryptoError> {
        check_message(message.len(), context.len())?;
        match &self.inner {
            Inner::Ml(key) => key
                .expanded_key()
                .sign_randomized(message, context, rng)
                .map(|signature| signature.encode().to_vec())
                .map_err(|_| CryptoError::ProviderFailure),
            Inner::Slh(key) => {
                let mut randomizer = Zeroizing::new([0u8; 24]);
                rng.try_fill_bytes(randomizer.as_mut())
                    .map_err(|_| CryptoError::EntropyFailure)?;
                key.try_sign_with_context(message, context, Some(randomizer.as_ref()))
                    .map(|signature| signature.to_bytes().to_vec())
                    .map_err(|_| CryptoError::ProviderFailure)
            }
        }
    }

    pub fn sign_intent_deterministic(
        &self,
        intent: &CanonicalIntent,
    ) -> Result<Vec<u8>, CryptoError> {
        self.sign_deterministic(intent.as_bytes(), SIGNING_CONTEXT)
    }

    pub fn sign_key_pop_deterministic(&self, pop: &KeyPop) -> Result<Vec<u8>, CryptoError> {
        if pop.key.suite != self.suite || pop.key.public_key != self.public_key() {
            return Err(CryptoError::KeyMismatch);
        }
        let expected = aevotum_core::key_id(self.suite, &pop.key.public_key)
            .map_err(|_| CryptoError::KeyMismatch)?;
        if pop.key.key_id != expected {
            return Err(CryptoError::KeyMismatch);
        }
        let message =
            aevotum_core::encode_key_pop(pop).map_err(|_| CryptoError::InvalidMessageEncoding)?;
        self.sign_deterministic(&message, KEY_POP_CONTEXT)
    }
}

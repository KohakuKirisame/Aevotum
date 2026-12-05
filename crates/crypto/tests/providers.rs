use aevotum_core::*;
use aevotum_crypto::{
    CryptoError, MAX_MESSAGE_BYTES, SecretKey, TryCryptoRng, TryRng, seed_bytes, verify,
    verify_intent,
};

fn roundtrip(suite: Suite) {
    let key = SecretKey::generate(suite, &mut getrandom::SysRng).unwrap();
    let public = key.public_key();
    let seed = key.export_seed();
    assert_eq!(seed.as_bytes().len(), seed_bytes(suite));
    assert_eq!(format!("{seed:?}"), "SeedMaterial([REDACTED])");
    assert!(!format!("{key:?}").contains("seed"));
    let imported = SecretKey::from_seed(suite, seed.as_bytes()).unwrap();
    assert_eq!(imported.public_key(), public);
    assert_eq!(public.len(), suite.public_key_bytes());

    let message = b"full message, not its digest";
    let signature = key.sign_deterministic(message, SIGNING_CONTEXT).unwrap();
    assert_eq!(signature.len(), suite.signature_bytes());
    assert_eq!(
        imported
            .sign_deterministic(message, SIGNING_CONTEXT)
            .unwrap(),
        signature
    );
    assert_eq!(
        verify(suite as u16, &public, message, SIGNING_CONTEXT, &signature),
        Ok(())
    );
    assert_eq!(
        verify(
            suite as u16,
            &public,
            b"changed",
            SIGNING_CONTEXT,
            &signature
        ),
        Err(CryptoError::SignatureInvalid)
    );
    assert_eq!(
        verify(suite as u16, &public, message, KEY_POP_CONTEXT, &signature),
        Err(CryptoError::SignatureInvalid)
    );
    let mut wrong_key = public.clone();
    wrong_key[0] ^= 1;
    assert_eq!(
        verify(
            suite as u16,
            &wrong_key,
            message,
            SIGNING_CONTEXT,
            &signature
        ),
        Err(CryptoError::SignatureInvalid)
    );
    let mut wrong_signature = signature.clone();
    wrong_signature[0] ^= 1;
    assert_eq!(
        verify(
            suite as u16,
            &public,
            message,
            SIGNING_CONTEXT,
            &wrong_signature
        ),
        Err(CryptoError::SignatureInvalid)
    );
    assert_eq!(
        verify(
            suite as u16,
            &public,
            message,
            SIGNING_CONTEXT,
            &signature[..signature.len() - 1]
        ),
        Err(CryptoError::InvalidSignatureLength)
    );
    assert_eq!(
        verify(
            suite as u16,
            &public[..public.len() - 1],
            message,
            SIGNING_CONTEXT,
            &signature
        ),
        Err(CryptoError::InvalidKeyLength)
    );
    assert_eq!(
        verify(suite as u16, &public, message, &[0; 256], &signature),
        Err(CryptoError::InvalidContextLength)
    );
    assert_eq!(
        verify(
            suite as u16,
            &public,
            &vec![0; MAX_MESSAGE_BYTES + 1],
            SIGNING_CONTEXT,
            &signature
        ),
        Err(CryptoError::ResourceLimit)
    );
    assert_eq!(
        key.sign_deterministic(message, &[0; 256]),
        Err(CryptoError::InvalidContextLength)
    );
    assert_eq!(
        key.sign_deterministic(&vec![0; MAX_MESSAGE_BYTES + 1], SIGNING_CONTEXT),
        Err(CryptoError::ResourceLimit)
    );

    for context in [&[][..], &[42; 255]] {
        let signature = key.sign_deterministic(&[], context).unwrap();
        assert_eq!(
            verify(suite as u16, &public, &[], context, &signature),
            Ok(())
        );
    }
    let randomized = key
        .sign_with_rng(message, SIGNING_CONTEXT, &mut getrandom::SysRng)
        .unwrap();
    assert_ne!(randomized, signature);
    assert_eq!(
        verify(suite as u16, &public, message, SIGNING_CONTEXT, &randomized),
        Ok(())
    );
    assert!(matches!(
        key.sign_with_rng(message, SIGNING_CONTEXT, &mut FailedRng),
        Err(CryptoError::ProviderFailure | CryptoError::EntropyFailure)
    ));
    assert!(matches!(
        SecretKey::generate(suite, &mut FailedRng),
        Err(CryptoError::EntropyFailure)
    ));
}

#[test]
fn ml_dsa65_real_roundtrip_and_negative_boundaries() {
    roundtrip(Suite::MlDsa65);
}

#[test]
fn slh_dsa192s_real_roundtrip_and_negative_boundaries() {
    std::thread::Builder::new()
        .stack_size(8 * 1024 * 1024)
        .spawn(|| roundtrip(Suite::SlhDsaSha2_192s))
        .unwrap()
        .join()
        .unwrap();
}

#[test]
fn malformed_inputs_are_rejected_before_provider_work() {
    for suite in [Suite::MlDsa65, Suite::SlhDsaSha2_192s] {
        for length in [0, seed_bytes(suite) - 1, seed_bytes(suite) + 1] {
            assert!(matches!(
                SecretKey::from_seed(suite, &vec![0; length]),
                Err(CryptoError::InvalidSecretKeyLength)
            ));
        }
        assert_eq!(
            verify(
                suite as u16,
                &vec![0; suite.public_key_bytes()],
                b"m",
                b"c",
                &vec![0; suite.signature_bytes()]
            ),
            Err(CryptoError::SignatureInvalid)
        );
    }
    assert_eq!(
        verify(0, &[], &[], &[], &[]),
        Err(CryptoError::UnknownSuite)
    );
    assert_eq!(
        verify(3, &[], &[], &[], &[]),
        Err(CryptoError::UnknownSuite)
    );
}

#[test]
fn canonical_intent_and_key_pop_use_distinct_full_messages() {
    let suite = Suite::MlDsa65;
    let key = SecretKey::generate(suite, &mut getrandom::SysRng).unwrap();
    let subject = SubjectId::from_bytes([1; 48]);
    let intent = encode_intent(&Intent {
        protocol_version: 1,
        purpose: Purpose::RecoveryComplete,
        context: ChainContext {
            chain_id: [2; 32],
            genesis_digest: Digest::from_bytes([3; 48]),
            registry_version: 1,
            registry_digest: registry_digest().unwrap(),
        },
        authorization_refs: vec![],
        valid_from_height: 20,
        expires_at_height: u64::MAX,
        fee_payer: Some(subject),
        exact_fee: 3,
        payload: Payload::RecoveryComplete(RecoveryComplete {
            subject_id: subject,
            begin_intent_id: IntentId::from_bytes([4; 48]),
            old_auth_epoch: 0,
            consumed_recovery_seq: 0,
            target_digest: Digest::from_bytes([5; 48]),
        }),
    })
    .unwrap();
    let signature = key.sign_intent_deterministic(&intent).unwrap();
    assert_eq!(
        verify_intent(suite as u16, &key.public_key(), &intent, &signature),
        Ok(())
    );
    assert_eq!(
        verify(
            suite as u16,
            &key.public_key(),
            intent.id().as_bytes(),
            SIGNING_CONTEXT,
            &signature
        ),
        Err(CryptoError::SignatureInvalid)
    );
    let public = key.public_key();
    let mut pop = KeyPop {
        context: intent.intent().context.clone(),
        subject_id: subject,
        operation_id: Digest::from_bytes(*intent.id().as_bytes()),
        target_digest: Digest::from_bytes([6; 48]),
        target_role: AuthorityPurpose::Recovery,
        participant_id: [7; 32],
        key: KeyRequirement {
            suite,
            key_id: key_id(suite, &public).unwrap(),
            public_key: public,
        },
    };
    let pop_signature = key.sign_key_pop_deterministic(&pop).unwrap();
    assert_eq!(
        verify(
            suite as u16,
            &key.public_key(),
            &encode_key_pop(&pop).unwrap(),
            KEY_POP_CONTEXT,
            &pop_signature
        ),
        Ok(())
    );
    assert_eq!(
        verify(
            suite as u16,
            &key.public_key(),
            &encode_key_pop(&pop).unwrap(),
            SIGNING_CONTEXT,
            &pop_signature
        ),
        Err(CryptoError::SignatureInvalid)
    );
    pop.key.public_key[0] ^= 1;
    assert_eq!(
        key.sign_key_pop_deterministic(&pop),
        Err(CryptoError::KeyMismatch)
    );
}

struct FailedRng;
impl TryRng for FailedRng {
    type Error = std::io::Error;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Err(std::io::Error::other("injected entropy failure"))
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        Err(std::io::Error::other("injected entropy failure"))
    }
    fn try_fill_bytes(&mut self, _: &mut [u8]) -> Result<(), Self::Error> {
        Err(std::io::Error::other("injected entropy failure"))
    }
}
impl TryCryptoRng for FailedRng {}

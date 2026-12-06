//! Release-mode timings on a fixed PUBLIC SYNTHETIC canonical BEGIN and fixture keys.
use aevotum_sdk::{
    core::*,
    signing::{CryptoError, SecretKey},
    verify_signature,
};
use std::{error::Error, time::Instant};

const MESSAGE: &[u8] = include_bytes!("../../policy/tests/fixtures/transitions/begin.cbor");
const CREATE: &[u8] = include_bytes!("../../policy/tests/fixtures/create.cbor");
const SAMPLES: usize = 7;

struct Component {
    key: SecretKey,
    public: Vec<u8>,
}
fn measure(
    label: &str,
    components: &[Component],
    intent: &CanonicalIntent,
) -> Result<(), Box<dyn Error>> {
    let sign = || {
        components
            .iter()
            .map(|c| c.key.sign_intent_deterministic(intent))
            .collect::<Result<Vec<_>, _>>()
    };
    let verify = |signatures: &[Vec<u8>]| {
        for (c, sig) in components.iter().zip(signatures) {
            verify_signature(
                c.key.suite() as u16,
                &c.public,
                intent.as_bytes(),
                SIGNING_CONTEXT,
                sig,
            )?;
        }
        Ok::<(), CryptoError>(())
    };
    for sample in 0..=SAMPLES {
        let start = Instant::now();
        let mut signatures = sign()?;
        let sign_ns = start.elapsed().as_nanos();
        let start = Instant::now();
        verify(&signatures)?;
        let verify_ns = start.elapsed().as_nanos();
        let signature_bytes: usize = signatures.iter().map(Vec::len).sum();
        // Keep the correct key and message, invalidate only the last component.
        signatures.last_mut().expect("nonempty fixture group")[0] ^= 1;
        let start = Instant::now();
        let rejected = verify(&signatures);
        let invalid_verify_ns = start.elapsed().as_nanos();
        if rejected != Err(CryptoError::SignatureInvalid) {
            return Err("invalid signature control did not reach provider rejection".into());
        }
        if sample != 0 {
            println!(
                "{{\"group\":\"{label}\",\"sample\":{sample},\"components\":{},\"intent_id\":\"{}\",\"message_bytes\":{},\"signature_bytes\":{signature_bytes},\"sign_ns\":{sign_ns},\"verify_ns\":{verify_ns},\"invalid_verify_ns\":{invalid_verify_ns}}}",
                components.len(),
                intent.id(),
                intent.as_bytes().len()
            );
        }
    }
    Ok(())
}
fn main() -> Result<(), Box<dyn Error>> {
    let intent = decode_intent(MESSAGE)?;
    let creation = decode_intent(CREATE)?;
    let Payload::Create(account) = &creation.intent().payload else {
        return Err("expected fixture CREATE".into());
    };
    let mut keys = Vec::new();
    for (i, registered) in account
        .recovery_descriptor
        .recovery_policy
        .participants
        .iter()
        .take(2)
        .flat_map(|member| &member.all_of)
        .enumerate()
    {
        // Public test seeds 12–15 are the two members in generate_policy_fixtures.
        let key = SecretKey::from_seed(
            registered.suite,
            &vec![12 + i as u8; aevotum_sdk::signing::seed_bytes(registered.suite)],
        )?;
        let public = key.public_key();
        if public != registered.public_key {
            return Err("unexpected synthetic public key".into());
        }
        keys.push(Component { key, public });
    }
    measure("ml-dsa-65", &keys[..1], &intent)?;
    measure("slh-dsa-sha2-192s", &keys[1..2], &intent)?;
    measure("one-dual-member", &keys[..2], &intent)?;
    measure("two-dual-members", &keys, &intent)
}

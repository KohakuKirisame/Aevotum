use aevotum_sdk::{check_signature_lengths, core, evidence, verify_signature};
use js_sys::{Object, Reflect, Uint8Array};
use wasm_bindgen::prelude::*;

#[wasm_bindgen(module = "/src/host.js")]
extern "C" {
    #[wasm_bindgen(js_name = byteLength)]
    fn byte_length(input: &JsValue) -> f64;
    #[wasm_bindgen(js_name = copySource)]
    fn copy_source(input: &JsValue, memory: &JsValue) -> Uint8Array;
    fn failure(stage: &str, code: &str) -> JsValue;
    #[wasm_bindgen(js_name = intentView)]
    fn intent_view(
        bytes: &[u8],
        id: &[u8],
        diagnostic: &str,
        from: u64,
        until: u64,
        fee: u64,
    ) -> JsValue;
}

type Result<T> = std::result::Result<T, JsValue>;

// The JS intrinsic returns the real byte length, possibly larger than wasm32::usize.
// Saturation preserves every comparison against the much smaller protocol caps.
struct Input<'a> {
    value: &'a JsValue,
    len: usize,
}

impl<'a> Input<'a> {
    fn new(value: &'a JsValue) -> Result<Self> {
        let n = byte_length(value);
        if n < 0.0 {
            return Err(failure("boundary", "INVALID_BYTES"));
        }
        Ok(Self {
            value,
            len: n as usize,
        })
    }

    fn bounded(&self, maximum: usize, stage: &str) -> Result<Vec<u8>> {
        if self.len > maximum {
            return Err(failure(stage, "RESOURCE_LIMIT"));
        }
        Ok(self.copy())
    }

    // Only call after a bound or exact length check.
    fn copy(&self) -> Vec<u8> {
        self.source().to_vec()
    }

    fn source(&self) -> Uint8Array {
        copy_source(self.value, &wasm_bindgen::memory())
    }

    fn digest(&self) -> Option<core::Digest> {
        if self.len != 48 {
            return None;
        }
        let mut bytes = [0; 48];
        copy_source(self.value, &wasm_bindgen::memory()).copy_to(&mut bytes);
        Some(core::Digest::from_bytes(bytes))
    }
}

fn suite_id(id: &JsValue) -> Result<u16> {
    let n = id
        .as_f64()
        .filter(|n| n.fract() == 0.0 && (0.0..=u16::MAX as f64).contains(n));
    n.map(|n| n as u16)
        .ok_or_else(|| failure("boundary", "INVALID_SUITE_ID"))
}

fn unsigned(value: JsValue) -> Result<u64> {
    if !value.is_bigint() {
        return Err(failure("boundary", "INVALID_U64_TYPE"));
    }
    // wasm-bindgen TryFrom verifies the original bigint equals the round-tripped u64.
    u64::try_from(value).map_err(|_| failure("boundary", "U64_OUT_OF_RANGE"))
}

#[wasm_bindgen(js_name = validateCbor)]
pub fn validate_cbor(input: JsValue) -> Result<()> {
    let bytes = Input::new(&input)?.bounded(core::MAX_INTENT_BYTES, "format")?;
    core::validate_cbor(&bytes).map_err(|e| failure("format", e.code()))
}

#[wasm_bindgen(js_name = inspectIntent)]
pub fn inspect_intent(input: JsValue) -> Result<JsValue> {
    let bytes = Input::new(&input)?.bounded(core::MAX_INTENT_BYTES, "format")?;
    let message = core::decode_intent(&bytes).map_err(|e| failure("format", e.code()))?;
    let intent = message.intent();
    let diagnostic = message
        .to_diagnostic_json()
        .map_err(|e| failure("format", e.code()))?;
    Ok(intent_view(
        message.as_bytes(),
        message.id().as_bytes(),
        &diagnostic,
        intent.valid_from_height,
        intent.expires_at_height,
        intent.exact_fee,
    ))
}

#[wasm_bindgen(js_name = keyId)]
pub fn key_id(id: JsValue, public_key: JsValue) -> Result<Vec<u8>> {
    let suite = core::Suite::try_from(u64::from(suite_id(&id)?))
        .map_err(|e| failure("digest", e.code()))?;
    let key = Input::new(&public_key)?;
    if key.len != suite.public_key_bytes() {
        return Err(failure("digest", "INVALID_KEY_LENGTH"));
    }
    core::key_id(suite, &key.copy())
        .map(|id| id.as_bytes().to_vec())
        .map_err(|e| failure("digest", e.code()))
}

#[wasm_bindgen(js_name = registryDigest)]
pub fn registry_digest() -> Result<Vec<u8>> {
    core::registry_digest()
        .map(|d| d.as_bytes().to_vec())
        .map_err(|e| failure("digest", e.code()))
}

#[wasm_bindgen(js_name = genesisDigests)]
pub fn genesis_digests(input: JsValue) -> Result<Object> {
    let bytes = Input::new(&input)?.bounded(core::MAX_INTENT_BYTES, "format")?;
    let genesis = core::decode_genesis(&bytes).map_err(|e| failure("format", e.code()))?;
    let c = &genesis.bootstrap;
    let err = |e: core::Error| failure("digest", e.code());
    let subject =
        core::subject_id(&genesis.chain_id, &c.creation_salt, &c.payment_policy).map_err(err)?;
    let commitment = core::recovery_commitment(&genesis.chain_id, subject, &c.recovery_descriptor)
        .map_err(err)?;
    let target = core::target_digest(
        subject,
        0,
        &c.payment_policy,
        &c.recovery_descriptor,
        commitment,
    )
    .map_err(err)?;
    let result = Object::new();
    for (name, value) in [
        (
            "genesis",
            *core::genesis_digest(&genesis).map_err(err)?.as_bytes(),
        ),
        ("subject", *subject.as_bytes()),
        (
            "paymentPolicy",
            *core::policy_digest(&c.payment_policy)
                .map_err(err)?
                .as_bytes(),
        ),
        (
            "recoveryPolicy",
            *core::policy_digest(&c.recovery_descriptor.recovery_policy)
                .map_err(err)?
                .as_bytes(),
        ),
        ("recoveryCommitment", *commitment.as_bytes()),
        ("target", *target.as_bytes()),
    ] {
        Reflect::set(&result, &name.into(), &Uint8Array::from(value.as_slice()))?;
    }
    Ok(result)
}

#[wasm_bindgen(js_name = verifySignature)]
pub fn verify_primitive(
    id: JsValue,
    key: JsValue,
    message: JsValue,
    context: JsValue,
    signature: JsValue,
) -> Result<bool> {
    let id = suite_id(&id)?;
    let key = Input::new(&key)?;
    let message = Input::new(&message)?;
    let context = Input::new(&context)?;
    let signature = Input::new(&signature)?;
    let err = |e: aevotum_sdk::CryptoError| failure("signature", e.code());
    check_signature_lengths(id, key.len, message.len, context.len, signature.len).map_err(err)?;
    // Snapshot every alias of this instance before the first Rust allocation can grow it.
    let [key, message, context, signature] =
        [key, message, context, signature].map(|input| input.source());
    verify_signature(
        id,
        &key.to_vec(),
        &message.to_vec(),
        &context.to_vec(),
        &signature.to_vec(),
    )
    .map_err(err)?;
    Ok(true)
}

#[wasm_bindgen(js_name = verifyEvidence)]
pub fn verify_evidence(
    input: JsValue,
    trusted_genesis: JsValue,
    event_count: JsValue,
    height: JsValue,
    execution_digest: JsValue,
) -> Result<String> {
    let input = Input::new(&input)?;
    let (anchor, endpoint) = checkpoint(trusted_genesis, event_count, height, execution_digest)?;
    let bytes;
    let admitted = if input.len > evidence::MAX_BUNDLE_BYTES {
        evidence::ReportInput::TooLarge
    } else {
        bytes = input.copy();
        evidence::ReportInput::Bytes(&bytes)
    };
    Ok(evidence::VerificationReport::from_parts(admitted, anchor, endpoint).to_json())
}

// A worker can discard a known oversize input before structured cloning. All report
// fields and error precedence still come from the same native verifier.
#[wasm_bindgen(js_name = oversizedEvidenceReport)]
pub fn oversized_evidence_report(
    trusted_genesis: JsValue,
    event_count: JsValue,
    height: JsValue,
    execution_digest: JsValue,
) -> Result<String> {
    let (anchor, endpoint) = checkpoint(trusted_genesis, event_count, height, execution_digest)?;
    Ok(
        evidence::VerificationReport::from_parts(evidence::ReportInput::TooLarge, anchor, endpoint)
            .to_json(),
    )
}

fn checkpoint(
    trusted_genesis: JsValue,
    event_count: JsValue,
    height: JsValue,
    execution_digest: JsValue,
) -> Result<(Option<core::Digest>, Option<evidence::ExpectedEndpoint>)> {
    let anchor = Input::new(&trusted_genesis)?.digest();
    let count = unsigned(event_count)?;
    let height = unsigned(height)?;
    let endpoint =
        Input::new(&execution_digest)?
            .digest()
            .map(|digest| evidence::ExpectedEndpoint {
                event_count: count,
                height,
                execution_digest: digest,
            });
    Ok((anchor, endpoint))
}

fn external_descriptor(bytes: Uint8Array) -> Result<aevotum_sdk::client::ExternalCheckpoint> {
    let bad = || failure("anchor", "INVALID_CHECKPOINT");
    std::str::from_utf8(&bytes.to_vec())
        .map_err(|_| bad())?
        .parse()
        .map_err(|_| bad())
}

fn descriptor_source(value: &JsValue) -> Result<Uint8Array> {
    let input = Input::new(value)?;
    if input.len > aevotum_sdk::client::MAX_DESCRIPTOR_BYTES {
        return Err(failure("anchor", "INVALID_CHECKPOINT"));
    }
    Ok(input.source())
}

#[wasm_bindgen(js_name = checkpointCommitment)]
pub fn checkpoint_commitment(descriptor: JsValue) -> Result<Vec<u8>> {
    Ok(external_descriptor(descriptor_source(&descriptor)?)?
        .commitment()
        .0
        .to_vec())
}

#[wasm_bindgen(js_name = verifyAnchoredEvidence)]
pub fn verify_anchored_evidence(
    bundle: JsValue,
    descriptor: JsValue,
    authenticated: JsValue,
) -> Result<String> {
    // Capture admitted aliases before Rust allocations can grow this instance's memory.
    let descriptor = descriptor_source(&descriptor)?;
    let pin = Input::new(&authenticated)?
        .digest()
        .ok_or_else(|| failure("anchor", "ANCHOR_MISMATCH"))?;
    let source = if bundle.is_null() {
        None
    } else {
        let input = Input::new(&bundle)?;
        (input.len <= evidence::MAX_BUNDLE_BYTES).then(|| input.source())
    };
    let checkpoint = external_descriptor(descriptor)?;
    let pin = aevotum_sdk::client::Commitment(*pin.as_bytes());
    checkpoint
        .check(pin)
        .map_err(|e| failure("anchor", e.code()))?;
    let bytes = source.map(|v| v.to_vec());
    let input = bytes.as_deref().map_or(
        evidence::ReportInput::TooLarge,
        evidence::ReportInput::Bytes,
    );
    checkpoint
        .verify(input, pin)
        .map(|report| report.to_json())
        .map_err(|e| failure("anchor", e.code()))
}

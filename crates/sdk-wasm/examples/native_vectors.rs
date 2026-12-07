//! Produce public inputs and native answers using only aevotum-sdk/verify.
use aevotum_sdk::{core::*, evidence, policy, verify_signature};
use serde_json::{Value, json};
use std::{collections::BTreeMap, env, fs, path::Path};

#[path = "native_vectors/authority.rs"]
mod authority;

type TestResult<T> = Result<T, Box<dyn std::error::Error>>;

fn encoding(dir: &Path, name: &str, bytes: &[u8]) -> TestResult<Value> {
    let cbor = validate_cbor(bytes)
        .map(|_| "OK")
        .unwrap_or_else(|e| e.code());
    let expected = match decode_intent(bytes) {
        Ok(m) => {
            assert_eq!(encode_intent(m.intent())?.as_bytes(), bytes);
            json!({"id":m.id().to_string(),"json":m.to_diagnostic_json()?,
                   "from":m.intent().valid_from_height.to_string(),"until":m.intent().expires_at_height.to_string(),
                   "fee":m.intent().exact_fee.to_string()})
        }
        Err(e) => json!({"error":e.code()}),
    };
    fs::write(dir.join(name), bytes)?;
    Ok(json!({"file":name,"cbor":cbor,"inspect":expected}))
}

fn encodings(dir: &Path, fixtures: &Path) -> TestResult<Vec<Value>> {
    let mut cases = Vec::new();
    for (name, file) in [
        ("create", "create.cbor"),
        ("spend", "spend.cbor"),
        ("begin", "begin.cbor"),
        ("complete", "transitions/complete.cbor"),
    ] {
        cases.push(encoding(dir, name, &fs::read(fixtures.join(file))?)?);
    }
    let raw = fs::read(fixtures.join("spend.cbor"))?;
    let mut intent = decode_intent(&raw)?.intent().clone();
    for v in [0, (1 << 53) - 1, 1 << 53, (1 << 53) + 1, u64::MAX] {
        intent.valid_from_height = v;
        intent.expires_at_height = v;
        intent.exact_fee = v;
        cases.push(encoding(
            dir,
            &format!("integer-{v}"),
            encode_intent(&intent)?.as_bytes(),
        )?);
    }
    let mut version = raw.clone();
    assert_eq!(&version[..3], &[0xa9, 0, 1]);
    version[2] = 2;
    let mut domain = raw.clone();
    domain[4] = 1;
    let mut trailing = raw.clone();
    trailing.push(0);
    let at = MAX_INTENT_BYTES - 5;
    let mut bounded = vec![0x5a];
    bounded.extend((at as u32).to_be_bytes());
    bounded.resize(MAX_INTENT_BYTES, 0);
    for (name, bytes) in [
        ("empty", vec![]),
        ("truncated-intent", raw[..raw.len() - 1].to_vec()),
        ("trailing", trailing),
        ("version", version),
        ("domain", domain),
        ("duplicate-field", vec![0xa2, 0, 0, 0, 1]),
        ("noncanonical", vec![0x18, 0]),
        ("depth", [vec![0x81; MAX_DEPTH + 1], vec![0]].concat()),
        ("wide-container", vec![0x9b, 0, 0, 0, 1, 0, 0, 0, 0]),
        ("scalar-u64-max", [vec![0x1b], vec![0xff; 8]].concat()),
        ("at-intent-limit", bounded),
        ("over-intent-limit", vec![0; MAX_INTENT_BYTES + 1]),
    ] {
        cases.push(encoding(dir, name, &bytes)?);
    }
    Ok(cases)
}

fn signatures(dir: &Path, fixtures: &Path) -> TestResult<Value> {
    let encoded = decode_intent(&fs::read(fixtures.join("create.cbor"))?)?;
    let Payload::Create(create) = &encoded.intent().payload else {
        return Err("expected CREATE".into());
    };
    let messages = fs::read(fixtures.join("begin.cbor"))?;
    let witnesses = decode_witnesses(&fs::read(fixtures.join("begin-witnesses.cbor"))?)?;
    let mut cases = Vec::new();
    let mut assets = BTreeMap::<Vec<u8>, String>::new();
    let mut keys = Vec::new();
    for suite in [Suite::MlDsa65, Suite::SlhDsaSha2_192s] {
        let w = witnesses
            .authorization
            .iter()
            .find(|w| w.suite == suite)
            .ok_or("missing witness")?;
        let key = create
            .recovery_descriptor
            .recovery_policy
            .participants
            .iter()
            .flat_map(|m| &m.all_of)
            .find(|k| k.key_id == w.key_id)
            .ok_or("missing public key")?;
        let id = suite as u16;
        let mut bad_message = messages.clone();
        bad_message[0] ^= 1;
        let mut bad_sig = w.signature.clone();
        *bad_sig.last_mut().unwrap() ^= 1;
        let mut bad_key = key.public_key.clone();
        bad_key[0] ^= 1;
        let key_file = format!("key-{id}");
        fs::write(dir.join(&key_file), &key.public_key)?;
        keys.push(
            json!({"id":id,"file":key_file,"digest":key_id(suite,&key.public_key)?.to_string()}),
        );
        let key_bytes = key.public_key.as_slice();
        let sig = w.signature.as_slice();
        let mut long_key = key.public_key.clone();
        long_key.push(0);
        let mut long_sig = w.signature.clone();
        long_sig.push(0);
        let zero_context = [0; 255];
        let long_message = vec![0; MAX_INTENT_BYTES + 1];
        for (case, suite_id, pk, msg, ctx, signature, wanted) in [
            (
                "valid",
                id,
                key_bytes,
                messages.as_slice(),
                SIGNING_CONTEXT,
                sig,
                "OK",
            ),
            (
                "changed-message",
                id,
                key_bytes,
                &bad_message,
                SIGNING_CONTEXT,
                sig,
                "SIGNATURE_INVALID",
            ),
            (
                "changed-key",
                id,
                &bad_key,
                &messages,
                SIGNING_CONTEXT,
                sig,
                "SIGNATURE_INVALID",
            ),
            (
                "changed-signature",
                id,
                key_bytes,
                &messages,
                SIGNING_CONTEXT,
                &bad_sig,
                "SIGNATURE_INVALID",
            ),
            (
                "other-domain",
                id,
                key_bytes,
                &messages,
                KEY_POP_CONTEXT,
                sig,
                "SIGNATURE_INVALID",
            ),
            (
                "empty-context",
                id,
                key_bytes,
                &messages,
                &[],
                sig,
                "SIGNATURE_INVALID",
            ),
            (
                "max-context",
                id,
                key_bytes,
                &messages,
                &zero_context,
                sig,
                "SIGNATURE_INVALID",
            ),
            (
                "long-context",
                id,
                key_bytes,
                &messages,
                &[0; 256],
                sig,
                "INVALID_CONTEXT_LENGTH",
            ),
            (
                "max-message",
                id,
                key_bytes,
                &long_message[..MAX_INTENT_BYTES],
                SIGNING_CONTEXT,
                sig,
                "SIGNATURE_INVALID",
            ),
            (
                "long-message",
                id,
                key_bytes,
                &long_message,
                SIGNING_CONTEXT,
                sig,
                "RESOURCE_LIMIT",
            ),
            (
                "long-key",
                id,
                &long_key,
                &messages,
                SIGNING_CONTEXT,
                sig,
                "INVALID_KEY_LENGTH",
            ),
            (
                "long-signature",
                id,
                key_bytes,
                &messages,
                SIGNING_CONTEXT,
                &long_sig,
                "INVALID_SIGNATURE_LENGTH",
            ),
            (
                "short-key",
                id,
                &key_bytes[1..],
                &messages,
                SIGNING_CONTEXT,
                sig,
                "INVALID_KEY_LENGTH",
            ),
            (
                "short-signature",
                id,
                key_bytes,
                &messages,
                SIGNING_CONTEXT,
                &sig[1..],
                "INVALID_SIGNATURE_LENGTH",
            ),
            (
                "unknown-suite",
                65535,
                key_bytes,
                &messages,
                SIGNING_CONTEXT,
                sig,
                "UNKNOWN_SUITE",
            ),
        ] {
            let result = verify_signature(suite_id, pk, msg, ctx, signature)
                .map(|_| "OK")
                .unwrap_or_else(|e| e.code());
            assert_eq!(result, wanted, "{id}-{case}");
            // Store each distinct byte sequence once, including large public keys and signatures.
            let mut files = Vec::new();
            for bytes in [pk, msg, ctx, signature] {
                let name = match assets.get(bytes) {
                    Some(name) => name.clone(),
                    None => {
                        let name = format!("primitive-{}.bin", assets.len());
                        fs::write(dir.join(&name), bytes)?;
                        assets.insert(bytes.to_vec(), name.clone());
                        name
                    }
                };
                files.push(name);
            }
            cases.push(json!({"name":format!("{id}-{case}"),"suite":suite_id,"files":files,"result":result}));
        }
    }
    Ok(json!({"keys":keys,"cases":cases}))
}

fn genesis_answers(dir: &Path, body: &[u8]) -> TestResult<Value> {
    let g = decode_genesis(body)?;
    assert_eq!(encode_genesis(&g)?, body);
    let c = &g.bootstrap;
    // The independently stored bootstrap also records its subject and recovery commitment.
    assert_eq!(
        subject_id(&g.chain_id, &c.creation_salt, &c.payment_policy)?,
        c.subject_id
    );
    assert_eq!(
        recovery_commitment(&g.chain_id, c.subject_id, &c.recovery_descriptor)?,
        c.recovery_commitment
    );
    fs::write(dir.join("genesis"), body)?;
    Ok(
        json!({"genesis":genesis_digest(&g)?.to_string(),"subject":c.subject_id.to_string(),
        "paymentPolicy":policy_digest(&c.payment_policy)?.to_string(),
        "recoveryPolicy":policy_digest(&c.recovery_descriptor.recovery_policy)?.to_string(),
        "recoveryCommitment":c.recovery_commitment.to_string(),
        "target":target_digest(c.subject_id,0,&c.payment_policy,&c.recovery_descriptor,c.recovery_commitment)?.to_string()}),
    )
}

fn envelope(source: &[u8], journal: &policy::local_log::Journal) -> TestResult<Vec<u8>> {
    let bytes = policy::local_log::encode(
        &journal.genesis,
        &journal.genesis_witnesses,
        &journal.events,
        journal.terminal,
    )?;
    let mut result = source[..evidence::HEADER_BYTES - 4].to_vec();
    result.extend(u32::try_from(bytes.len())?.to_be_bytes());
    result.extend(bytes);
    Ok(result)
}

fn evidence_cases(
    dir: &Path,
    fixtures: &Path,
    preview: &Path,
    formats: &mut Vec<Value>,
) -> TestResult<(Value, Value, Vec<Value>)> {
    use evidence::{ReportInput, VerificationReport};
    use policy::{
        execution::{Command, ExecutionState},
        local_log,
    };
    let catalog: Value = serde_json::from_slice(&fs::read(preview.join("cases.json"))?)?;
    let anchor = catalog["trusted_genesis"].as_str().unwrap();
    let endpoint = catalog["endpoints"]["recovery"].as_str().unwrap();
    let context = evidence::VerificationContext::from_text(anchor, endpoint)?;
    let recovery = fs::read(preview.join("histories/recovery.evidence"))?;
    let old = fs::read(preview.join("histories/pre-freeze.evidence"))?;
    let mut cases = Vec::new();
    let mut save =
        |name: &str, file: &str, bytes: &[u8], anchor: &str, end: &str| -> TestResult<Value> {
            fs::write(dir.join(file), bytes)?;
            let report =
                VerificationReport::from_input(ReportInput::Bytes(bytes), anchor, end).to_json();
            cases.push(
                json!({"name":name,"file":file,"anchor":anchor,"endpoint":end,"report":report}),
            );
            Ok(serde_json::from_str(&report)?)
        };
    for c in catalog["cases"].as_array().unwrap() {
        let name = c["id"].as_str().unwrap();
        let file = format!("{}.evidence", c["input"].as_str().unwrap());
        let bytes = fs::read(preview.join("histories").join(&file))?;
        let actual = save(
            name,
            &file,
            &bytes,
            c["trusted_genesis"].as_str().unwrap(),
            catalog["endpoints"][c["endpoint"].as_str().unwrap()]
                .as_str()
                .unwrap(),
        )?;
        let frozen: Value =
            serde_json::from_slice(&fs::read(preview.join(format!("{name}.json")))?)?;
        assert_eq!(actual, frozen);
    }
    let journal = local_log::decode(&recovery[evidence::HEADER_BYTES..])?;
    let digests = genesis_answers(dir, &journal.genesis)?;
    let mut invalid = journal.clone();
    *invalid.genesis_witnesses.last_mut().unwrap() ^= 1;
    let bad = save(
        "genesis-proof",
        "bad-genesis",
        &envelope(&recovery, &invalid)?,
        anchor,
        endpoint,
    )?;
    assert_eq!(bad["error"]["cause"], "authorization/INVALID_POP");
    invalid = journal.clone();
    invalid.events[7] = local_log::decode(&old[evidence::HEADER_BYTES..])?.events[7].clone();
    let mixed = save(
        "indexed-receipt",
        "mixed",
        &envelope(&recovery, &invalid)?,
        anchor,
        endpoint,
    )?;
    assert_eq!(mixed["error"]["event_index"], "7");
    assert_eq!(mixed["error"]["code"], "EVENT_MISMATCH");
    let mut changed = recovery.clone();
    *changed.last_mut().unwrap() ^= 1;
    assert_eq!(
        save("false-terminal", "tampered", &changed, anchor, endpoint)?["error"]["code"],
        "TERMINAL_MISMATCH"
    );
    let bad_anchor = save(
        "missing-anchor",
        "recovery.evidence",
        &recovery,
        "",
        endpoint,
    )?;
    assert_eq!(bad_anchor["error"]["code"], "INVALID_ANCHOR");
    for (name, end) in [
        ("missing-digest", "0:0:".to_owned()),
        (
            "count-cap",
            format!("1025:31:{}", context.expected_endpoint.execution_digest),
        ),
        (
            "max-count",
            format!(
                "{}:31:{}",
                u64::MAX,
                context.expected_endpoint.execution_digest
            ),
        ),
    ] {
        assert_eq!(
            save(name, "recovery.evidence", &recovery, anchor, &end)?["error"]["code"],
            "INVALID_EXPECTATION"
        );
    }
    // Record independent endpoints from the live reducer before encoding the journal.
    let g = decode_genesis(&journal.genesis)?;
    let registry = policy::Registry::n0_v1()?;
    let verified = policy::verify_genesis(
        &g,
        context.trusted_genesis,
        &decode_witnesses(&journal.genesis_witnesses)?,
        MAX_WITNESSES,
    )?;
    let mut state = ExecutionState::from_genesis(&verified, &registry)?;
    let mut inputs = BTreeMap::new();
    for row in formats.iter() {
        let file = row["file"].as_str().unwrap();
        inputs.insert(fs::read(dir.join(file))?, file.to_owned());
    }
    let authority = authority::histories(
        fixtures,
        &recovery,
        &journal,
        &state,
        &registry,
        |name, bytes| {
            if let Some(file) = inputs.get(bytes) {
                return Ok(file.clone());
            }
            let file = format!("intent-{name}");
            formats.push(encoding(dir, &file, bytes)?);
            inputs.insert(bytes.to_vec(), file.clone());
            Ok(file)
        },
        |name, bytes, end| save(name, name, bytes, anchor, end),
    )?;
    let mut events = Vec::new();
    for h in [(1u64 << 53) - 1, 1u64 << 53, (1u64 << 53) + 1, u64::MAX] {
        let step = state.execute(Command::AdvanceHeight(u128::from(h)), &registry)?;
        events.push(step.receipt);
        state = step.next;
        let summary = state.summary()?;
        let end = evidence::ExpectedEndpoint::from_summary(summary).to_string();
        let log = local_log::encode(
            &journal.genesis,
            &journal.genesis_witnesses,
            &events,
            summary,
        )?;
        let export = evidence::export(&log, context.trusted_genesis)?;
        let name = format!("height-{h}");
        assert_eq!(
            save(&name, &name, export.bytes(), anchor, &end)?["as_of_height"],
            h.to_string()
        );
    }
    for (name, n) in [
        ("at-bundle-limit", evidence::MAX_BUNDLE_BYTES),
        ("over-bundle-limit", evidence::MAX_BUNDLE_BYTES + 1),
    ] {
        let bytes = vec![0; n];
        let report = VerificationReport::from_input(ReportInput::Bytes(&bytes), anchor, endpoint);
        cases.push(json!({"name":name,"zeroBytes":n,"anchor":anchor,"endpoint":endpoint,"report":report.to_json()}));
    }
    Ok((json!(cases), digests, authority))
}

fn main() -> TestResult<()> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    if args.len() != 2 {
        return Err("usage: native_vectors <new directory> <preview directory>".into());
    }
    let dir = Path::new(&args[0]);
    fs::create_dir(dir)?;
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("../policy/tests/fixtures");
    let mut formats = encodings(dir, &fixtures)?;
    let primitive = signatures(dir, &fixtures)?;
    let (evidence, genesis, authority) =
        evidence_cases(dir, &fixtures, Path::new(&args[1]), &mut formats)?;
    let manifest = json!({"encodings":formats,"primitive":primitive,"evidence":evidence,"authority":authority,"genesis":genesis,
        "registry":registry_digest()?.to_string(),"maxIntent":MAX_INTENT_BYTES,"maxBundle":evidence::MAX_BUNDLE_BYTES});
    fs::write(dir.join("matrix.json"), serde_json::to_vec(&manifest)?)?;
    Ok(())
}

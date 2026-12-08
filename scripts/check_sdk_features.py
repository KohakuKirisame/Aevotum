#!/usr/bin/env python3
"""Check SDK exports and dependency boundaries from an isolated consumer."""

import hashlib
import itertools
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import tomllib

from dev import ROOT, rust_environment

FEATURES = ("verify", "signing", "agreements", "client", "cnsa2")
EXPORTS = {
    "cnsa2": "cnsa2",
    "policy": "verify",
    "evidence": "verify",
    "request": "verify",
    "signing": "signing",
    "agreements": "agreements",
    "client": "client",
    "verify_signature": "verify",
    "check_signature_lengths": "verify",
    "verify_intent_signature": "verify",
    "CryptoError": "verify",
}
FORBIDDEN_PRODUCTS = {"aevotum-n1", "aevotum-node", "aevotum-vault", "aevotum-scanner", "aevotum-cli",
                      "aevotum-vault-desktop", "tauri", "tauri-runtime", "wry", "rfd"}
CORE_DEPENDENCIES = {
    "minicbor", "sha3", "digest", "crypto-common", "hybrid-array", "typenum",
    "keccak", "cfg-if", "cpufeatures", "libc", "sponge-cursor",
}
CRYPTO_DEPENDENCIES = {
    "autocfg", "base64ct", "block-buffer", "cmov", "const-oid", "ctutils", "der",
    "hmac", "ml-dsa", "module-lattice", "num-traits", "pkcs8", "proc-macro2",
    "quote", "rand_core", "sha2", "shake", "signature", "slh-dsa", "spki", "syn",
    "unicode-ident", "zerocopy", "zerocopy-derive", "zeroize",
}


def main():
    env = rust_environment()
    env["RUSTUP_TOOLCHAIN"] = tomllib.loads(
        (ROOT / "rust-toolchain.toml").read_text()
    )["toolchain"]["channel"]
    env["CARGO_TARGET_DIR"] = str(ROOT / "target" / "sdk-feature-matrix")
    cargo = shutil.which("cargo", path=env["PATH"])
    if not cargo:
        raise SystemExit("Cargo missing. Run: python3 scripts/bootstrap.py")
    sdk_manifest = ROOT / "crates" / "sdk" / "Cargo.toml"
    defined = set(tomllib.loads(sdk_manifest.read_text())["features"]) - {"default"}
    if defined != set(FEATURES):
        raise SystemExit("Update the SDK matrix contract for the declared features.")

    profiles = [None]
    for size in range(len(FEATURES) + 1):
        profiles.extend(itertools.combinations(FEATURES, size))
    results = []
    rejected_exports = 0

    with tempfile.TemporaryDirectory(prefix="aevotum-sdk-consumer-") as temporary:
        consumer = Path(temporary)
        (consumer / "src").mkdir()
        fixtures = consumer / "public-signatures"
        fixture_run = subprocess.run(
            [cargo, "run", "--quiet", "--offline", "--locked", "-p", "aevotum-crypto",
             "--example", "signatures", "--", str(fixtures)],
            cwd=ROOT, env=env, text=True, capture_output=True, timeout=120,
        )
        if fixture_run.returncode:
            raise SystemExit(f"Public signature fixture generation failed\n{fixture_run.stderr}")
        manifest = consumer / "Cargo.toml"
        source = consumer / "src" / "main.rs"

        def invoke(*args):
            return subprocess.run(
                [cargo, *args, "--manifest-path", str(manifest)],
                cwd=consumer, env=env, text=True, capture_output=True, timeout=120,
            )

        for selected in profiles:
            label = "default" if selected is None else ",".join(selected) or "minimal"
            dependency = f"path = {json.dumps(str(sdk_manifest.parent))}"
            if selected is not None:
                dependency += ", default-features = false, features = " + json.dumps(selected)
            manifest.write_text(
                '[package]\nname = "sdk-feature-probe"\nversion = "0.0.0"\nedition = "2024"\n'
                '[workspace]\nresolver = "3"\n'
                f"[dependencies]\naevotum-sdk = {{ {dependency} }}\n"
            )
            active = {"default", "verify"} if selected is None else set(selected)
            if "agreements" in active:
                active.add("verify")
            imports = [name for name, feature in EXPORTS.items() if feature in active]
            program = "".join(f"use aevotum_sdk::{name} as _;\n" for name in imports)
            program += (
                "fn main() {\n"
                "    let _ = aevotum_sdk::core::PROJECT_NAME;\n"
                "    let _ = aevotum_sdk::SDK_VERSION;\n"
                "    let _ = aevotum_sdk::IMPLEMENTATION_STAGE;\n"
                '    exercise_encoding().expect("canonical encoding consumer");\n'
                "}\n"
            )
            example = (ROOT / "crates/sdk/examples/encoding.rs").read_text()
            example = "\n".join(line for line in example.splitlines() if not line.startswith("//!"))
            program += example.replace("fn main()", "fn exercise_encoding()")
            if "client" in active:
                example = (ROOT / "crates/sdk/examples/external_anchor.rs").read_text()
                example = "\n".join(line for line in example.splitlines() if not line.startswith("//!"))
                program += "\nmod anchor_probe {\n" + example.replace("fn main()", "pub fn exercise()") + "\n}\n"
                program = program.replace("    exercise_encoding()", "    anchor_probe::exercise().unwrap();\n    exercise_encoding()", 1)
            if "agreements" in active:
                program = program.replace("    exercise_encoding()", "    let _ = aevotum_sdk::agreements::verify;\n    assert_eq!(aevotum_sdk::agreements::PROFILE, \"agreement-replay-v1\");\n    exercise_encoding()", 1)
            if "verify" in active:
                policy_example = (ROOT / "crates/sdk/examples/authorization.rs").read_text()
                policy_example = "\n".join(line for line in policy_example.splitlines() if not line.startswith("//!"))
                policy_example = policy_example.split("\nfn main()", 1)[0]
                program += "\nmod policy_probe {\n" + policy_example + "\n}\n"
                transition_example = (ROOT / "crates/sdk/examples/transitions.rs").read_text()
                transition_example = "\n".join(line for line in transition_example.splitlines() if not line.startswith("//!"))
                transition_example = transition_example.split("\nfn main()", 1)[0]
                program += "\nmod transition_probe {\n" + transition_example + "\n}\n"
                evidence_example = (ROOT / "crates/sdk/examples/evidence.rs").read_text()
                evidence_example = "\n".join(line for line in evidence_example.splitlines() if not line.startswith("//!"))
                evidence_example = evidence_example.split("\nfn main()", 1)[0]
                program += "\nmod evidence_probe {\n" + evidence_example + "\n}\n"
                fixture_path = json.dumps(str(ROOT / "crates/policy/tests/fixtures"), ensure_ascii=False)
                program = program.replace('    exercise_encoding()', f'    evidence_probe::exercise_evidence(std::path::Path::new({fixture_path})).unwrap();\n    exercise_encoding()', 1)
                program = program.replace('    exercise_encoding()', f'    transition_probe::exercise_transitions(std::path::Path::new({fixture_path})).unwrap();\n    exercise_encoding()', 1)
                program = program.replace('    exercise_encoding()', f'    policy_probe::exercise_authorization(std::path::Path::new({fixture_path})).unwrap();\n    exercise_encoding()', 1)
                program = program.replace('    exercise_encoding()', '    exercise_verification();\n    exercise_encoding()', 1)
                program += "\nfn exercise_verification() {\n"
                program += f"    let directory = std::path::Path::new({json.dumps(str(fixtures), ensure_ascii=False)});\n"
                program += '''
    for suite in [1u16, 2u16] {
        let load = |field: &str| std::fs::read(directory.join(format!("{suite}-{field}.bin"))).unwrap();
        let key = load("pk"); let message = load("message"); let context = load("context"); let mut signature = load("signature");
        aevotum_sdk::verify_signature(suite, &key, &message, &context, &signature).unwrap();
        signature[0] ^= 1;
        assert_eq!(aevotum_sdk::verify_signature(suite, &key, &message, &context, &signature), Err(aevotum_sdk::CryptoError::SignatureInvalid));
    }
}
'''
            if "signing" in active:
                program = program.replace('    exercise_encoding()', '    exercise_signing();\n    exercise_encoding()', 1)
                program += '''
fn exercise_signing() {
    // Public, synthetic compile-probe seed. Never used for real assets or storage.
    let key = aevotum_sdk::signing::SecretKey::from_seed(aevotum_sdk::core::Suite::MlDsa65, &[0x5a; 32]).unwrap();
    let message = b"synthetic SDK probe";
    let context = aevotum_sdk::core::SIGNING_CONTEXT;
    let signature = key.sign_deterministic(message, context).unwrap();
    aevotum_sdk::signing::verify(1, &key.public_key(), message, context, &signature).unwrap();
}
'''
            if "cnsa2" in active:
                program = program.replace("    exercise_encoding()", "    exercise_parameters();\n    exercise_encoding()", 1)
                program += """
fn exercise_parameters() {
    use aevotum_sdk::cnsa2::{self, DecapsulationKey};
    let key = DecapsulationKey::from_seed(&[0x5a;64]).unwrap();
    assert_eq!(key.encapsulation_key().len(),1568);
    assert_eq!(cnsa2::PARAMETERS.hash.name,"SHA-384");
    assert!(cnsa2::verify_signature(&[],b"test",b"scope",&[]).is_err());
}
"""
            if "cnsa2" in active and "signing" not in active:
                source.write_text("use aevotum_sdk::cnsa2::SigningKey;\nfn main() {}\n")
                disabled = invoke("check", "--quiet", "--offline")
                if disabled.returncode == 0 or "E0432" not in disabled.stderr or "SigningKey" not in disabled.stderr:
                    raise SystemExit(f"{label}: unexpected CNSA signing export")
            source.write_text(program)
            metadata = invoke("metadata", "--format-version", "1", "--offline")
            if metadata.returncode:
                raise SystemExit(f"{label}: metadata failed\n{metadata.stderr}")
            data = json.loads(metadata.stdout)
            packages = {package["id"]: package["name"] for package in data["packages"]}
            nodes = {node["id"]: node for node in data["resolve"]["nodes"]}
            sdk_id = next(key for key, name in packages.items() if name == "aevotum-sdk")
            if set(nodes[sdk_id]["features"]) != active:
                raise SystemExit(f"{label}: unexpected feature resolution")
            reachable = set()
            pending = [sdk_id]
            while pending:
                key = pending.pop()
                if key not in reachable:
                    reachable.add(key)
                    pending.extend(dep["pkg"] for dep in nodes[key]["deps"])
            actual = {packages[key] for key in reachable}
            if actual & FORBIDDEN_PRODUCTS:
                raise SystemExit(f"{label}: SDK must not depend on product applications")
            expected = {"aevotum-sdk", "aevotum-core"} | CORE_DEPENDENCIES
            if "verify" in active:
                expected.update({"aevotum-policy", "aevotum-evidence"})
            if active & {"signing", "verify", "cnsa2"}:
                expected.update({"aevotum-crypto"} | CRYPTO_DEPENDENCIES)
            if "cnsa2" in active:
                expected.update({"ml-kem", "kem"})
            # Keep the precise offline codec/hash graph; reject added runtimes.
            if actual != expected:
                raise SystemExit(f"{label}: unexpected dependency graph: {sorted(actual)}")
            for name, features in {"minicbor": {"alloc"}, "sha3": set()}.items():
                provider_id = next(key for key, package in packages.items() if package == name)
                if set(nodes[provider_id]["features"]) != features:
                    raise SystemExit(f"{label}: unexpected {name} features")
            if active & {"signing", "verify", "cnsa2"}:
                for name, features in {"ml-dsa": {"alloc", "rand_core", "zeroize"}, "slh-dsa": {"zeroize"}, "zeroize": {"alloc"}, "rand_core": set()}.items():
                    provider_id = next(key for key, package in packages.items() if package == name)
                    if set(nodes[provider_id]["features"]) != features:
                        raise SystemExit(f"{label}: unexpected {name} features")
            if "cnsa2" in active:
                kem_id = next(key for key, name in packages.items() if name == "ml-kem")
                if set(nodes[kem_id]["features"]) != {"alloc", "hazmat", "zeroize"}:
                    raise SystemExit(f"{label}: unexpected ML-KEM features")
            positive = invoke("run", "--quiet", "--offline", "--locked")
            if positive.returncode:
                raise SystemExit(f"{label}: consumer failed\n{positive.stderr}")
            absent = []
            for name in sorted(EXPORTS.keys() - set(imports)):
                source.write_text(f"use aevotum_sdk::{name} as _;\nfn main() {{}}\n")
                negative = invoke("check", "--quiet", "--offline", "--locked")
                if negative.returncode == 0 or "E0432" not in negative.stderr:
                    raise SystemExit(f"{label}: disabled export {name} was not rejected as expected\n{negative.stderr}")
                if f"aevotum_sdk::{name}" not in negative.stderr:
                    raise SystemExit(f"{label}: unrelated import error for {name}")
                rejected_exports += 1
                absent.append(name)
            results.append({
                "profile": label,
                "resolved_features": sorted(active),
                "dependencies": sorted(actual),
                "disabled_exports_rejected": sorted(absent),
                "encoding_example_executed": True,
                "external_anchor_roundtrip": "client" in active,
                "both_suites_verified_without_signing_requirement": "verify" in active,
                "policy_authorization_without_signing_requirement": "verify" in active,
                "local_transitions_without_signing_requirement": "verify" in active,
                "offline_evidence_with_external_endpoint": "verify" in active,
                "signing_roundtrip_executed": "signing" in active,
            })

    output = ROOT / "artifacts" / "sdk-feature-matrix" / "results.json"
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps({
        "scope": "SDK packaging, encoding, real signatures, policy authorization, pure local ledger transitions, offline evidence with external endpoint and compile-time boundaries; no independent interpreter or distributed finality",
        "toolchain": env["RUSTUP_TOOLCHAIN"],
        "sdk_manifest_sha256": hashlib.sha256(sdk_manifest.read_bytes()).hexdigest(),
        "profiles": results,
        "negative_export_checks": rejected_exports,
    }, indent=2) + "\n")
    print(f"SDK matrix passed: {len(results)} profiles, {rejected_exports} disabled-export checks.")
    print(f"Resolved graphs exclude node, Vault, Scanner, CLI, storage and network runtimes: {output.relative_to(ROOT)}")


if __name__ == "__main__":
    main()

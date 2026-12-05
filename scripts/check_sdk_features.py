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

FEATURES = ("verify", "signing", "agreements", "client")
EXPORTS = {
    "policy": "verify",
    "evidence": "verify",
    "signing": "signing",
    "agreements": "agreements",
    "client": "client",
}
FORBIDDEN_PRODUCTS = {"aevotum-node", "aevotum-vault", "aevotum-scanner", "aevotum-cli"}
CORE_DEPENDENCIES = {
    "minicbor", "sha3", "digest", "crypto-common", "hybrid-array", "typenum",
    "keccak", "cfg-if", "cpufeatures", "libc", "sponge-cursor",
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
            if "signing" in active:
                expected.add("aevotum-crypto")
            # Keep the precise offline codec/hash graph; reject added runtimes.
            if actual != expected:
                raise SystemExit(f"{label}: unexpected dependency graph: {sorted(actual)}")
            for name, features in {"minicbor": {"alloc"}, "sha3": set()}.items():
                provider_id = next(key for key, package in packages.items() if package == name)
                if set(nodes[provider_id]["features"]) != features:
                    raise SystemExit(f"{label}: unexpected {name} features")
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
            })

    output = ROOT / "artifacts" / "sdk-feature-matrix" / "results.json"
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps({
        "scope": "SDK packaging, canonical encoding execution and compile-time boundaries; no authorization verification",
        "toolchain": env["RUSTUP_TOOLCHAIN"],
        "sdk_manifest_sha256": hashlib.sha256(sdk_manifest.read_bytes()).hexdigest(),
        "profiles": results,
        "negative_export_checks": rejected_exports,
    }, indent=2) + "\n")
    print(f"SDK matrix passed: {len(results)} profiles, {rejected_exports} disabled-export checks.")
    print(f"Resolved graphs exclude node, Vault, Scanner, CLI, storage and network runtimes: {output.relative_to(ROOT)}")


if __name__ == "__main__":
    main()

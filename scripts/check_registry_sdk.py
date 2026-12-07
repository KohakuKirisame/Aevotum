#!/usr/bin/env python3
"""Verify a recovery fixture using only the published crates.io dependency graph."""
import argparse
import json
from pathlib import Path
import os
import shutil
import subprocess
import tempfile
import tomllib

from dev import ROOT, rust_environment


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--example", type=Path, required=True, help="Extracted public checkpoint example")
    args = parser.parse_args()
    version = tomllib.loads((ROOT / "crates/sdk/Cargo.toml").read_text())["package"]["version"]
    example = args.example.resolve()
    env = rust_environment() if (ROOT / ".tools/rustup").is_dir() else os.environ.copy()
    env["RUSTUP_TOOLCHAIN"] = tomllib.loads((ROOT/"rust-toolchain.toml").read_text())["toolchain"]["channel"]
    with tempfile.TemporaryDirectory(prefix="aevotum-registry-") as directory:
        project = Path(directory)
        (project/"src").mkdir()
        (project/"Cargo.toml").write_text(
            '[package]\nname = "aevotum-consumer"\nversion = "0.0.0"\nedition = "2024"\n[dependencies]\n'
            f'aevotum-sdk = {{ version = "={version}", features = ["client"] }}\n')
        shutil.copyfile(ROOT/"crates/sdk/examples/verify_checkpoint.rs", project/"src/main.rs")
        def cargo(*args):
            return subprocess.check_output(["cargo", *args], cwd=project, env=env, text=True)
        meta = json.loads(cargo("metadata", "--format-version", "1"))
        packages = {p["name"]: p for p in meta["packages"] if p["name"].startswith("aevotum-") and p["name"] != "aevotum-consumer"}
        expected = {"aevotum-" + n for n in ("sdk", "core", "crypto", "policy", "evidence")}
        if packages.keys() != expected or any(p["source"] != "registry+https://github.com/rust-lang/crates.io-index"
                                              or p["version"] != version for p in packages.values()):
            raise ValueError("Unexpected registry sources or versions")
        report = json.loads(cargo("run", "--quiet", "--release", "--locked", "--", str(example)))
        if report != json.loads((example/"report.json").read_bytes()):
            raise ValueError("Published verifier differs from the frozen report")
        # Install the opt-in profile independently of the offline replay probe.
        if any(p["name"] == "ml-kem" for p in meta["packages"]):
            raise ValueError("The default verifier unexpectedly resolves ML-KEM")
        manifest = project/"Cargo.toml"
        manifest.write_text(manifest.read_text().replace('features = ["client"]', 'features = ["client", "cnsa2", "signing"]')
                            + 'getrandom = { version = "=0.4.3", features = ["sys_rng"] }\n')
        (project/"src/bin").mkdir()
        shutil.copyfile(ROOT/"crates/sdk/examples/cnsa2.rs", project/"src/bin/cnsa2.rs")
        cargo("metadata", "--format-version", "1")
        profile = cargo("run", "--quiet", "--release", "--locked", "--bin", "cnsa2").strip()
        if profile != "cnsa2-parameters-v1: signature verified and KEM round trip passed":
            raise ValueError("Published CNSA parameter example failed")
        print(json.dumps({"cratesIo": sorted(packages), "version": version, "cnsa2": profile,
                          "outcome": report["outcome"], "height": report["as_of_height"]}))



if __name__ == "__main__":
    main()

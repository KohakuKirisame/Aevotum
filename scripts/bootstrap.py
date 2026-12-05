#!/usr/bin/env python3
"""Install pinned Rust and cargo-deny under .tools without changing shell profiles."""

import hashlib
import platform
import subprocess
import tomllib
import urllib.request

from dev import ROOT, rust_environment
from check_licenses import cargo_deny_version, installed_cargo_deny_version


def main():
    version = tomllib.loads((ROOT / "rust-toolchain.toml").read_text())["toolchain"]["channel"]
    targets = {
        ("Darwin", "arm64"): "aarch64-apple-darwin",
        ("Darwin", "x86_64"): "x86_64-apple-darwin",
        ("Linux", "x86_64"): "x86_64-unknown-linux-gnu",
        ("Linux", "aarch64"): "aarch64-unknown-linux-gnu",
    }
    target = targets.get((platform.system(), platform.machine()))
    if target is None:
        raise SystemExit("Bootstrap supports macOS and glibc Linux on ARM64/x86_64.")
    env = rust_environment()
    rustup = ROOT / ".tools" / "cargo" / "bin" / "rustup"
    if not rustup.exists():
        downloads = ROOT / ".tools" / "downloads"
        downloads.mkdir(parents=True, exist_ok=True)
        installer = downloads / "rustup-init"
        url = f"https://static.rust-lang.org/rustup/dist/{target}/rustup-init"
        with urllib.request.urlopen(url + ".sha256", timeout=60) as response:
            expected = response.read().decode().split()[0]
        print(f"Downloading rustup for {target}", flush=True)
        with urllib.request.urlopen(url, timeout=60) as response:
            payload = response.read()
        if hashlib.sha256(payload).hexdigest() != expected:
            raise SystemExit("rustup installer checksum mismatch")
        installer.write_bytes(payload)
        installer.chmod(0o700)
        subprocess.run(
            [str(installer), "-y", "--no-modify-path", "--profile", "minimal", "--default-toolchain", "none"],
            cwd=ROOT, env=env, check=True,
        )
    subprocess.run(
        [str(rustup), "toolchain", "install", version, "--profile", "minimal", "--component", "clippy", "--component", "rustfmt"],
        cwd=ROOT, env=env, check=True,
    )
    deny_version = cargo_deny_version()
    if installed_cargo_deny_version() != deny_version:
        print(f"Installing cargo-deny {deny_version} locally", flush=True)
        subprocess.run(
            [str(ROOT / ".tools" / "cargo" / "bin" / "cargo"), "install", "cargo-deny",
             "--locked", "--version", f"={deny_version}"],
            cwd=ROOT, env=env, check=True,
        )
    print(f"Ready: Rust {version}, cargo-deny {deny_version}. Use python3 scripts/dev.py cargo ...", flush=True)


if __name__ == "__main__":
    main()

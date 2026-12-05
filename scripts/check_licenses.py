#!/usr/bin/env python3
"""Check workspace licensing and the complete dependency graph with cargo-deny."""

import subprocess
import tomllib

from dev import ROOT, run_tool, rust_environment


def workspace():
    return tomllib.loads((ROOT / "Cargo.toml").read_text())["workspace"]


def cargo_deny_version():
    return workspace()["metadata"]["tools"]["cargo-deny"]


def installed_cargo_deny_version():
    executable = ROOT / ".tools" / "cargo" / "bin" / "cargo-deny"
    if not executable.is_file():
        return None
    result = subprocess.run(
        [str(executable), "--version"], cwd=ROOT, env=rust_environment(),
        text=True, capture_output=True, check=True,
    )
    return result.stdout.strip().removeprefix("cargo-deny ")


def check_workspace_licenses():
    manifest = workspace()
    if manifest["package"].get("license") != "Apache-2.0":
        raise SystemExit("The workspace must declare license = \"Apache-2.0\".")
    if not (ROOT / "LICENSE").is_file() or not (ROOT / "NOTICE").is_file():
        raise SystemExit("LICENSE and NOTICE must accompany the source.")
    for member in manifest["members"]:
        package = tomllib.loads((ROOT / member / "Cargo.toml").read_text())["package"]
        if package.get("license") != {"workspace": True} or "license-file" in package:
            raise SystemExit(f"{member} must inherit the workspace license with license.workspace = true.")
    print(f"License metadata passed ({len(manifest['members'])} Apache-2.0 crates).", flush=True)


def main():
    check_workspace_licenses()
    expected = cargo_deny_version()
    if installed_cargo_deny_version() != expected:
        raise SystemExit(f"cargo-deny {expected} is required. Run: python3 scripts/bootstrap.py")
    raise SystemExit(run_tool("cargo", [
        "deny", "--workspace", "--all-features", "--locked", "check", "licenses",
    ]))


if __name__ == "__main__":
    main()

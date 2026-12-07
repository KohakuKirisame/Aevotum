#!/usr/bin/env python3
"""Validate the repository structure and run the pinned Rust quality checks."""

import argparse
import os
import platform
import re
import subprocess
import sys
import tempfile
import tomllib

from dev import ROOT, run_tool
from check_licenses import check_workspace_licenses


def static_checks():
    check_workspace_licenses()
    manifest = tomllib.loads((ROOT / "Cargo.toml").read_text())
    seen = set()
    for member in manifest["workspace"]["members"]:
        path = ROOT / member
        package = tomllib.loads((path / "Cargo.toml").read_text())["package"]
        if package["name"] in seen:
            raise SystemExit(f"Duplicate package name: {package['name']}")
        seen.add(package["name"])
        if not any((path / "src" / name).is_file() for name in ("lib.rs", "main.rs")):
            raise SystemExit(f"Missing crate source: {member}")
    for relative in ("README.md", "CONTRIBUTING.md", "apps/vault-desktop/README.md", "crates/sdk/README.md", "crates/sdk/AGREEMENTS.md", "crates/sdk-wasm/README.md", "packages/sdk-js/README.md", "crates/vault/README.md", "crates/evidence/tests/fixtures/reports/README.md", "assets/brand/README.md"):
        text = (ROOT / relative).read_text()
        if len(re.findall(r"^```", text, re.MULTILINE)) % 2:
            raise SystemExit(f"Unclosed code fence: {relative}")
        targets = re.findall(r"\]\(([^)]+)\)", text)
        targets += re.findall(r'(?:src|href)="([^"]+)"', text)
        for target in targets:
            if "://" in target or target.startswith("#"):
                continue
            file_part = target.split("#", 1)[0]
            if file_part and not (ROOT / relative).parent.joinpath(file_part).exists():
                raise SystemExit(f"Missing link in {relative}: {target}")
    if (ROOT / ".git").exists():
        subprocess.run(["git", "diff", "--check"], cwd=ROOT, check=True)
        subprocess.run(["git", "diff", "--cached", "--check"], cwd=ROOT, check=True)
    print("Workspace packages: " + ", ".join(sorted(seen)), flush=True)
    print(f"Static checks passed ({len(seen)} workspace crates).", flush=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--static-only", action="store_true")
    args = parser.parse_args()
    static_checks()
    subprocess.run([sys.executable, str(ROOT / "scripts/check_desktop.py"), "--config-only"], check=True)
    subprocess.run([sys.executable, str(ROOT / "scripts/check_public_tree.py")], cwd=ROOT, check=True)
    if args.static_only:
        return
    subprocess.run([sys.executable, str(ROOT / "scripts/check_licenses.py")], cwd=ROOT, check=True)
    if platform.system() in ("Darwin", "Windows"):
        subprocess.run([sys.executable, str(ROOT / "scripts/check_desktop.py"), "--frontend-only"], check=True)
    else:
        print("Native Tauri commands and installed UI run on macOS and Windows in the desktop CI jobs.", flush=True)
    commands = [
        ["fmt", "--all", "--", "--check"],
        ["clippy", "--workspace", "--all-targets", "--all-features", "--locked", "--", "-D", "warnings"],
        ["test", "--workspace", "--all-features", "--locked"],
    ]
    for command in commands:
        print("cargo " + " ".join(command), flush=True)
        result = run_tool("cargo", command)
        if result:
            raise SystemExit(result)
    subprocess.run([sys.executable, str(ROOT / "scripts/check_sdk_features.py")], cwd=ROOT, check=True)
    if os.name == "posix":
        with tempfile.TemporaryDirectory(prefix="aevotum-workflow-check-") as directory:
            subprocess.run([sys.executable, str(ROOT / "scripts/demo_recovery.py"), "--output", "demo"],
                           cwd=directory, check=True)
    else:
        print("Integrated Vault demo requires Unix PTY support. Reproduce with scripts/demo_recovery.py on Unix.")
    with tempfile.TemporaryDirectory(prefix="aevotum-report-check-") as directory:
        subprocess.run([sys.executable, str(ROOT / "scripts/preview_reports.py"), "--output", "reports"],
                       cwd=directory, check=True)


if __name__ == "__main__":
    main()

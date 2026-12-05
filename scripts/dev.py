#!/usr/bin/env python3
"""Run pinned Rust tools using the repository-local installation."""

import os
from pathlib import Path
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]


def rust_environment():
    env = os.environ.copy()
    cargo_home = ROOT / ".tools" / "cargo"
    env["CARGO_HOME"] = str(cargo_home)
    env["RUSTUP_HOME"] = str(ROOT / ".tools" / "rustup")
    env["PATH"] = str(cargo_home / "bin") + os.pathsep + env.get("PATH", "")
    return env


def run_tool(tool, args):
    env = rust_environment()
    executable = shutil.which(tool, path=env["PATH"])
    if not executable:
        raise SystemExit("Rust tool missing. Run: python3 scripts/bootstrap.py")
    return subprocess.call([executable, *args], cwd=ROOT, env=env)


if __name__ == "__main__":
    if len(sys.argv) < 2 or sys.argv[1] not in {"cargo", "rustc", "rustup"}:
        raise SystemExit("Usage: python3 scripts/dev.py {cargo|rustc|rustup} [args...]")
    raise SystemExit(run_tool(sys.argv[1], sys.argv[2:]))

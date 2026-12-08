"""Package the offline x64 Vault for manual Windows acceptance. Does not launch the installer or UI."""

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess

from dev import ROOT, rust_environment
from desktop_chromium import (
    APP,
    CHROMIUM,
    SERVICE,
    VERSION,
    checksum,
    installer,
    stage_payload,
)
from desktop_notices import rust_notices


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    if os.name != "nt":
        parser.error("Build this installer on Windows x64")
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    env = rust_environment() if (ROOT / ".tools/rustup").is_dir() else os.environ.copy()
    npm = shutil.which("npm.cmd", path=env["PATH"])
    if not npm:
        parser.error("Node.js and npm are required")

    def run(command, *, cwd=ROOT, timeout=1200):
        subprocess.run(
            list(map(str, command)), cwd=cwd, env=env, check=True, timeout=timeout
        )

    def output(*command):
        return subprocess.check_output(command, cwd=ROOT, env=env, text=True).strip()

    target = "x86_64-pc-windows-msvc"
    if "host: " + target not in output("rustc", "-vV"):
        parser.error("Use an x86_64-pc-windows-msvc toolchain")
    run([npm, "ci", "--no-audit", "--no-fund"], cwd=APP)
    run([npm, "run", "build"], cwd=APP)
    package = "aevotum-vault-desktop"
    run(
        [
            "cargo",
            "build",
            "--release",
            "--locked",
            "-p",
            package,
            "--bin",
            Path(SERVICE).stem,
        ]
    )
    graph = output(
        "cargo",
        "tree",
        "--locked",
        "--target",
        target,
        "-p",
        package,
        "--edges",
        "normal,build",
    )
    if any(n in graph.lower() for n in ("webview2", "tauri-runtime-wry", "wry v")):
        raise ValueError(
            "Unexpected system webview in the Windows service dependency graph"
        )
    (out / "windows-service-graph.txt").write_text(graph + "\n", encoding="utf-8")
    release = (
        Path(
            json.loads(
                output(
                    "cargo",
                    "metadata",
                    "--locked",
                    "--format-version",
                    "1",
                    "--no-deps",
                )
            )["target_directory"]
        )
        / "release"
    )
    notice = out / "THIRD-PARTY-RUST.txt"
    notice.write_bytes(rust_notices(output, target, package))
    payload, engine = stage_payload(out, release / SERVICE, notice, run, npm)
    version = json.loads((APP / "package.json").read_bytes())["version"]
    binary = installer(out, payload, version, run)
    record = {
        "target": target,
        "version": version,
        "source_commit": output("git", "rev-parse", "HEAD"),
        "source_dirty": bool(output("git", "status", "--porcelain")),
        "installer": binary.name,
        "bytes": binary.stat().st_size,
        "sha256": checksum(binary),
        "engine": "Bundled Chromium",
        "chromium": CHROMIUM,
        "electron": VERSION,
        "upstream_archive_sha256": engine["upstream_archive_sha256"],
        "fuses": engine["fuses"],
        "manual_install_acceptance": "pending",
        "package_files": len(engine["files"]),
    }
    (out / "windows-build.json").write_text(
        json.dumps(record, indent=2) + "\n", encoding="utf-8"
    )
    print(
        f"Packaged {binary.name}, {record['bytes']} bytes. Installed-app acceptance is manual."
    )


if __name__ == "__main__":
    main()

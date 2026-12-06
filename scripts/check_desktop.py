#!/usr/bin/env python3
"""Build a native Vault Desktop and exercise the shipped UI, Rust commands and window ACL."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import plistlib
import struct
import shutil
import subprocess
import sys
import time
import tomllib

from dev import ROOT, rust_environment
from recovery_demo import NORMAL, TRUSTED, manifest

APP = ROOT / "apps/vault-desktop"
FIXTURES = ROOT / "crates/evidence/tests/fixtures/reports"
PACKAGE = "aevotum-vault-desktop"


def check_config():
    config = json.loads((APP / "src-tauri/tauri.conf.json").read_bytes())
    app = config["app"]
    security = app["security"]
    cap = json.loads((APP / "src-tauri/capabilities/readonly.json").read_bytes())
    expected = {"allow-select-input", "allow-select-checkpoint", "allow-review-input", "allow-export-report", "allow-set-appearance"}
    if (set(cap["permissions"]) != expected or cap["windows"] != ["main"] or cap.get("remote")
            or cap.get("webviews") or cap["local"] is not True or security["capabilities"] != ["readonly"]
            or app.get("withGlobalTauri") or any(w["dragDropEnabled"] or w["devtools"] for w in app["windows"])
            or "devUrl" in config["build"] or config["build"]["frontendDist"] != "../dist"):
        raise ValueError("Unexpected desktop capabilities or input channel")
    directives = dict((parts[0], set(parts[1:])) for chunk in security["csp"].split(";") if (parts := chunk.split()))
    expected_csp = {k: {"'none'"} for k in ("default-src", "object-src", "base-uri", "frame-src", "frame-ancestors", "form-action")}
    expected_csp.update({k: {"'self'"} for k in ("script-src", "style-src", "img-src", "font-src")})
    expected_csp["connect-src"] = {"ipc:", "http://ipc.localhost", "https://ipc.localhost"}
    if directives != expected_csp or security.get("dangerousDisableAssetCspModification"):
        raise ValueError("Unexpected content security policy")
    lock = json.loads((APP / "package-lock.json").read_bytes())["packages"]
    package = json.loads((APP / "package.json").read_bytes())
    for name, version in (package["dependencies"] | package["devDependencies"]).items():
        if lock["node_modules/" + name]["version"] != version:
            raise ValueError("Desktop npm version differs from lock: " + name)
    print("Desktop capability, CSP and direct npm lock checks passed.", flush=True)


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def write(path, data):
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


def prepare(root, cli):
    def command(*args):
        return subprocess.check_output([cli, *map(str, args)], cwd=root, timeout=90)
    subprocess.run([sys.executable, ROOT / "scripts/preview_reports.py", "--output", root / "preview",
                    "--binary", cli], check=True, timeout=300)
    reports = root / "preview"
    histories = reports / "histories"
    catalog = json.loads((reports / "cases.json").read_bytes())
    context = {"trusted_genesis": TRUSTED, "expected_endpoint": catalog["endpoints"]["recovery"]}
    write(root / "checkpoint.json", context)
    inputs = histories / "producer/inputs"
    steps = manifest(inputs, "before-request", NORMAL[:5])
    summary = json.loads(command("local", "run", steps, "before.local", TRUSTED))["summary"]
    at = f"{summary['event_count']}:{summary['height']}:{summary['execution_digest']}"
    write(root / "request-context.json", {"trusted_genesis": TRUSTED, "expected_endpoint": at})
    command("evidence", "export", "before.local", "before.evidence", TRUSTED)
    (root / "empty.cbor").write_bytes(bytes.fromhex("a200800180"))
    command("vault", "request", inputs / "transitions/spend-100.cbor", "empty.cbor",
            "before.evidence", TRUSTED, at, "payment.avreq")
    original = (root / "payment.avreq").read_bytes()
    (root / "changed.avreq").write_bytes(original[:-1] + bytes([original[-1] ^ 1]))
    # A complete 1,024-event journal followed by one additional event marker.
    steps = manifest(inputs, "event-limit", [("height", i) for i in range(1, 1025)])
    command("local", "run", steps, "limit.local", TRUSTED)
    command("evidence", "export", "limit.local", "limit.evidence", TRUSTED)
    journal = (root / "limit.local").read_bytes()
    envelope = (root / "limit.evidence").read_bytes()
    if not envelope.endswith(journal):
        raise ValueError("Unexpected public journal framing")
    prefix = envelope[:-len(journal)-4]
    footer = 1 + 8 * 5 + 48 * 3
    longer = journal[:-footer] + bytes([1]) + journal[-footer:]
    (root / "too-many.evidence").write_bytes(prefix + len(longer).to_bytes(4, "big") + longer)
    with (root / "large.evidence").open("wb") as stream:
        stream.truncate(70 * 1024 * 1024)
    write(root / "unknown.json", dict(context, extra=True))
    (root / "large.json").write_bytes(b" " * 4097)
    recover = "preview/histories/recovery.evidence"
    dialogs = [
        ["evidence", recover], ["checkpoint", "checkpoint.json"], ["report", "accepted.json"],
        ["evidence", recover], ["report", "rejected.json"], ["report", "accepted.json"],
        ["evidence", "large.evidence"], ["evidence", "checkpoint.json"], ["evidence", None],
        ["evidence", "too-many.evidence"], ["evidence", "preview/histories/truncated.evidence"],
        ["avreq", "payment.avreq"], ["checkpoint", "request-context.json"], ["avreq", "recovery.avreq"], ["avreq", "changed.avreq"],
        ["checkpoint", "unknown.json"], ["checkpoint", "large.json"],
    ]
    write(root / "smoke.json", {"context": context, "dialogs": dialogs})
    return [histories / "recovery.evidence", root / "payment.avreq", root / "before.local", root / "checkpoint.json"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, help="New directory for native checks and the application archive")
    parser.add_argument("--config-only", action="store_true")
    args = parser.parse_args()
    check_config()
    if args.config_only:
        return
    target = {("Darwin", "arm64"): "aarch64-apple-darwin", ("Windows", "amd64"): "x86_64-pc-windows-msvc"}.get(
        (platform.system(), platform.machine().lower()))
    if not target or not args.output:
        parser.error("Use --output on native macOS ARM64 or Windows x86_64.")
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    env = rust_environment() if (ROOT / ".tools/rustup").is_dir() else os.environ.copy()
    env["CI"] = "true"
    win = os.name == "nt"
    npm = shutil.which("npm.cmd" if win else "npm", path=env["PATH"])
    if not npm:
        raise SystemExit("Node.js and npm are required")
    timings = []
    def run(command, *, cwd=ROOT, timeout=1200):
        start = time.monotonic()
        show = list(map(str, command))
        print("+", subprocess.list2cmdline(show), flush=True)
        subprocess.run(show, cwd=cwd, env=env, check=True, timeout=timeout)
        timings.append({"command": [Path(show[0]).name, *show[1:]], "seconds": round(time.monotonic()-start, 3)})
    def output(*cmd):
        return subprocess.check_output(cmd, cwd=ROOT, env=env, text=True).strip()
    rust = output("rustc", "-vV")
    pinned = tomllib.loads((ROOT / "rust-toolchain.toml").read_text())["toolchain"]["channel"]
    if "host: " + target not in rust or "release: " + pinned not in rust:
        raise ValueError("Native architecture or Rust version mismatch")
    run([npm, "ci", "--no-audit", "--no-fund"], cwd=APP)
    run([npm, "run", "build"], cwd=APP)
    graph = output("cargo", "tree", "--locked", "-p", PACKAGE, "-e", "normal,features")
    if any(term in graph for term in ('aevotum-sdk feature "signing"', 'aevotum-vault feature "custody"',
                                       "argon2 v", "aes-gcm v", "aevotum-node v", "aevotum-cli v")):
        raise ValueError("Privileged desktop dependency")
    (out / "desktop-graph.txt").write_text(graph + "\n", encoding="utf-8")
    run(["cargo", "test", "--release", "--locked", "-p", PACKAGE])
    run(["cargo", "build", "--release", "--locked", "-p", "aevotum-cli"])
    bundle_args = ["--no-bundle"] if win else ["--bundles", "app"]
    run([npm, "run", "tauri", "--", "build", *bundle_args, "--", "--locked"], cwd=APP)
    run(["cargo", "build", "--release", "--locked", "-p", PACKAGE, "--example", "native_smoke"])
    release = Path(json.loads(output("cargo", "metadata", "--locked", "--format-version", "1", "--no-deps"))["target_directory"]) / "release"
    suffix = ".exe" if win else ""
    cli = release / ("aevotum" + suffix)
    fixture = out / "fixture"
    fixture.mkdir()
    started = time.monotonic()
    inputs = prepare(fixture, cli)
    timings.append({"command": ["prepare", "bounded public synthetic inputs"], "seconds": round(time.monotonic()-started, 3)})
    hashes = {p.name: sha(p) for p in inputs}
    run([release / "examples" / ("native_smoke" + suffix), fixture], timeout=180)
    for name, expected in (("accepted", "matched"), ("rejected", "mismatched")):
        report = (fixture / (name + ".json")).read_bytes()
        frozen = json.loads((FIXTURES / (expected + ".json")).read_bytes())
        cli_bytes = subprocess.run([cli, "evidence", "report", inputs[0], TRUSTED,
                                    ":".join(frozen["expected_endpoint"][k] for k in ("event_count","height","execution_digest"))],
                                   capture_output=True, check=False)
        if (json.loads(report) != frozen or report != cli_bytes.stdout or cli_bytes.returncode != (0 if name == "accepted" else 2)):
            raise ValueError("Native export differs from the frozen report or CLI bytes: " + name)
    if {p.name: sha(p) for p in inputs} != hashes:
        raise ValueError("A source or ledger was modified")
    results = {label: json.loads((fixture / (label + ".json")).read_bytes()) for label in ("main","unprivileged")}
    if not all(r["passed"] and r["cases"] for r in results.values()):
        raise ValueError("Incomplete native window checks")
    app = release / (PACKAGE + suffix) if win else release / "bundle/macos/Aevotum Vault.app"
    if win:
        executable = app
        with executable.open("rb") as stream:
            if stream.read(2) != b"MZ":
                raise ValueError("Missing PE header")
            stream.seek(0x3c)
            offset, = struct.unpack("<I", stream.read(4))
            stream.seek(offset)
            if stream.read(6) != b"PE\0\0\x64\x86":
                raise ValueError("Expected AMD64 PE machine")
    else:
        info = plistlib.loads((app / "Contents/Info.plist").read_bytes())
        executable = app / "Contents/MacOS" / info["CFBundleExecutable"]
        with executable.open("rb") as stream:
            if struct.unpack("<II", stream.read(8)) != (0xfeedfacf, 0x0100000c):
                raise ValueError("Expected ARM64 Mach-O header")
    archive = out / ("Vault-Desktop-" + target + ".zip")
    if win:
        import zipfile
        with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as zipped:
            zipped.write(app, "Aevotum Vault.exe")
            zipped.write(APP / "dist/frontend-licenses.txt", "frontend-licenses.txt")
            for p in [ROOT / "LICENSE", ROOT / "NOTICE", APP / "src/dm-sans-OFL.txt", *sorted((ROOT / "third-party").rglob("*"))]:
                if p.is_file():
                    zipped.write(p, p.relative_to(ROOT).as_posix())
    else:
        run(["ditto", "-c", "-k", "--keepParent", app, archive])
    record = {"target": target, "system": platform.platform(), "source_commit": output("git","rev-parse","HEAD"),
              "versions": {"rust": rust, "node": output("node","--version"), "npm": output(npm,"--version")},
              "webview": "WebView2" if win else "WKWebView",
              "webview_version": (fixture / "webview-version.txt").read_text().strip(),
              "source_dirty": bool(output("git", "status", "--porcelain")), "cases":results, "source_sha256":hashes,
              "native_and_cli_exports_byte_equal": ["matched","mismatched"], "archive":archive.name,
              "binary_sha256":sha(executable), "binary_bytes":executable.stat().st_size,
              "archive_bytes":archive.stat().st_size,"archive_sha256":sha(archive),"timings":timings}
    write(out / "native-results.json", record)
    print(f"Native desktop checks passed on {target}. Evidence: {out}", flush=True)


if __name__ == "__main__":
    main()

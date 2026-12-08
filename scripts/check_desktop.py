#!/usr/bin/env python3
"""Build a native Vault Desktop and exercise the shipped UI, Rust commands and window ACL."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import plistlib
import struct
import shutil
import subprocess
import sys
import time
import tomllib
import zipfile

from dev import ROOT, rust_environment
from desktop_installed import exercise
from desktop_package import create_installer, install, outbound_block
from check_frontend_licenses import check as check_frontend_licenses
from desktop_matrix import capture
from desktop_notices import rust_notices
from recovery_demo import NORMAL, TRUSTED, manifest

APP = ROOT / "apps/vault-desktop"
FIXTURES = ROOT / "crates/evidence/tests/fixtures/reports"
PACKAGE = "aevotum-vault-desktop"


def check_config():
    config = json.loads((APP / "src-tauri/tauri.conf.json").read_bytes())
    app = config["app"]
    security = app["security"]
    cap = json.loads((APP / "src-tauri/capabilities/readonly.json").read_bytes())
    expected = {"allow-select-input", "allow-select-checkpoint", "allow-review-input", "allow-export-report", "allow-set-appearance", "allow-open-custody",
                "allow-wallet-pin", "allow-wallet-verify", "allow-wallet-prepare",
                "allow-wallet-book-list", "allow-wallet-book-save", "allow-wallet-book-remove"}
    if (set(cap["permissions"]) != expected or cap["windows"] != ["main"] or cap.get("remote")
            or cap.get("webviews") or cap["local"] is not True or security["capabilities"] != ["readonly", "custody"]
            or app.get("withGlobalTauri") or any(w["dragDropEnabled"] or w["devtools"] for w in app["windows"])
            or "devUrl" in config["build"] or config["build"]["frontendDist"] != "../dist"):
        raise ValueError("Unexpected desktop capabilities or input channel")
    custody = json.loads((APP/"src-tauri/capabilities/custody.json").read_bytes())
    permitted = {"allow-custody-select","allow-custody-review","allow-custody-execute","allow-custody-clear","allow-custody-checkpoint","allow-set-appearance"}
    if (set(custody["permissions"]) != permitted or custody["windows"] != ["custody"] or not custody["local"]
            or custody.get("remote") or custody.get("webviews") or [w["label"] for w in app["windows"]] != ["main","custody"]
            or any(w.get("create",True) for w in app["windows"]) or app["windows"][1]["url"]!="index.html"):
        raise ValueError("Unexpected signing-window privileges")
    windows = config["bundle"]["windows"]
    if windows["nsis"]["installMode"] != "currentUser" or windows["webviewInstallMode"] != {"type":"skip"}:
        raise ValueError("Expected a current-user installer with a preinstalled WebView2 runtime")
    directives = dict((parts[0], set(parts[1:])) for chunk in security["csp"].split(";") if (parts := chunk.split()))
    expected_csp = {k: {"'none'"} for k in ("default-src", "object-src", "base-uri", "frame-src", "frame-ancestors", "form-action")}
    expected_csp.update({k: {"'self'"} for k in ("script-src", "style-src", "img-src", "font-src")})
    expected_csp["connect-src"] = {"ipc:", "http://ipc.localhost", "https://ipc.localhost"}
    if directives != expected_csp or security.get("dangerousDisableAssetCspModification"):
        raise ValueError("Unexpected content security policy")
    lock = json.loads((APP / "package-lock.json").read_bytes())["packages"]
    package = json.loads((APP / "package.json").read_bytes())
    desktop = tomllib.loads((APP/"src-tauri/Cargo.toml").read_text())["package"]
    if len({package["version"], lock[""]["version"], config["version"], desktop["version"]}) != 1:
        raise ValueError("Desktop package versions differ")
    for name, version in (package["dependencies"] | package["devDependencies"]).items():
        if lock["node_modules/" + name]["version"] != version:
            raise ValueError("Desktop npm version differs from lock: " + name)
    print("Desktop capability, CSP and direct npm lock checks passed.", flush=True)


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def write(path, data):
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


def prepare(root, cli, sdk, driver):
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
    # Include bounded, deliberately invalid synthetic submissions. Hashing and replaying
    # their 16 MiB of recorded bytes gives the native UI a measurable real workload.
    bulk = inputs / "transitions/bulk.cbor"
    bulk.write_bytes((inputs / "transitions/spend-100.cbor").read_bytes())
    (bulk.parent/"bulk-witnesses.cbor").write_bytes(bytes(512 * 1024))
    steps = manifest(inputs, "event-limit", ["bulk"]*32 + [("height", i) for i in range(1, 993)])
    limit = json.loads(command("local", "run", steps, "limit.local", TRUSTED))["summary"]
    write(root / "limit-context.json", {"trusted_genesis":TRUSTED,"expected_endpoint":f"{limit['event_count']}:{limit['height']}:{limit['execution_digest']}"})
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
    wallet = root / "wallet"
    subprocess.run([sys.executable, ROOT / "scripts/desktop_wallet_fixtures.py", wallet], check=True, timeout=600)
    addresses = json.loads((wallet / "subjects.json").read_bytes())
    pin = json.loads((wallet / "wallet-pin.json").read_bytes())
    dialogs = [
        ["wallet-pin", "wallet/wallet-pin.json"], ["wallet-proof", "wallet/sender.avproof"],
        ["wallet-proof", "wallet/recipient.avproof"], ["wallet-proof", "wallet/recipient.avproof"],
        ["wallet-pin", None],
        ["evidence", recover], ["checkpoint", "checkpoint.json"], ["report", "accepted.json"],
        ["evidence", recover], ["report", "rejected.json"], ["report", "accepted.json"],
        ["evidence", "large.evidence"], ["evidence", "checkpoint.json"], ["evidence", None],
        ["evidence", "too-many.evidence"], ["evidence", "preview/histories/truncated.evidence"],
        ["avreq", "payment.avreq"], ["checkpoint", "request-context.json"], ["avreq", "recovery.avreq"], ["avreq", "changed.avreq"],
        ["checkpoint", "unknown.json"], ["checkpoint", "large.json"],
    ]
    subprocess.run([driver,"--prepare",root],check=True)
    matrix = capture(cli,sdk,root,catalog,dialogs)
    matrix["wallet"] = {**addresses, "header_height": pin["header_height"]}
    write(root / "smoke.json", {"context": context, "dialogs": dialogs, "matrix":matrix})
    return [histories / "recovery.evidence", root / "payment.avreq", root / "before.local", root / "checkpoint.json"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, help="New directory for native checks and the application archive")
    parser.add_argument("--capture-views", action="store_true", help="Save rendered synthetic views for visual review")
    parser.add_argument("--config-only", action="store_true")
    parser.add_argument("--frontend-only", action="store_true", help="Run component tests, production build and frontend license audit")
    parser.add_argument("--installed", action="store_true", help="Install into a fresh destination and operate the real OS file panels on a GUI test account")
    args = parser.parse_args()
    check_config()
    if args.config_only:
        return
    if args.frontend_only:
        npm = shutil.which("npm.cmd" if os.name == "nt" else "npm")
        if not npm:
            parser.error("Node.js and npm are required")
        for flags in (["ci","--no-audit","--no-fund"],["run","test:components"],["run","build"]):
            subprocess.run([npm,*flags],cwd=APP,check=True)
        check_frontend_licenses()
        subprocess.run([sys.executable, APP/"tests/test_licenses.py"], check=True)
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
    def run(command, *, cwd=ROOT, timeout=1200, log=None):
        start = time.monotonic()
        show = list(map(str, command))
        print("+", subprocess.list2cmdline(show), flush=True)
        if log is None:
            subprocess.run(show, cwd=cwd, env=env, check=True, timeout=timeout)
        else:
            result = subprocess.run(show, cwd=cwd, env=env, timeout=timeout, stdout=subprocess.PIPE,
                                    stderr=subprocess.STDOUT, encoding="utf-8", errors="replace")
            (out / log).write_text(result.stdout, encoding="utf-8")
            print(result.stdout, flush=True)
            result.check_returncode()
        timings.append({"command": [Path(show[0]).name, *show[1:]], "seconds": round(time.monotonic()-start, 3)})
    def output(*cmd):
        return subprocess.check_output(cmd, cwd=ROOT, env=env, encoding="utf-8").strip()
    rust = output("rustc", "-vV")
    pinned = tomllib.loads((ROOT / "rust-toolchain.toml").read_text())["toolchain"]["channel"]
    if "host: " + target not in rust or "release: " + pinned not in rust:
        raise ValueError("Native architecture or Rust version mismatch")
    run([npm, "ci", "--no-audit", "--no-fund"], cwd=APP)
    run([npm, "run", "test:components"], cwd=APP, log="component-tests.tap")
    run([npm, "run", "build"], cwd=APP)
    frontend_licenses = check_frontend_licenses()
    run([sys.executable, APP / "tests/test_licenses.py"], log="license-tests.log")
    graph = output("cargo", "tree", "--locked", "-p", PACKAGE, "-e", "normal,features")
    if any(term in graph for term in ("aevotum-node v", "aevotum-cli v", "tauri-plugin-shell", "tauri-plugin-fs")):
        raise ValueError("Unexpected desktop execution or filesystem adapter")
    if not all(term in graph for term in ('aevotum-vault feature "agreements"', "argon2 v", "aes-gcm v")):
        raise ValueError("Missing native custody providers")
    (out / "desktop-graph.txt").write_text(graph + "\n", encoding="utf-8")
    run(["cargo", "test", "--release", "--locked", "-p", PACKAGE], log="rust-command-tests.log")
    run(["cargo", "build", "--release", "--locked", "-p", "aevotum-cli"])
    run(["cargo","build","--release","--locked","-p","aevotum-sdk","--no-default-features","--features","verify","--example","inspect_history"])
    bundle_args = ["--no-bundle"] if win else ["--bundles", "app"]
    run([npm, "run", "tauri", "--", "build", *bundle_args, "--", "--locked"], cwd=APP)
    run(["cargo", "build", "--release", "--locked", "-p", PACKAGE, "--example", "native_smoke"])
    release = Path(json.loads(output("cargo", "metadata", "--locked", "--format-version", "1", "--no-deps"))["target_directory"]) / "release"
    suffix = ".exe" if win else ""
    cli = release / ("aevotum" + suffix)
    fixture = out / "fixture"
    fixture.mkdir()
    started = time.monotonic()
    driver = release / "examples" / ("native_smoke"+suffix)
    inputs = prepare(fixture,cli,release/"examples"/("inspect_history"+suffix),driver)
    timings.append({"command": ["prepare", "bounded public synthetic inputs"], "seconds": round(time.monotonic()-started, 3)})
    hashes = {p.name: sha(p) for p in inputs}
    smoke = [driver, fixture]
    if args.capture_views:
        smoke.append("--capture")
    if win:
        # This proxy is confined to the test WebView. Tauri IPC and embedded assets
        # are served by WebView2's local protocol handler.
        env["WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS"] = "--disable-background-networking --proxy-server=http://127.0.0.1:9 --proxy-bypass-list=<-loopback>"
        offline = "WebView2 closed local proxy and production CSP"
        if env.get("GITHUB_ACTIONS") == "true":
            env["AEVOTUM_SMOKE_BIN"] = str(driver)
            env["AEVOTUM_SMOKE_FIXTURE"] = str(fixture)
            env["AEVOTUM_CAPTURE_VIEWS"] = "1" if args.capture_views else "0"
            smoke = ["powershell","-NoProfile","-NonInteractive","-Command",
                     "$ErrorActionPreference='Stop'; $id='Aevotum-G14-'+$PID; "
                     "$null=New-NetFirewallRule -Name $id -DisplayName $id -Direction Outbound -Program $env:AEVOTUM_SMOKE_BIN -Action Block; "
                     "try { $arguments=@($env:AEVOTUM_SMOKE_FIXTURE); if ($env:AEVOTUM_CAPTURE_VIEWS -eq '1') { $arguments+='--capture' }; "
                     "& $env:AEVOTUM_SMOKE_BIN @arguments; $code=$LASTEXITCODE } "
                     "finally { Remove-NetFirewallRule -Name $id }; exit $code"]
            offline += "; per-process outbound firewall rule on the CI runner"
    else:
        smoke = ["/usr/bin/sandbox-exec","-p",'(version 1)(allow default)(deny network-outbound (remote ip "*:*"))',*smoke]
        offline = "macOS per-process outbound IP sandbox and production CSP"
    env.pop("AEVOTUM_SMOKE_PHASE", None)
    run(smoke, timeout=240)
    book_file = fixture / "wallet-profile/watch-addresses.json"
    saved = json.loads(book_file.read_bytes())
    address = json.loads((fixture / "wallet/subjects.json").read_bytes())["sender"]
    pin = json.loads((fixture / "wallet/wallet-pin.json").read_bytes())
    entry = {k: pin[k] for k in ("network", "chain_id", "genesis")}
    if saved != {"version": 1, "entries": [{**entry, "subject": address, "alias": "Offline demo"}]}:
        raise ValueError("Unexpected persistent wallet fields or address")
    env["AEVOTUM_SMOKE_PHASE"] = "book-restart"
    run(smoke, timeout=90)
    env.pop("AEVOTUM_SMOKE_PHASE")
    restart = json.loads((fixture / "book-restart.json").read_bytes())
    if not restart["passed"] or not restart["cases"] or json.loads(book_file.read_bytes())["entries"]:
        raise ValueError("Address book restart or removal failed")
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
    rust_notice = out / "THIRD-PARTY-RUST.txt"
    rust_notice.write_bytes(rust_notices(output, target, PACKAGE))
    archive = out / ("Vault-Desktop-" + target + ".zip")
    if win:
        with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as zipped:
            zipped.write(app, "Aevotum Vault.exe")
            zipped.write(APP / "dist/frontend-licenses.txt", "frontend-licenses.txt")
            for p in [ROOT / "LICENSE", ROOT / "NOTICE", APP / "src/dm-sans-OFL.txt", *sorted((ROOT / "third-party").rglob("*"))]:
                if p.is_file():
                    zipped.write(p, p.relative_to(ROOT).as_posix())
    else:
        shutil.copyfile(rust_notice, app / "Contents/Resources/licenses/THIRD-PARTY-RUST.txt")
        # Seal the complete .app, including its Info.plist and bundled resources.
        # The linker's ad-hoc executable signature alone does not seal a bundle.
        run(["codesign", "--force", "--sign", "-", "--timestamp=none", app])
        run(["codesign", "--verify", "--deep", "--strict", app])
        run(["ditto", "-c", "-k", "--keepParent", app, archive])
    with zipfile.ZipFile(archive, "a", zipfile.ZIP_DEFLATED) as zipped:
        zipped.write(rust_notice, "THIRD-PARTY-RUST.txt")
    installer = create_installer(out, app, rust_notice, run, npm, release)
    version = json.loads((APP / "src-tauri/tauri.conf.json").read_bytes())["version"]
    components = re.findall(r"^ok \d+ - (.+)$", (out/"component-tests.tap").read_text(encoding="utf-8"), re.MULTILINE)
    tests = re.findall(r"^test (\S+) \.\.\. ok$", (out/"rust-command-tests.log").read_text(encoding="utf-8"), re.MULTILINE)
    command_cases = [case for case in tests if case.startswith("native::tests::")]
    if not components or not command_cases:
        raise ValueError("No component or native command test results")
    gate = {"components":components,"rust_commands":command_cases,"workspace_boundaries":[c for c in tests if c not in command_cases],
            "installer":installer.name,"installer_bytes":installer.stat().st_size,"installer_sha256":sha(installer),
            "frontend_licenses":frontend_licenses,"cargo_lock_sha256":sha(ROOT/"Cargo.lock"),
            "npm_lock_sha256":sha(APP/"package-lock.json"),"installed_ui":None}
    if args.installed:
        run([sys.executable,ROOT/"scripts/check_agreements.py","--output",fixture/"m3"],timeout=900,log="agreement-fixture.log")
        import desktop_custody
        run(["cargo","build","--release","--locked","-p",PACKAGE,"--example","custody_smoke"])
        gate["custody_webview"]=desktop_custody.webview(fixture,out/"custody-webview",cli,release/"examples"/("custody_smoke"+suffix),run,args.capture_views)
        with install(installer, out, executable, rust_notice, version, run) as (installed, receipt):
            with outbound_block(installed) as blocked:
                receipt.update(exercise(installed, fixture, out/"first-run", cli))
                receipt["application_firewall_rule"] = blocked
            gate["installed_ui"] = receipt
    record = {"target": target, "system": platform.platform(), "source_commit": output("git","rev-parse","HEAD"),
              "versions": {"rust": rust, "node": output("node","--version"), "npm": output(npm,"--version")},
              "webview": "WebView2" if win else "WKWebView",
              "webview_version": (fixture / "webview-version.txt").read_text().strip(),
              "source_dirty": bool(output("git", "status", "--porcelain")), "cases":results, "source_sha256":hashes,
              "native_and_cli_exports_byte_equal": ["matched","mismatched"], "archive":archive.name,
              "binary_sha256":sha(executable), "binary_bytes":executable.stat().st_size,
              "archive_bytes":archive.stat().st_size,"archive_sha256":sha(archive),"timings":timings}
    matrix = json.loads((fixture / "smoke.json").read_bytes())["matrix"]
    record["g14"] = {"evidence_cases":[c["name"] for c in matrix["evidence"]],
                     "request_cases":[r["name"] for r in matrix["requests"]]+["changed.avreq"],
                     "offline":offline, "responsiveness":results["main"]["responsiveness"],
                     "release_version": json.loads((APP/"src-tauri/tauri.conf.json").read_bytes())["version"]}
    record["wallet_address_book_restart"] = restart
    record["g15"] = gate
    write(out / "native-results.json", record)
    print(f"Native desktop checks passed on {target}. Evidence: {out}", flush=True)


if __name__ == "__main__":
    main()

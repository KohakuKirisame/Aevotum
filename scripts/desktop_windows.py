"""Run the Windows x64 release flow using the bundled Chromium shell and the Rust service."""

from pathlib import Path
import json
import platform
import re
import sys
import zipfile

from dev import ROOT
from desktop_chromium import (
    APP,
    CHROMIUM,
    EXE,
    SERVICE,
    VERSION,
    checksum,
    installer,
    stage_payload,
)
from desktop_custody import plan as custody_plan, verify as verify_custody
from desktop_installed import exercise
from desktop_notices import rust_notices
from desktop_package import install, outbound_block
from electron_dist import download

PACKAGE = "aevotum-vault-desktop"


def write(path, value):
    path.write_text(
        json.dumps(value, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )


def read(path):
    return json.loads(path.read_bytes())


def verify_reports(fixture, cli, source, run):
    import subprocess

    contract = ROOT / "crates/evidence/tests/fixtures/reports"
    for name, expected in (("accepted", "matched"), ("rejected", "mismatched")):
        data = (fixture / (name + ".json")).read_bytes()
        frozen = read(contract / (expected + ".json"))
        pin = frozen["expected_endpoint"]
        end = ":".join(pin[k] for k in ("event_count", "height", "execution_digest"))
        cmd = [cli, "evidence", "report", source, frozen["trusted_genesis"], end]
        p = subprocess.run(cmd, capture_output=True, timeout=60)
        if (
            p.returncode != (0 if name == "accepted" else 2)
            or p.stdout != data
            or json.loads(data) != frozen
        ):
            raise ValueError(
                "Bundled Chromium export differs from the native CLI: " + name
            )


def check(
    out, env, npm, run, output, rust, target, timings, frontend_licenses, args, prepare
):
    version = read(APP / "package.json")["version"]
    graph = output(
        "cargo",
        "tree",
        "--locked",
        "--target",
        target,
        "-p",
        PACKAGE,
        "--edges",
        "normal,build",
    )
    if any(n in graph.lower() for n in ("webview2", "tauri-runtime-wry", "wry v")):
        raise ValueError("Windows Rust service must run without a system webview")
    (out / "windows-service-graph.txt").write_text(graph + "\n", encoding="utf-8")
    run(
        [
            "cargo",
            "build",
            "--release",
            "--locked",
            "-p",
            PACKAGE,
            "--bin",
            Path(SERVICE).stem,
            "--example",
            "native_smoke",
        ]
    )
    run(
        [
            "cargo",
            "build",
            "--release",
            "--locked",
            "-p",
            PACKAGE,
            "--features",
            "windows-service-probe",
            "--example",
            "windows_service_probe",
        ]
    )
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
    service = release / SERVICE
    probe = release / "examples/windows_service_probe.exe"
    cli = release / "aevotum.exe"
    fixture = out / "fixture"
    fixture.mkdir()
    inputs = prepare(
        fixture,
        cli,
        release / "examples/inspect_history.exe",
        release / "examples/native_smoke.exe",
    )
    hashes = {p.name: checksum(p) for p in inputs}
    raw_dir = out / "test-runtime"
    raw_dir.mkdir()
    with zipfile.ZipFile(download("win32-x64")) as z:
        z.extractall(raw_dir)
    raw = raw_dir / "electron.exe"
    test = APP / "tests/electron"
    with outbound_block(raw):
        run(["node", "--test", APP / "tests/host-client.mjs"], log="host-framing.tap")
        run(
            ["node", test / "smoke.cjs", raw, service, out / "electron-isolation"],
            timeout=240,
        )
        matrix = fixture / "smoke.json"
        if not matrix.is_file():
            raise ValueError("Missing peer CLI/SDK matrix")
        for mode in ("main", "reopen"):
            command = ["node", test / "matrix.cjs", raw, probe, fixture, mode]
            if args.capture_views:
                command.append("--capture")
            run(command, timeout=300)
    results = {
        name: read(fixture / (name + ".json")) for name in ("main", "unprivileged")
    }
    restarted = read(fixture / "book-restart.json")
    iso = {
        n: read(out / "electron-isolation" / (n + ".json")) for n in ("save", "reopen")
    }
    if not all(
        v["passed"] and v["cases"]
        for v in [*results.values(), restarted, *iso.values()]
    ):
        raise ValueError("Incomplete Chromium permissions and restart checks")
    if read(fixture / "wallet-profile/watch-addresses.json") != {
        "version": 1,
        "entries": [],
    }:
        raise ValueError("Saved address was not removed")
    verify_reports(fixture, cli, inputs[0], run)
    if {p.name: checksum(p) for p in inputs} != hashes:
        raise ValueError("Chromium changed an imported file")
    notice = out / "THIRD-PARTY-RUST.txt"
    notice.write_bytes(rust_notices(output, target, PACKAGE))
    payload, engine = stage_payload(out, service, notice, run, npm)
    built = payload / EXE
    package = installer(out, payload, version, run)
    names = re.findall(
        r"^ok \d+ - (.+)$",
        (out / "component-tests.tap").read_text(encoding="utf-8"),
        re.M,
    )
    rust_tests = re.findall(
        r"^test (\S+) \.\.\. ok$",
        (out / "rust-command-tests.log").read_text(encoding="utf-8"),
        re.M,
    )
    commands = [s for s in rust_tests if "windows_service" in s]
    if not commands or not names:
        raise ValueError("Windows command or component tests missing")
    g = {
        "components": names,
        "rust_commands": commands,
        "workspace_boundaries": [i for i in rust_tests if i not in commands],
        "installer": package.name,
        "installer_bytes": package.stat().st_size,
        "installer_sha256": checksum(package),
        "frontend_licenses": frontend_licenses,
        "cargo_lock_sha256": checksum(ROOT / "Cargo.lock"),
        "npm_lock_sha256": checksum(APP / "package-lock.json"),
        "installed_ui": None,
    }
    if args.installed:
        run(
            [
                sys.executable,
                ROOT / "scripts/check_agreements.py",
                "--output",
                fixture / "m3",
            ],
            timeout=900,
            log="agreement-fixture.log",
        )
        output_dir = out / "custody-webview"
        output_dir.mkdir()
        steps = []
        files = custody_plan(
            fixture, output_dir, lambda act, value="": steps.append([act, str(value)])
        )
        (output_dir / "plan.json").write_text(json.dumps(steps), encoding="utf-8")
        with outbound_block(raw):
            run(
                ["node", test / "matrix.cjs", raw, probe, output_dir, "custody"],
                timeout=300,
            )
        rendered = read(output_dir / "webview.json")
        if not rendered["passed"]:
            raise ValueError("Bundled Chromium custody workflow failed")
        g["custody_webview"] = {
            **rendered,
            **verify_custody(files, fixture, cli),
            "real_file_dialogs": False,
            "picker": "scripted test-only Rust service",
        }
        with install(package, out, built, notice, version, run) as (installed, receipt):
            base = installed.parent
            for name, digest in engine["files"].items():
                if checksum(base / name) != digest:
                    raise ValueError("Installed payload differs: " + name)
            with (
                outbound_block(installed) as blocked,
                outbound_block(base / "resources/native" / SERVICE),
            ):
                receipt.update(exercise(installed, fixture, out / "first-run", cli))
            receipt["application_firewall_rule"] = blocked
            g["installed_ui"] = receipt
    matrix = read(fixture / "smoke.json")["matrix"]
    record = {
        "target": target,
        "system": platform.platform(),
        "source_commit": output("git", "rev-parse", "HEAD"),
        "source_dirty": bool(output("git", "status", "--porcelain")),
        "versions": {
            "rust": rust,
            "node": output("node", "--version"),
            "npm": output(npm, "--version"),
        },
        "webview": "Bundled Chromium",
        "webview_version": CHROMIUM,
        "electron_version": VERSION,
        "runtime_gate": {
            "official_archive_sha256": engine["upstream_archive_sha256"],
            "fuses": engine["fuses"],
            "real_renderer": iso,
            "installed_manifest_sha256": checksum(out / "chromium-payload.json"),
            "installed_payload_files": len(engine["files"]),
        },
        "cases": results,
        "source_sha256": hashes,
        "native_and_cli_exports_byte_equal": ["matched", "mismatched"],
        "binary_sha256": checksum(built),
        "binary_bytes": built.stat().st_size,
        "timings": timings,
        "g14": {
            "evidence_cases": [e["name"] for e in matrix["evidence"]],
            "request_cases": [r["name"] for r in matrix["requests"]]
            + ["changed.avreq"],
            "offline": "bundled Chromium, local IPC and scoped per-executable outbound blocking",
            "responsiveness": results["main"]["responsiveness"],
            "release_version": version,
        },
        "g15": g,
        "wallet_address_book_restart": restarted,
    }
    write(out / "native-results.json", record)
    print("Bundled Chromium desktop checks passed on", target, flush=True)

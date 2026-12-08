"""Operate the installed Vault through native accessibility and compare its exports with the CLI."""

import json
import os
import subprocess
import sys
import time

from desktop_package import checksum
import desktop_custody
from dev import ROOT

DRIVERS = ROOT / "apps/vault-desktop/tests/installed"
REPORT_NAME = "verification-report.json"


def exercise(application, fixture, out, cli):
    """The release executable receives no test arguments, JavaScript or fixture paths."""
    out.mkdir()
    profile = out / "profile"
    profile.mkdir()
    work = out / "working directory"
    work.mkdir()
    assert not list(profile.iterdir()) and not list(work.iterdir())
    valid = fixture / "preview/histories/recovery.evidence"
    truncated = fixture / "preview/histories/truncated.evidence"
    tampered = out / "changed.evidence"
    payload = bytearray(valid.read_bytes())
    payload[-1] ^= 1
    tampered.write_bytes(payload)
    checkpoint = fixture / "checkpoint.json"
    files = [valid, tampered, truncated, checkpoint]
    before = {p.name: checksum(p) for p in files}
    outputs = {}
    steps = []

    def step(action, value=""):
        steps.append([action, str(value)])

    def select(label, path):
        step("click", label)
        step("open", path)

    def export(name):
        folder = out / name
        folder.mkdir()
        outputs[name] = folder / REPORT_NAME
        step("click", "Export report")
        step("save", outputs[name])
        step("expect", "Report saved.")

    wallet = fixture / "wallet"
    addresses = json.loads((wallet / "subjects.json").read_bytes())
    step("expect", "Personal wallet")
    step("disabled", "Verify account proof")
    select("Load checkpoint", wallet / "wallet-pin.json")
    for role in ("sender", "recipient"):
        step("type", "Account address|" + addresses[role])
        select("Verify account proof", wallet / (role + ".avproof"))
        step("expect", addresses[role])
        step("expect", "Spending authority")
    step("click", "Transfer")
    step("expect", "Prepare a transfer")
    for name, role in (("From account", "sender"), ("To account", "recipient")):
        address = addresses[role]
        step("choose", name + "|" + address[:10] + "…" + address[-8:])
    step("type", "Amount in base units|10")
    step("type", "Last valid height|20")
    step("click", "Prepare transfer")
    step("expect", "Unsigned transfer")
    step("click", "Verification")
    step("expect", "Awaiting input")
    step("disabled", "Verify evidence")
    step("click", "Browse")
    step("cancel")
    step("expect", "File selection cancelled.")
    step("disabled", "Verify evidence")
    select("Browse", valid)
    step("expect", valid.name)
    select("Load JSON", checkpoint)
    step("click", "Verify evidence")
    step("expect", "Verified at height 31")
    step("click", "Export report")
    step("cancel")
    step("expect", "Report export cancelled.")
    export("accepted")
    step("click", "Verify evidence")
    step("expect", "Verified at height 31")
    export("repeated")
    for path, code, name in [
        (tampered, "TERMINAL_MISMATCH", "tampered"),
        (truncated, "MALFORMED", "truncated"),
    ]:
        select("Replace", path)
        step("expect", path.name)
        step("absent", "Export report")
        step("click", "Verify evidence")
        step("expect", "Evidence rejected")
        step("expect", code)
        export(name)
    step("click", "Replace")
    step("cancel")
    step("expect", "File selection cancelled.")
    step("absent", "Export report")
    step("disabled", "Verify evidence")
    step("click", "Browse")
    step("open", valid)
    step("click", "Verify evidence")
    step("expect", "Verified at height 31")
    export("recovered")
    custody_files = desktop_custody.plan(fixture, out, step)
    signed_payment = out / "n1" / "payment.n1tx"
    signed_payment.parent.mkdir()
    step("click", "Sign N1 transfer")
    step("expect", "Session ready")
    select("Add encrypted key", wallet / "sender.avkey")
    step("expect", "sender.avkey")
    step("click", "Review operation")
    step("expect", "Ready for confirmation")
    step("type", "Confirmation|SIGN")
    step("click", "Approve and save")
    step("save_then_unlock", signed_payment)
    step("unlock_n1")
    step("expect", "Signed transaction exported")
    plan = out / "ui-plan.json"
    plan.write_text(json.dumps(steps), encoding="utf-8")
    env = os.environ.copy()
    mac = sys.platform == "darwin"
    if mac:
        env["CFFIXED_USER_HOME"] = str(profile)
        executable = [
            "/usr/bin/sandbox-exec",
            "-p",
            '(version 1)(allow default)(deny network-outbound (remote ip "*:*"))',
            str(application),
        ]
        offline = "macOS per-process outbound IP sandbox"
    else:
        # An empty OS profile, a non-existent WebView2 runtime path and a monitored
        # process tree distinguish bundled Chromium from the runner's installed browser.
        env["LOCALAPPDATA"] = str(profile)
        env["WEBVIEW2_BROWSER_EXECUTABLE_FOLDER"] = str(out / "unavailable-webview2")
        env["WEBVIEW2_USER_DATA_FOLDER"] = str(out / "unused-edge-profile")
        executable = [str(application)]
        offline = "bundled Chromium and the installed application's outbound firewall rule"
    started = time.monotonic()
    child = subprocess.Popen(executable, cwd=work, env=env)
    try:
        runtime = None
        if not mac:
            runtime = json.loads(subprocess.check_output(["powershell","-NoProfile","-NonInteractive",
                "-File",str(DRIVERS / "windows-runtime.ps1"),str(child.pid),str(application)],env=env,timeout=60))
            (out / "runtime-observation.json").write_text(json.dumps(runtime, indent=2)+"\n", encoding="utf-8")
        if mac:
            driver = ["osascript", "-l", "JavaScript", DRIVERS / "macos.js"]
        else:
            driver = [
                "powershell",
                "-NoProfile",
                "-NonInteractive",
                "-File",
                DRIVERS / "windows.ps1",
            ]
        log = out/"driver-progress.txt"
        try:
            with log.open("wb") as stream:
                subprocess.run([*driver, str(child.pid), plan], check=True, timeout=1150,stdout=stream,stderr=subprocess.STDOUT)
        finally:
            print(log.read_text(encoding="utf-8",errors="replace")[-8000:],flush=True)
    finally:
        if child.poll() is None:
            child.terminate()
            try:
                child.wait(timeout=12)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
    expected = {
        "accepted": "matched",
        "repeated": "matched",
        "recovered": "matched",
        "truncated": "truncated",
    }
    trust = json.loads(checkpoint.read_bytes())
    for case, path in outputs.items():
        source = {"truncated": truncated, "tampered": tampered}.get(case, valid)
        report = subprocess.run(
            [
                cli,
                "evidence",
                "report",
                source,
                trust["trusted_genesis"],
                trust["expected_endpoint"],
            ],
            capture_output=True,
            timeout=30,
        )
        decoded = json.loads(report.stdout)
        if case in expected:
            reference = fixture / "preview" / (expected[case] + ".json")
            if decoded != json.loads(reference.read_bytes()):
                raise ValueError(f"CLI differs from frozen report: {case}")
        elif (
            decoded["outcome"] != "rejected"
            or decoded["error"]["code"] != "TERMINAL_MISMATCH"
            or decoded["error"]["stage"] != "replay"
        ):
            raise ValueError("The one-bit change was not rejected by replay")
        if (
            report.returncode != (0 if source == valid else 2)
            or path.read_bytes() != report.stdout
        ):
            raise ValueError(f"Installed export differs from the CLI: {case}")
    if {p.name: checksum(p) for p in files} != before:
        raise ValueError("An input was changed")
    if set(out.rglob(REPORT_NAME)) != set(outputs.values()):
        raise ValueError("Unexpected report destination")
    profile_entries = sorted(p.name for p in profile.iterdir())
    if not mac and (not (profile/"org.aevotum.vault.desktop"/"chromium-profile").is_dir()
                    or (out/"unused-edge-profile").exists() or (out/"unavailable-webview2").exists()):
        raise ValueError("The installed Chromium profile or runtime isolation did not match")
    verified = out / "n1" / "verification"
    subprocess.run([sys.executable, ROOT / "scripts/desktop_wallet_fixtures.py", verified,
                    "--verify-export", signed_payment], check=True, timeout=600)
    return {
        "runtime_observation": runtime,
        "wallet": {"watched": addresses, "signed_payment_sha256": checksum(signed_payment),
                   "native_payment_check": json.loads((verified / "application-result.json").read_bytes()),
                   "system_key_dialog": True},
        "custody": desktop_custody.verify(custody_files, fixture, cli),
        "profile_entries_after_exit": profile_entries,
        "driver": "macOS System Events accessibility"
        if mac
        else "Windows UI Automation",
        "fresh_profile": True,
        "working_directory_initially_empty": True,
        "offline": offline,
        "steps": len(steps),
        "input_sha256": before,
        "export_sha256": {k: checksum(p) for k, p in outputs.items()},
        "elapsed_seconds": round(time.monotonic() - started, 3),
    }

"""Build the native installers and verify the installed payload in a new directory."""

from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import plistlib
import shutil
import subprocess
import tempfile
import uuid

from dev import ROOT

APP = ROOT / "apps/vault-desktop"


def checksum(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def check_notices(directory, rust_notice):
    expected = {
        "LICENSE": ROOT / "LICENSE",
        "NOTICE": ROOT / "NOTICE",
        "frontend-licenses.txt": APP / "dist/frontend-licenses.txt",
        "apps/vault-desktop/src/dm-sans-OFL.txt": APP / "src/dm-sans-OFL.txt",
        "THIRD-PARTY-RUST.txt": rust_notice,
    }
    for path in (ROOT / "third-party").rglob("*"):
        if path.is_file() and not path.name.startswith("."):
            expected[path.relative_to(ROOT).as_posix()] = path
    for name, source in expected.items():
        if (directory / name).read_bytes() != source.read_bytes():
            raise ValueError(f"Installed license differs: {name}")
    return {name: checksum(source) for name, source in sorted(expected.items())}


@contextmanager
def outbound_block(executable):
    """Scope the Windows CI firewall rule to the exact installer or installed executable."""
    if os.name != "nt" or os.environ.get("GITHUB_ACTIONS") != "true":
        yield False
        return
    env = dict(
        os.environ,
        AEVOTUM_RULE_NAME="Aevotum-" + uuid.uuid4().hex,
        AEVOTUM_OFFLINE_EXE=str(executable),
    )

    def powershell(command):
        subprocess.run(
            [
                "powershell",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "$ErrorActionPreference='Stop'; " + command,
            ],
            env=env,
            check=True,
            timeout=45,
        )

    powershell(
        "$null=New-NetFirewallRule -Name $env:AEVOTUM_RULE_NAME -DisplayName $env:AEVOTUM_RULE_NAME "
        "-Direction Outbound -Program $env:AEVOTUM_OFFLINE_EXE -Action Block"
    )
    try:
        yield True
    finally:
        powershell("Remove-NetFirewallRule -Name $env:AEVOTUM_RULE_NAME")


def create_installer(out, application, rust_notice, run, npm, release):
    if os.name == "nt":
        config = json.loads((APP / "src-tauri/tauri.conf.json").read_bytes())
        resources = dict(config["bundle"]["resources"])
        resources[rust_notice.as_posix()] = "licenses/THIRD-PARTY-RUST.txt"
        override = {"bundle": {"resources": resources}}
        run(
            [
                npm,
                "run",
                "tauri",
                "--",
                "bundle",
                "--bundles",
                "nsis",
                "--no-binary-patching",
                "--config",
                json.dumps(override),
            ],
            cwd=APP,
        )
        installers = list(
            (release / "bundle/nsis").glob("*_" + config["version"] + "_x64-setup.exe")
        )
        if len(installers) != 1:
            raise ValueError("Expected one native x64 NSIS installer for this version")
        installer = out / "Vault-Desktop-Windows-x86_64-setup.exe"
        shutil.copyfile(installers[0], installer)
    else:
        installer = out / "Vault-Desktop-macOS-arm64.dmg"
        with tempfile.TemporaryDirectory(dir=out) as folder:
            staging = Path(folder)
            run(["ditto", application, staging / application.name])
            (staging / "Applications").symlink_to(
                "/Applications", target_is_directory=True
            )
            run(
                [
                    "hdiutil",
                    "create",
                    "-quiet",
                    "-volname",
                    "Aevotum Vault",
                    "-fs",
                    "HFS+",
                    "-format",
                    "UDZO",
                    "-srcfolder",
                    staging,
                    installer,
                ]
            )
        run(["hdiutil", "verify", "-quiet", installer])
    return installer


def require_clean_windows_install():
    import winreg

    key = r"Software\Microsoft\Windows\CurrentVersion\Uninstall"
    for hive in (winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE):
        for view in (winreg.KEY_WOW64_32KEY, winreg.KEY_WOW64_64KEY):
            try:
                entries = winreg.OpenKey(hive, key, access=winreg.KEY_READ | view)
            except FileNotFoundError:
                continue
            with entries:
                for index in range(winreg.QueryInfoKey(entries)[0]):
                    try:
                        with winreg.OpenKey(
                            entries, winreg.EnumKey(entries, index)
                        ) as entry:
                            name, _ = winreg.QueryValueEx(entry, "DisplayName")
                    except FileNotFoundError:
                        continue
                    if name == "Aevotum Vault":
                        raise ValueError(
                            "An existing Vault installation was found. Run the installed check in a clean Windows test account."
                        )


@contextmanager
def install(installer, out, built_exe, rust_notice, version, run):
    target = out / "installed"
    if target.exists():
        raise ValueError("Use a new installer destination")
    if os.name == "nt":
        require_clean_windows_install()
        # NSIS requires /D= at the end of the raw Windows command line, including spaces.
        with outbound_block(installer) as blocked:
            subprocess.run(
                subprocess.list2cmdline([str(installer), "/S"]) + " /D=" + str(target),
                executable=installer,
                check=True,
                timeout=120,
            )
        installed = target / built_exe.name
        licenses = target / "licenses"
    else:
        target.mkdir()
        mount = out / "mounted-image"
        mount.mkdir()
        run(
            [
                "hdiutil",
                "attach",
                "-readonly",
                "-nobrowse",
                "-noautoopen",
                "-mountpoint",
                mount,
                installer,
            ]
        )
        try:
            app = target / "Aevotum Vault.app"
            run(["ditto", mount / app.name, app])
        finally:
            run(["hdiutil", "detach", mount])
        run(["codesign", "--verify", "--deep", "--strict", app])
        info = plistlib.loads((app / "Contents/Info.plist").read_bytes())
        if info["CFBundleShortVersionString"] != version:
            raise ValueError("Installed bundle version mismatch")
        installed = app / "Contents/MacOS" / info["CFBundleExecutable"]
        licenses = app / "Contents/Resources/licenses"
        blocked = False
    try:
        if checksum(installed) != checksum(built_exe):
            raise ValueError("Installed executable differs from the accepted build")
        yield (
            installed,
            {
                "installed_binary_sha256": checksum(installed),
                "installed_notices": check_notices(licenses, rust_notice),
                "installer_network_blocked": blocked,
            },
        )
    finally:
        if os.name == "nt":
            uninstaller = target / "uninstall.exe"
            subprocess.run(
                subprocess.list2cmdline([str(uninstaller), "/S"])
                + " _?="
                + str(target),
                executable=uninstaller,
                check=True,
                timeout=120,
            )
            if installed.exists():
                raise ValueError("The installer did not remove the test application")

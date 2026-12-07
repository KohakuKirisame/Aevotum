"""Run the pinned Aevotum scanner outside the untrusted target checkout."""
import hashlib
import io
import json
import os
import shutil
from pathlib import Path, PureWindowsPath
import subprocess
import sys
import tempfile
import urllib.request
import zipfile

BASE = "https://github.com/KohakuKirisame/Aevotum/releases/download"
TARGETS = {
    ("Linux", "X64"): "x86_64-unknown-linux-gnu",
    ("macOS", "ARM64"): "aarch64-apple-darwin",
    ("Windows", "X64"): "x86_64-pc-windows-msvc",
}
MAX_DOWNLOAD = 16 * 1024 * 1024
MAX_EXECUTABLE = 32 * 1024 * 1024


def scan_root(workspace, value):
    relative = Path(value)
    if (not value or relative.is_absolute() or PureWindowsPath(value).anchor or ".." in relative.parts
            or any(ord(char) < 32 for char in value)):
        raise ValueError("path must be a relative directory inside the checkout")
    base = workspace.resolve(strict=True)
    current = base
    for part in relative.parts:
        current /= part
        # Junction support also covers older hosted Python versions on Windows.
        if current.is_symlink() or getattr(current.lstat(), "st_file_attributes", 0) & 0x400:
            raise ValueError("path may not pass through a symlink or reparse point")
    resolved = current.resolve(strict=True)
    resolved.relative_to(base)
    if not resolved.is_dir():
        raise ValueError("path must select a directory")
    return resolved


def install(archive, digest, directory, name):
    if len(archive) > MAX_DOWNLOAD or hashlib.sha256(archive).hexdigest() != digest:
        raise ValueError("scanner archive checksum mismatch")
    with zipfile.ZipFile(io.BytesIO(archive)) as bundle:
        entries = [e for e in bundle.infolist() if e.filename == name]
        if len(entries) != 1 or not 0 < entries[0].file_size <= MAX_EXECUTABLE:
            raise ValueError("invalid scanner executable in release archive")
        binary = directory / name
        with binary.open("xb") as f:
            f.write(bundle.read(entries[0]))
    binary.chmod(0o700)
    return binary


def boolean(name):
    value = os.environ[name]
    if value not in ("true", "false"):
        raise ValueError(f"{name} must be true or false")
    return value == "true"


def main():
    root = scan_root(Path(os.environ["GITHUB_WORKSPACE"]), os.environ["CBOM_SCAN_PATH"])
    version = os.environ["CBOM_SPEC_VERSION"]
    if version not in ("1.6", "1.7"):
        raise ValueError("spec-version must be 1.6 or 1.7")
    vendored = boolean("CBOM_INCLUDE_VENDORED")
    boolean("CBOM_UPLOAD_ARTIFACT")
    target = TARGETS.get((os.environ["RUNNER_OS"], os.environ["RUNNER_ARCH"]))
    if not target:
        raise ValueError("supported runners: Linux x64, macOS ARM64, Windows x64")
    release = json.loads(Path(__file__).with_name("release.json").read_bytes())
    url = f"{BASE}/{release['tag']}/aevotum-cbom-{target}.zip"
    request = urllib.request.Request(url, headers={"User-Agent": "Aevotum-CBOM-Action/1"})
    with urllib.request.urlopen(request, timeout=60) as response:
        archive = response.read(MAX_DOWNLOAD + 1)
    temporary = Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
    if temporary.is_relative_to(root):
        raise ValueError("runner temporary directory must be outside the scan root")
    work = Path(tempfile.mkdtemp(prefix="aevotum-cbom-", dir=temporary))
    output = work / "cbom.cdx.json"
    try:
        binary = install(archive, release["sha256"][target], work, "aevotum-cbom" + (".exe" if os.name == "nt" else ""))
        args = [binary, "repository", root, "--spec-version", version]
        if vendored:
            args.append("--include-vendored")
        with output.open("xb") as f:
            subprocess.run(args, cwd=work, stdout=f, check=True)
        binary.unlink()
    except Exception:
        shutil.rmtree(work)
        raise
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as f:
        print(f"cbom={output}", file=f)
    if summary := os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(summary, "a", encoding="utf-8") as f:
            print(f"Generated a CycloneDX {version} cryptography inventory ({output.stat().st_size:,} bytes).", file=f)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, zipfile.BadZipFile, subprocess.CalledProcessError) as error:
        sys.exit(f"Aevotum CBOM scan failed: {error}")

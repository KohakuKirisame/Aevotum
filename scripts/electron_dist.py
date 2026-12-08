"""Fetch the pinned official desktop Chromium distribution for building or testing offline kits."""

import argparse
import hashlib
import os
from pathlib import Path
import subprocess
import tempfile
import urllib.request
import zipfile

from dev import ROOT

VERSION = "45.6.1"
CHROMIUM = "156.0.8078.129"
ARCHIVES = {
    "win32-x64": (
        158652403,
        "e7677a96d51a3c6f4eb6b3d9fc68600f50720e31b9d9ce2f5afab1bbe091348d",
    ),
    "darwin-arm64": (
        120954392,
        "dc75a922132e76691ab5fbbbd35c57faf0f584752ceb047cdb1cd207b3711eec",
    ),
}


def checksum(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def download(target, cache=None):
    cache = (cache or ROOT / ".tools/electron" / VERSION).resolve()
    cache.mkdir(parents=True, exist_ok=True)
    name = f"electron-v{VERSION}-{target}.zip"
    out = cache / name
    size, digest = ARCHIVES[target]
    if not out.is_file():
        url = (
            f"https://github.com/electron/electron/releases/download/v{VERSION}/{name}"
        )
        with tempfile.NamedTemporaryFile(dir=cache, delete=False) as temp:
            path = Path(temp.name)
        try:
            request = urllib.request.Request(
                url, headers={"User-Agent": "Aevotum research desktop build"}
            )
            with (
                urllib.request.urlopen(request, timeout=150) as response,
                path.open("wb") as stream,
            ):
                n = 0
                while part := response.read(1024**2):
                    n += len(part)
                    if n > size:
                        raise ValueError("Unexpected Electron archive length")
                    stream.write(part)
            if n != size or checksum(path) != digest:
                raise ValueError(
                    "Electron release does not match the pinned official checksum"
                )
            os.replace(path, out)
        finally:
            path.unlink(missing_ok=True)
    if out.stat().st_size != size or checksum(out) != digest:
        raise ValueError("Cached Electron archive differs from the release pin")
    return out


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("target", choices=ARCHIVES)
    p.add_argument("--extract-mac", action="store_true")
    args = p.parse_args()
    archive = download(args.target)
    if args.extract_mac:
        if args.target != "darwin-arm64":
            p.error("Darwin ARM64 archive is required")
        app = archive.parent / "darwin-arm64" / "Electron.app"
        if not app.exists():
            app.parent.mkdir(exist_ok=True)
            subprocess.run(["ditto", "-x", "-k", archive, app.parent], check=True)
        # Upstream distributes a linker-signed development shell without a sealed
        # macOS resource envelope. Authenticate the binary against the pinned ZIP.
        binary = app / "Contents/MacOS/Electron"
        with (
            zipfile.ZipFile(archive) as z,
            z.open("Electron.app/Contents/MacOS/Electron") as src,
        ):
            if hashlib.file_digest(src, "sha256").hexdigest() != checksum(binary):
                raise ValueError(
                    "Extracted development shell differs from the official archive"
                )
        print(binary)
    else:
        print(archive)

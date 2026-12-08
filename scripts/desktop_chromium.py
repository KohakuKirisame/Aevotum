"""Build the Windows offline Chromium payload and its per-user NSIS installer."""

from pathlib import Path
import json
import os
import shutil
import tempfile
import zipfile

from dev import ROOT
from electron_dist import VERSION, CHROMIUM, download, checksum

APP = ROOT / "apps/vault-desktop"
TOOL = APP / "windows-tooling"
PRODUCT = "Aevotum Vault"
EXE = "aevotum-vault-desktop.exe"
SERVICE = "aevotum-vault-windows-service.exe"


def stage_payload(out, service, rust_notice, run, npm):
    archive = download("win32-x64")
    run([npm, "ci", "--ignore-scripts", "--no-audit", "--no-fund"], cwd=TOOL)
    with tempfile.TemporaryDirectory(prefix="vault-shell-") as raw:
        src = Path(raw) / "app"
        src.mkdir()
        for name in (
            "package.json",
            "main.cjs",
            "preload.cjs",
            "host-client.cjs",
            "vault-window.cjs",
        ):
            shutil.copyfile(APP / "windows-shell" / name, src / name)
        (src / "service-integrity.json").write_text(
            json.dumps(
                {
                    "bytes": service.stat().st_size,
                    "sha256": checksum(service),
                }
            ),
            encoding="utf-8",
        )
        shutil.copytree(APP / "dist", src / "dist")
        version = json.loads((src / "package.json").read_bytes())["version"]
        if version != json.loads((APP / "package.json").read_bytes())["version"]:
            raise ValueError("Shell and frontend versions differ")
        run(
            [
                "node",
                TOOL / "pack.mjs",
                src,
                archive.parent,
                out / "chromium",
                APP / "src-tauri/icons/icon.ico",
                version,
                VERSION,
            ]
        )
    payload = out / "chromium" / (PRODUCT + "-win32-x64")
    native = payload / "resources/native"
    native.mkdir()
    shutil.copyfile(service, native / SERVICE)
    # Reserve LICENSE/NOTICE for Aevotum; keep upstream Electron and bundled Chromium notices unmodified.
    notices = payload / "licenses"
    notices.mkdir()
    with zipfile.ZipFile(archive) as upstream:
        for original, name in (
            ("LICENSE", "ELECTRON-LICENSE.txt"),
            ("LICENSES.chromium.html", "CHROMIUM-LICENSES.html"),
        ):
            content = upstream.read(original)
            (notices / name).write_bytes(content)
            if (payload / original).is_file() and (
                payload / original
            ).read_bytes() != content:
                raise ValueError("Electron notice differs from the release")
    for name, p in {
        "LICENSE": ROOT / "LICENSE",
        "NOTICE": ROOT / "NOTICE",
        "frontend-licenses.txt": APP / "dist/frontend-licenses.txt",
        "THIRD-PARTY-RUST.txt": rust_notice,
        "apps/vault-desktop/src/dm-sans-OFL.txt": APP / "src/dm-sans-OFL.txt",
    }.items():
        target = notices / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(p, target)
    shutil.copytree(
        ROOT / "third-party",
        notices / "third-party",
        ignore=shutil.ignore_patterns(".*"),
    )
    if (payload / "resources/app").exists() or not (
        payload / "resources/app.asar"
    ).is_file():
        raise ValueError("Expected sealed ASAR application")
    files = {
        p.relative_to(payload).as_posix(): checksum(p)
        for p in sorted(payload.rglob("*"))
        if p.is_file()
    }
    if any("webview2" in k.lower() or "msedge" in k.lower() for k in files):
        raise ValueError("WebView2 payload in Chromium installer")
    if (
        len(files) < 12
        or EXE not in files
        or "resources.pak" not in files
        or "v8_context_snapshot.bin" not in files
        or "icudtl.dat" not in files
    ):
        raise ValueError("Incomplete Chromium distribution")
    facts = {
        "engine": "Chromium",
        "electron": VERSION,
        "chromium": CHROMIUM,
        "upstream_archive_sha256": checksum(archive),
        "fuses": json.loads((out / "chromium/fuses.json").read_bytes()),
        "files": files,
    }
    (out / "chromium-payload.json").write_text(json.dumps(facts, indent=2) + "\n")
    return payload, facts


def _quote(s):
    return '"' + str(s).replace("$", "$$").replace('"', '$\\"') + '"'


def installer(out, payload, version, run):
    tool = shutil.which("makensis") or next(
        (
            str(Path(os.environ[k]) / "NSIS/makensis.exe")
            for k in ("ProgramFiles(x86)", "ProgramFiles")
            if k in os.environ and (Path(os.environ[k]) / "NSIS/makensis.exe").is_file()
        ),
        None,
    )
    if not tool:
        raise SystemExit(
            "Install NSIS 3 on the Windows build host and rerun the desktop check."
        )
    pack = out / "Vault-Desktop-Windows-x86_64-setup.exe"
    src = out / "vault.nsi"
    # Delete only the delivered files. A user-selected install directory can hold unrelated data.
    names = sorted(
        x.relative_to(payload).as_posix().replace("/", "\\")
        for x in payload.rglob("*")
        if x.is_file()
    )
    dirs = sorted(
        (
            x.relative_to(payload).as_posix().replace("/", "\\")
            for x in payload.rglob("*")
            if x.is_dir()
        ),
        key=len,
        reverse=True,
    )
    include = out / "uninstall-files.nsh"
    lines = [f'Delete "$INSTDIR{chr(92)}{name}"' for name in names]
    lines.extend(f'RMDir "$INSTDIR{chr(92)}{name}"' for name in dirs)
    include.write_text("\n".join(lines) + "\n", encoding="utf-8-sig")
    template = (TOOL / "installer.nsi").read_text()
    for token, value in {
        "OUTPUT": _quote(pack),
        "ICON": _quote(APP / "src-tauri/icons/icon.ico"),
        "VERSION": version,
        "FILES": _quote(str(payload) + chr(92) + "*"),
        "UNINSTALL_FILES": _quote(include),
    }.items():
        template = template.replace("@" + token + "@", value)
    src.write_text(template, encoding="utf-8-sig")
    run([tool, "/V2", src], timeout=600)
    if not pack.is_file():
        raise ValueError("NSIS did not produce the offline installer")
    return pack

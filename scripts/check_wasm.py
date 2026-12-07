#!/usr/bin/env python3
"""Build the offline WASM adapter or run its native/Node/Chromium parity gate."""
import argparse
import functools
import hashlib
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import tomllib

from check_sdk_features import CORE_DEPENDENCIES, CRYPTO_DEPENDENCIES
from dev import ROOT, rust_environment

CRATE = ROOT / "crates/sdk-wasm"
TARGET = "wasm32-unknown-unknown"
PACKAGE = "aevotum-sdk-wasm"
MODULE = "aevotum_sdk_wasm"
PAGE_BYTES = 65536


def save(path, data):
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def memory_limits(path):
    """Read the actual linked module's single unshared memory declaration."""
    data = path.read_bytes()
    if data[:8] != b"\0asm\x01\0\0\0":
        raise ValueError("Invalid WebAssembly header")
    i = 8

    def leb():
        nonlocal i
        n = 0
        for shift in range(0, 35, 7):
            byte = data[i]
            i += 1
            n |= (byte & 127) << shift
            if byte < 128:
                return n
        raise ValueError("Invalid u32 LEB")

    limits = None
    while i < len(data):
        section = data[i]
        i += 1
        length = leb()
        end = i + length
        if section == 5:
            if leb() != 1 or leb() != 1:
                raise ValueError("Expected one bounded, private linear memory")
            minimum, maximum = leb(), leb()
            if i != end or maximum * PAGE_BYTES != 512 * 1024**2:
                raise ValueError("Unexpected linked memory limits")
            limits = {"initialBytes": minimum * PAGE_BYTES, "maxBytes": maximum * PAGE_BYTES}
        if section == 6:
            # The pinned wasm-ld emits its mutable i32 stack pointer as the first global.
            if not limits or leb() < 1 or data[i:i+3] != bytes([0x7f, 1, 0x41]):
                raise ValueError("Missing linked stack pointer")
            i += 3
            if leb() != 4 * 1024**2 or data[i] != 0x0b:
                raise ValueError("Unexpected initial stack pointer")
            return limits
        i = end
    raise ValueError("Incomplete WebAssembly memory/stack declarations")


def audit_dependencies(cargo, env, output):
    raw = subprocess.check_output([cargo, "tree", "--locked", "-p", PACKAGE, "--target", TARGET,
                                   "-e", "normal,no-proc-macro", "--prefix", "none", "--format", "{p} | {f}"],
                                  cwd=ROOT, env=env, text=True)
    deps = {}
    for line in raw.splitlines():
        package, _, flags = line.removesuffix(" (*)").partition(" | ")
        name, version, *_ = package.split()
        deps[name] = {"version": version.removeprefix("v"), "features": sorted(filter(None, flags.split(",")))}
    workspace = {"aevotum-core", "aevotum-crypto", "aevotum-policy", "aevotum-evidence", "aevotum-sdk", PACKAGE}
    bindings = {"js-sys", "wasm-bindgen", "wasm-bindgen-shared"}
    unexpected = deps.keys() - (workspace | bindings | CORE_DEPENDENCIES | CRYPTO_DEPENDENCIES)
    required = workspace | bindings | {"ml-dsa", "slh-dsa"}
    if unexpected or not required.issubset(deps):
        raise ValueError(f"Unexpected WASM runtime dependency graph: {sorted(unexpected)}")
    if (deps["aevotum-sdk"]["features"] != ["client", "verify"] or deps["aevotum-crypto"]["features"]
            or deps["js-sys"]["features"] or deps["wasm-bindgen"]["features"] != ["std"]):
        raise ValueError("Unexpected verify-only feature selection")
    save(output, dict(sorted(deps.items())))
    return len(deps)


class FixtureHandler(SimpleHTTPRequestHandler):
    entries = {"/browser.html", "/matrix.mjs"}
    asset_prefixes = ("/pkg/", "/data/")

    def do_GET(self):
        if self.path not in self.entries and not self.path.startswith(self.asset_prefixes):
            self.send_error(404)
            return
        super().do_GET()

    def log_message(self, *args):
        pass

    def end_headers(self):
        self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        self.send_header("Cross-Origin-Embedder-Policy", "require-corp")
        super().end_headers()

    def do_POST(self):
        if self.path != "/result":
            self.send_error(404)
            return
        size = int(self.headers.get("Content-Length", "0"))
        if not 0 < size <= 128 * 1024:
            self.send_error(413)
            return
        self.server.result = json.loads(self.rfile.read(size))
        self.send_response(204)
        self.end_headers()
        self.server.ready.set()


def run_browser(chrome, runtime, out, handler_type=FixtureHandler):
    handler = functools.partial(handler_type, directory=runtime)
    with ThreadingHTTPServer(("127.0.0.1", 0), handler) as server, tempfile.TemporaryDirectory() as profile:
        server.ready = threading.Event()
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        args = [chrome, "--headless", "--disable-gpu", "--disable-background-networking", "--no-first-run",
                "--disable-dev-shm-usage", f"--user-data-dir={profile}", f"http://127.0.0.1:{server.server_port}/browser.html"]
        if sys.platform.startswith("linux") and (os.geteuid() == 0 or os.environ.get("GITHUB_ACTIONS") == "true"):
            args.insert(1, "--no-sandbox")
        with (out / "chromium.log").open("w") as log:
            process = subprocess.Popen(args, stdout=log, stderr=subprocess.STDOUT)
            try:
                deadline = time.monotonic() + 180
                while not server.ready.wait(0.25):
                    if process.poll() is not None or time.monotonic() >= deadline:
                        raise RuntimeError(f"Chromium did not return results; see {log.name}")
            finally:
                process.terminate()
                try:
                    process.wait(timeout=8)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
                server.shutdown()
                thread.join()
    save(out / "chromium-results.json", server.result)
    if not server.result.get("passed"):
        raise ValueError(server.result.get("error", "Chromium parity failed"))
    return server.result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True, help="New directory for build and results")
    parser.add_argument("--browser", help="Chromium or Chrome executable for the full gate")
    parser.add_argument("--build-only", action="store_true", help="Produce pkg/ without running the native fixtures or hosts")
    args = parser.parse_args()
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    env = rust_environment() if (ROOT / ".tools/rustup").is_dir() else os.environ.copy()
    env["RUSTUP_TOOLCHAIN"] = tomllib.loads((ROOT / "rust-toolchain.toml").read_text())["toolchain"]["channel"]
    cargo = shutil.which("cargo", path=env["PATH"])
    if not cargo:
        raise SystemExit("Install the pinned toolchain with python3 scripts/bootstrap.py")
    cli_name = "wasm-bindgen.exe" if os.name == "nt" else "wasm-bindgen"
    local_cli = ROOT / ".tools/wasm-bindgen/bin" / cli_name
    cli = str(local_cli) if local_cli.is_file() else shutil.which(cli_name, path=env["PATH"])
    manifest = tomllib.loads((CRATE / "Cargo.toml").read_text())
    version = manifest["target"]['cfg(target_arch = "wasm32")']["dependencies"]["wasm-bindgen"]["version"].removeprefix("=")
    if not cli or subprocess.check_output([cli, "--version"], text=True).strip() != "wasm-bindgen " + version:
        raise SystemExit(f"Install wasm-bindgen-cli {version}; see crates/sdk-wasm/README.md")
    if not args.build_only:
        chrome = args.browser or os.environ.get("CHROME_BIN") or next((p for name in ("google-chrome", "chromium", "chrome-headless-shell")
                                                                     if (p := shutil.which(name))), None)
        if not chrome or not shutil.which(chrome):
            raise SystemExit("Supply --browser /path/to/chrome for the Chromium check")
    times = {}

    def run(label, command):
        started = time.monotonic()
        subprocess.run(command, cwd=ROOT, env=env, check=True)
        times[label] = round(time.monotonic() - started, 3)

    metadata = json.loads(subprocess.check_output([cargo, "metadata", "--locked", "--format-version", "1", "--no-deps"], cwd=ROOT, env=env))
    target = Path(metadata["target_directory"])
    count = audit_dependencies(cargo, env, out / "dependencies.json")
    # Rust panic locations can embed the absolute registry path in the shipped module.
    # Preserve the target's stack/linker flags and normalize both lexical and symlinked roots.
    cargo_home = Path(env.get("CARGO_HOME", Path.home() / ".cargo")).absolute()
    mappings = {}
    for path, replacement in ((ROOT, "/aevotum"), (cargo_home, "/cargo")):
        for spelling in (path, path.resolve()):
            mappings[str(spelling)] = replacement
    remap = [f"--remap-path-prefix={path}={mappings[path]}" for path in sorted(mappings, key=len)]
    config = ["--config", f"target.{TARGET}.rustflags=" + json.dumps(remap)]
    common = ["--locked", "-p", PACKAGE, "--target", TARGET, "--lib"]
    run("wasmRelease", [cargo, "build", *config, "--release", *common])
    raw = target / TARGET / "release" / (MODULE + ".wasm")
    pkg = out / "pkg"
    run("bindgen", [cli, "--target", "web", "--out-dir", pkg, raw])
    shutil.copyfile(CRATE / "loader.mjs", pkg / "loader.mjs")
    save(pkg / "package.json", {"private": True, "type": "module"})
    binary = pkg / (MODULE + "_bg.wasm")
    limits = memory_limits(binary)
    module_bytes = binary.read_bytes()
    if any(os.fsencode(path) in module_bytes for path in mappings):
        raise ValueError("A local checkout or Cargo path survived in the generated module")
    if "-zstack-size=4194304" not in (ROOT / ".cargo/config.toml").read_text():
        raise ValueError("Unexpected WASM stack configuration")
    info = {"target": TARGET, "rustc": subprocess.check_output(["rustc", "--version"], env=env, text=True).strip(),
            "wasmBindgen": version, "host": platform.platform(), "runtimePackages": count,
            "stackConfiguredBytes": 4194304, "linearMemory": limits,
            "rawBytes": raw.stat().st_size, "wasmBytes": binary.stat().st_size, "wasmSha256": sha256(binary), "seconds": times}
    if args.build_only:
        save(out / "build.json", info)
        print(f"Built {binary}")
        return
    run("wasmClippy", [cargo, "clippy", *config, *common, "--", "-D", "warnings"])
    run("nativeCliBuild", [cargo, "build", "--release", "--locked", "-p", "aevotum-cli"])
    run("nativeOracleBuild", [cargo, "build", "--release", "--locked", "-p", PACKAGE, "--example", "native_vectors"])
    suffix = ".exe" if os.name == "nt" else ""
    run("preview", [sys.executable, ROOT / "scripts/preview_reports.py", "--binary", target / "release" / ("aevotum" + suffix),
                    "--output", out / "preview"])
    run("nativeOracle", [target / "release/examples" / ("native_vectors" + suffix), out / "data", out / "preview"])
    info["nativeMatrixSha256"] = sha256(out / "data/matrix.json")
    for name in ("matrix.mjs", "node.mjs", "browser.html"):
        shutil.copyfile(CRATE / "tests" / name, out / name)
    run("nodeMatrix", ["node", out / "node.mjs", out / "node-results.json"])
    started = time.monotonic()
    browser = run_browser(chrome, out, out)
    times["chromiumMatrix"] = round(time.monotonic() - started, 3)
    node = json.loads((out / "node-results.json").read_bytes())
    for result in (node, browser):
        if not result["passed"] or result["memoryBytes"]["initial"] != limits["initialBytes"]:
            raise ValueError("Runtime disagreed with the linked memory declaration")
    info.update({"node": node["runtime"], "chromium": browser["runtime"], "passed": True})
    save(out / "verification.json", info)
    print(f"Native, Node and Chromium matched: {node['encodings']} encodings, {node['primitiveCases']} signatures, {node['evidenceCases']} reports. {out}")


if __name__ == "__main__":
    main()

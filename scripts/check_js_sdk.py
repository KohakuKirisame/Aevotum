#!/usr/bin/env python3
"""Verify the packed SDK from a fresh, offline-installed external consumer."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

from check_wasm import FixtureHandler, run_browser
from dev import ROOT
from pack_sdk import PACKAGE


class ConsumerHandler(FixtureHandler):
    entries = {"/browser.html", "/browser.mjs", "/cases.mjs"}
    asset_prefixes = ("/data/", "/node_modules/@aevotum/sdk/dist/", "/node_modules/@aevotum/sdk/wasm/",
                      "/node_modules/@aevotum/sdk/examples/")

    def end_headers(self):
        self.send_header("Content-Security-Policy", "default-src 'none'; script-src 'self' 'unsafe-inline' 'wasm-unsafe-eval'; worker-src 'self'; connect-src 'self'; frame-src 'self'")
        super().end_headers()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True, help="New directory for tarball and measurements")
    parser.add_argument("--wasm-check", type=Path, help="Reuse a trusted full check_wasm.py run")
    parser.add_argument("--browser", required=True, help="Chrome or Chromium executable")
    args = parser.parse_args()
    browser = shutil.which(args.browser)
    if not browser: raise SystemExit("Supply an installed Chrome or Chromium executable")
    browser = str(Path(browser).resolve())
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    wasm = args.wasm_check.resolve() if args.wasm_check else out/"wasm-check"
    start = time.monotonic()
    if not args.wasm_check:
        subprocess.run([sys.executable, ROOT/"scripts/check_wasm.py", "--output", wasm, "--browser", browser], check=True)
    native = json.loads((wasm/"verification.json").read_bytes())
    if not native["passed"] or hashlib.sha256((wasm/"data/matrix.json").read_bytes()).hexdigest() != native["nativeMatrixSha256"]:
        raise ValueError("Invalid native comparison input")
    pack = out/"pack"
    subprocess.run([sys.executable, ROOT/"scripts/pack_sdk.py", "--wasm-build", wasm, "--output", pack], check=True)
    package = json.loads((pack/"package-manifest.json").read_bytes())
    npm = shutil.which("npm")
    with tempfile.TemporaryDirectory(prefix="aevotum-external-consumer-") as tmp:
        consumer = Path(tmp).resolve()
        if consumer.is_relative_to(ROOT): raise ValueError("Use a temp directory outside the checkout")
        (consumer/"package.json").write_text('{"name":"external-consumer","version":"0.0.0","private":true,"type":"module"}')
        subprocess.run([npm, "install", "--offline", "--ignore-scripts", "--no-audit", "--no-fund", pack/package["file"]], cwd=consumer, check=True)
        for test in (PACKAGE/"tests").iterdir():
            if test.is_file(): shutil.copyfile(test, consumer/test.name)
        shutil.copytree(wasm/"data", consumer/"data")
        installed = consumer/"node_modules/@aevotum/sdk"
        if installed.is_symlink() or set(json.loads((installed/"package.json").read_bytes()).get("dependencies", {})):
            raise ValueError("Expected standalone dependency-free installation")
        compiler = pack/"package/node_modules/.bin"/("tsc.cmd" if os.name == "nt" else "tsc")
        subprocess.run([compiler, "--ignoreConfig", "--noEmit", "--strict", "--target", "es2022", "--module", "nodenext",
                        "--lib", "es2022,dom", "types.mts"], cwd=consumer, check=True)
        node_cmd = ["node", "--permission", "--allow-worker", "--allow-fs-read="+str(consumer)]
        output = subprocess.check_output([*node_cmd, "node.mjs", ROOT/"README.md"], cwd=consumer, text=True)
        node = json.loads(output)
        (out/"node-results.json").write_text(json.dumps(node,indent=2)+"\n")
        example = json.loads(subprocess.check_output([*node_cmd, installed/"examples/inspect.mjs", "data/spend"], cwd=consumer))
        fixture = json.loads((consumer/"data/matrix.json").read_bytes())
        spend = next(row["inspect"] for row in fixture["encodings"] if row["file"] == "spend")
        if example != {"intentId":spend["id"], "exactFee":spend["fee"]}: raise ValueError("Node example disagrees with Rust")
        # A missing packaged binary must reject initialization even when the checkout has a good copy.
        module = installed/"wasm/aevotum_sdk_wasm_bg.wasm"
        backup = module.with_suffix(".missing")
        module.rename(backup)
        try:
            subprocess.run([*node_cmd, "--input-type=module", "-e",
                "import { initialize } from '@aevotum/sdk/node'; import {rejects} from './cases.mjs'; await rejects(initialize(),'host','MODULE_UNAVAILABLE');"],
                cwd=consumer, check=True)
        finally: backup.rename(module)
        web = run_browser(browser,consumer,out,ConsumerHandler)
    if not node["passed"] or not web["passed"]: raise ValueError("Installed consumer check failed")
    summary = {"passed":True, "package":package, "nativeMatrixSha256":native["nativeMatrixSha256"], "typeConsumer":"passed",
               "install":"offline tarball outside checkout", "moduleMissing":"host/MODULE_UNAVAILABLE",
               "node":node,"browser":web,"seconds":round(time.monotonic()-start,3)}
    (out/"verification.json").write_text(json.dumps(summary,indent=2)+"\n")
    print(f"Installed SDK passed TypeScript, Node and Chromium: {package['file']}, {package['bytes']} bytes.")


if __name__ == "__main__":
    main()

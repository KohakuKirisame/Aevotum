#!/usr/bin/env python3
"""Build a self-contained, verify-only @aevotum/sdk npm tarball."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tomllib

from dev import ROOT, rust_environment
from desktop_notices import rust_notices

PACKAGE = ROOT / "packages/sdk-js"
SCHEMA = ROOT / "crates/evidence/schema/verification-report-v1.json"
TARGET = "wasm32-unknown-unknown"


def report_types():
    """Render the public fields from the frozen JSON contract; keep integer strings lossless."""
    schema = json.loads(SCHEMA.read_bytes())

    def render(node):
        if "$ref" in node:
            key = node["$ref"].split("/")[-1]
            return key[0].upper() + key[1:]
        if "const" in node:
            return json.dumps(node["const"])
        if "enum" in node:
            return " | ".join(map(json.dumps, node["enum"]))
        if "anyOf" in node:
            return " | ".join(map(render, node["anyOf"]))
        if node["type"] == "object":
            fields = node["properties"]
            assert set(fields) == set(node["required"])
            return "{\n" + "\n".join(f"    readonly {k}: {render(v)};" for k, v in fields.items()) + "\n}"
        if node["type"] in ("string", "null"):
            return node["type"]
        raise ValueError(f"Unknown report type: {node}")

    declarations = ["// Generated from verification-report-v1.json by pack_sdk.py."]
    for name, spec in schema["$defs"].items():
        declarations.append(f"type {name[0].upper() + name[1:]} = {render(spec)};")
    condition = next(c for c in schema["allOf"] if "outcome" in c["if"]["properties"])
    variants = []
    for outcome, clause in (("verified", "then"), ("rejected", "else")):
        fields = {**schema["properties"], **condition[clause]["properties"], "outcome": {"const": outcome}}
        variants.append(render({**schema, "properties": fields}))
    declarations.append("export type VerificationReport = " + " | ".join(variants) + ";")
    return "\n\n".join(declarations) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True, help="New directory for tarball and build records")
    parser.add_argument("--wasm-build", type=Path, help="Reuse a trusted build from scripts/check_wasm.py")
    args = parser.parse_args()
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    wasm = args.wasm_build.resolve() if args.wasm_build else out / "wasm-build"
    if not args.wasm_build:
        subprocess.run([sys.executable, ROOT/"scripts/check_wasm.py", "--build-only", "--output", wasm], check=True)
    record = json.loads(next(p for p in (wasm/"build.json", wasm/"verification.json") if p.is_file()).read_bytes())
    version = tomllib.loads((ROOT/"crates/sdk-wasm/Cargo.toml").read_text())["target"]['cfg(target_arch = "wasm32")']["dependencies"]["wasm-bindgen"]["version"].lstrip("=")
    src = wasm / "pkg"
    binary = src / "aevotum_sdk_wasm_bg.wasm"
    if (record["target"] != TARGET or record["wasmBindgen"] != version
            or hashlib.sha256(binary.read_bytes()).hexdigest() != record["wasmSha256"]):
        raise ValueError("Incompatible WASM build or binary digest")
    stage = out/"package"
    stage.mkdir()
    for name in ("package.json", "package-lock.json", "tsconfig.json", "README.md", "NOTICE", "build.mjs"):
        shutil.copyfile(PACKAGE/name, stage/name)
    shutil.copytree(PACKAGE/"src", stage/"src")
    shutil.copytree(PACKAGE/"examples", stage/"examples")
    (stage/"src/report.ts").write_text(report_types())
    shutil.copytree(src, stage/"wasm", ignore=shutil.ignore_patterns("package.json"))
    [snippet] = (stage/"wasm/snippets").glob("*/src/host.js")
    path = "./" + snippet.relative_to(stage/"wasm").as_posix()
    (stage/"wasm/views.js").write_text(f'export {{ byteLength, byteView }} from "{path}";\n')
    env = rust_environment() if (ROOT/".tools/rustup").is_dir() else os.environ.copy()

    def output(*cmd):
        return subprocess.check_output(cmd, cwd=ROOT, env=env, text=True)
    shutil.copyfile(ROOT/"LICENSE", stage/"LICENSE")
    library = Path(output("rustc", "--print", "sysroot").strip())/"share/doc/rust/COPYRIGHT-library.html"
    shutil.copyfile(library, stage/"RUST-LIBRARY-COPYRIGHT.html")
    notices = rust_notices(output, TARGET, "aevotum-sdk-wasm", product="Aevotum TypeScript SDK")
    dependencies = json.loads((wasm/"dependencies.json").read_bytes())
    third_party = {name: p["version"] for name, p in dependencies.items() if not name.startswith("aevotum-")}
    notice_index = notices.decode().split("\n\n")
    for name, ver in third_party.items():
        paragraphs = [part for part in notice_index if part.startswith(f"{name} {ver} | ")]
        if len(paragraphs) != 1 or "\n  " not in paragraphs[0]:
            raise ValueError(f"Missing license texts for {name} {ver}")
    (stage/"THIRD-PARTY-NOTICES.txt").write_bytes(notices)
    npm = shutil.which("npm")
    subprocess.run([npm, "ci", "--ignore-scripts", "--no-audit", "--no-fund"], cwd=stage, check=True)
    tsc = stage / "node_modules/.bin" / ("tsc.cmd" if os.name == "nt" else "tsc")
    subprocess.run([tsc, "-p", stage/"tsconfig.json"], cwd=stage, check=True)
    for declaration in (stage/"dist").glob("*.d.ts"):
        if declaration.stem not in ("api.d", "report.d", "node.d", "browser.d"):
            declaration.unlink()
    for declaration in (stage/"wasm").glob("*.d.ts"):
        declaration.unlink()
    packed_output = json.loads(subprocess.check_output([npm, "pack", "--json", "--ignore-scripts", "--pack-destination", out], cwd=stage))
    [packed] = packed_output.values() if isinstance(packed_output, dict) else packed_output
    tarball = out / packed["filename"]
    with tarfile.open(tarball) as archive:
        files = set()
        for member in archive:
            if not member.isfile() or not member.name.startswith("package/") or ".." in Path(member.name).parts:
                raise ValueError("Unexpected package entry: " + member.name)
            name = member.name[len("package/"):]
            if name in files: raise ValueError("Duplicate package entry: " + name)
            files.add(name)
        required = {"package.json", "build.mjs", "LICENSE", "NOTICE", "README.md", "THIRD-PARTY-NOTICES.txt", "RUST-LIBRARY-COPYRIGHT.html",
                    "examples/browser.html", "examples/inspect.mjs", "wasm/views.js", "wasm/loader.mjs",
                    "wasm/aevotum_sdk_wasm.js", "wasm/aevotum_sdk_wasm_bg.wasm", snippet.relative_to(stage).as_posix()}
        required.update("dist/"+name+".js" for name in ("api", "browser", "browser-worker", "client", "inputs", "messages",
                                                       "node", "node-worker", "report", "worker"))
        required.update("dist/"+name+".d.ts" for name in ("api", "report", "node", "browser"))
        if files != required: raise ValueError(f"Unexpected or missing package files: {files ^ required}")
        for name in files:
            if archive.extractfile("package/"+name).read() != (stage/name).read_bytes():
                raise ValueError(f"Packed bytes differ: {name}")
    result = {"name": packed["name"], "version": packed["version"], "file": tarball.name, "bytes": tarball.stat().st_size,
              "sha256": hashlib.sha256(tarball.read_bytes()).hexdigest(), "wasmSha256": record["wasmSha256"],
              "wasmBindgen": version, "typescript": output(tsc, "--version").strip(),
              "thirdPartyRuntimeNotices": len(third_party), "files": sorted(files)}
    (out/"package-manifest.json").write_text(json.dumps(result, indent=2)+"\n")
    print(f"Packed and checked {len(files)} files: {tarball}")


if __name__ == "__main__":
    main()

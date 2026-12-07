#!/usr/bin/env python3
"""Exercise installed SDK bindings against the same recovery, pin and rejection cases."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
import zipfile

from dev import ROOT

CONSUMERS = ROOT / "crates/sdk-native/tests/consumers"
REPORTS = ROOT / "crates/evidence/tests/fixtures/reports"
JNA_SHA256 = "b3a9408e7c51e08ef0e3bfcc08f443f6ec0f6191ba8cd7c18d53d2b22e5bdbc0"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", required=True, type=Path)
    parser.add_argument("--bundle", required=True, type=Path, help="preview_reports recovery.evidence")
    parser.add_argument("--languages", nargs="+", required=True,
                        choices=["python", "java", "kotlin", "cpp", "swift", "php"])
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    bundle = args.bundle.resolve()
    catalog = json.loads((REPORTS/"cases.json").read_bytes())
    genesis = catalog["trusted_genesis"]
    endpoint = catalog["endpoints"]["recovery"]
    text = "aev1:" + genesis + ":" + endpoint + ":" + "03" * 32
    events, height, execution = endpoint.split(":")
    pin = hashlib.sha3_384(b"AEVOTUM/EXTERNAL_CHECKPOINT/v1\0" + bytes.fromhex(genesis) +
                          int(events).to_bytes(8, "big") + int(height).to_bytes(8, "big") +
                          bytes.fromhex(execution) + bytes([3])*32).digest()
    matched, truncated = (json.loads((REPORTS/(n+".json")).read_bytes()) for n in ("matched", "truncated"))
    env = os.environ.copy()
    observed = {}
    with tempfile.TemporaryDirectory(prefix="aevotum-consumer-") as directory:
        work = Path(directory)
        kit = work/"sdk"
        with zipfile.ZipFile(args.archive) as z:
            z.extractall(kit)
        libdir = kit/"lib"
        library = next(p for p in libdir.iterdir() if p.suffix in (".dll", ".so", ".dylib"))
        bindings = kit/"bindings"

        def run(*cmd, capture=False):
            return subprocess.run([str(x) for x in cmd], cwd=work, env=env, check=True,
                                  stdout=subprocess.PIPE if capture else None, text=True).stdout

        commands = {}
        if "python" in args.languages:
            env["PYTHONPATH"] = str(work/"python")
            run(sys.executable, "-m", "pip", "install", "--disable-pip-version-check", "--no-deps",
                "--target", env["PYTHONPATH"], bindings/"python")
            commands["python"] = [sys.executable, CONSUMERS/"probe.py"]
        if "cpp" in args.languages:
            run(env.get("CXX", "c++"), "-std=c++17", "-I"+str(kit/"include"), CONSUMERS/"probe.cpp",
                "-L"+str(libdir), "-laevotum_sdk_native", "-Wl,-rpath,"+str(libdir), "-o", work/"cpp")
            commands["cpp"] = [work/"cpp"]
        if "php" in args.languages:
            env["AEVOTUM_PHP_BINDING"] = str(bindings/"php/src/Verifier.php")
            commands["php"] = ["php", "-d", "ffi.enable=1", CONSUMERS/"probe.php"]
        if {"java", "kotlin"} & set(args.languages):
            jar = Path(env.get("JNA_JAR", work/"jna.jar")).resolve()
            if not jar.is_file():
                try:
                    urllib.request.urlretrieve("https://repo.maven.apache.org/maven2/net/java/dev/jna/jna/5.17.0/jna-5.17.0.jar", jar)
                except urllib.error.URLError:
                    urllib.request.urlretrieve("https://raw.githubusercontent.com/java-native-access/jna/5.17.0/dist/jna.jar", jar)
            if hashlib.sha256(jar.read_bytes()).hexdigest() != JNA_SHA256:
                raise ValueError("JNA checksum mismatch")
            classes = work/"classes"
            classes.mkdir()
            classpath = os.pathsep.join(map(str, (jar, classes)))
            run("javac", "-source", "8", "-target", "8", "-Xlint:-options", "-classpath", jar, "-d", classes,
                bindings/"jvm/src/main/java/dev/aevotum/Verifier.java", CONSUMERS/"Probe.java")
            if "java" in args.languages:
                commands["java"] = ["java", "-classpath", classpath, "Probe"]
            if "kotlin" in args.languages:
                run(shutil.which("kotlinc"), CONSUMERS/"Probe.kt", "-classpath", classpath, "-include-runtime", "-d", work/"probe.jar")
                commands["kotlin"] = ["java", "-classpath", classpath + os.pathsep + str(work/"probe.jar"), "ProbeKt"]
        if "swift" in args.languages:
            app = work/"swift-consumer"
            (app/"Sources/Probe").mkdir(parents=True)
            dep = json.dumps(str(bindings/"swift"))
            (app/"Package.swift").write_text(
                '// swift-tools-version: 5.9\nimport PackageDescription\n'
                f'let package = Package(name: "Probe", dependencies: [.package(name: "Aevotum", path: {dep})], '
                'targets: [.executableTarget(name: "Probe", dependencies: [.product(name: "Aevotum", package: "Aevotum")])])\n')
            shutil.copyfile(CONSUMERS/"main.swift", app/"Sources/Probe/main.swift")
            env["PKG_CONFIG_PATH"] = str(libdir/"pkgconfig")
            build = ["swift", "build", "--package-path", app, "-c", "release", "-Xcc", "-I"+str(kit/"include"),
                     "-Xlinker", "-L"+str(libdir), "-Xlinker", "-rpath", "-Xlinker", libdir]
            run(*build)
            commands["swift"] = [Path(run(*build, "--show-bin-path", capture=True).strip())/"Probe"]
        short = work/"truncated"
        short.write_bytes(bundle.read_bytes()[:-1])
        cases = [
            ("matched", bundle, text, pin, matched),
            ("wrong-pin", bundle, text, bytes(48), -3),
            ("different-subject", bundle, text[:-2]+"04", pin, -3),
            ("malformed-descriptor", bundle, text+":", pin, -2),
            ("truncated-bundle", short, text, pin, truncated),
        ]
        for lang, command in commands.items():
            for case, source, descriptor, receipt, expected in cases:
                receipt_path = work/"pin"
                receipt_path.write_bytes(receipt)
                generated = work/"commitment"
                generated.unlink(missing_ok=True)
                result = json.loads(run(*command, library, source, descriptor, receipt_path, generated, capture=True))
                if result != expected or (descriptor == text and generated.read_bytes() != pin):
                    raise ValueError(f"{lang}/{case}: result differs from the native reference")
            observed[lang] = [row[0] for row in cases]
            print(lang, "passed", flush=True)
    args.output.write_text(json.dumps({"platform": platform.platform(), "architecture": platform.machine(),
        "archiveSha256": hashlib.sha256(args.archive.read_bytes()).hexdigest(), "commitment": pin.hex(),
        "bundleSha256": hashlib.sha256(bundle.read_bytes()).hexdigest(), "cases": observed}, indent=2)+"\n")


if __name__ == "__main__":
    main()

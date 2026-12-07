#!/usr/bin/env python3
"""Build a relocatable native SDK kit for one Rust target."""
import argparse
import os
from pathlib import Path
import shutil
import subprocess
import tomllib
import zipfile

from desktop_notices import rust_notices
from dev import ROOT, rust_environment

CRATE = "aevotum-sdk-native"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", required=True)
    parser.add_argument("--output", type=Path, required=True, help="New output directory")
    args = parser.parse_args()
    target = args.target
    supported = {"aarch64-apple-darwin", "x86_64-pc-windows-msvc", "x86_64-unknown-linux-gnu",
                 "aarch64-apple-ios", "aarch64-apple-ios-sim", "aarch64-linux-android"}
    if target not in supported:
        parser.error("Choose one of " + ", ".join(sorted(supported)))
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    kit = out / "kit"
    include, lib = kit / "include", kit / "lib"
    include.mkdir(parents=True)
    (lib / "pkgconfig").mkdir(parents=True)
    env = rust_environment() if (ROOT / ".tools/rustup").is_dir() else os.environ.copy()
    # Release binaries should not carry user-specific checkout paths.
    flags = env.get("CARGO_ENCODED_RUSTFLAGS")
    extra = [f"--remap-path-prefix={ROOT}=/aevotum"]
    if env.get("CARGO_HOME"):
        extra.append("--remap-path-prefix=" + env["CARGO_HOME"] + "=/cargo")
    if flags:
        extra.insert(0, flags)
    elif env.get("RUSTFLAGS"):
        import shlex
        extra = shlex.split(env["RUSTFLAGS"]) + extra
    env["CARGO_ENCODED_RUSTFLAGS"] = "\x1f".join(extra)

    def output(*cmd):
        return subprocess.check_output(cmd, cwd=ROOT, env=env, encoding="utf-8")

    subprocess.run(["cargo", "build", "--release", "--locked", "--target", target, "-p", CRATE],
                   cwd=ROOT, env=env, check=True)
    build = Path(env.get("CARGO_TARGET_DIR", ROOT / "target")) / target / "release"
    if "windows" in target:
        shutil.copyfile(build/"aevotum_sdk_native.dll", lib/"aevotum_sdk_native.dll")
        shutil.copyfile(build/"aevotum_sdk_native.dll.lib", lib/"aevotum_sdk_native.lib")
    elif "ios" in target:
        shutil.copyfile(build/"libaevotum_sdk_native.a", lib/"libaevotum_sdk_native.a")
    else:
        ext = "dylib" if "darwin" in target else "so"
        binary = "libaevotum_sdk_native." + ext
        shutil.copyfile(build/binary, lib/binary)
        if "darwin" in target:
            subprocess.run(["install_name_tool", "-id", "@rpath/" + binary, lib/binary], check=True)
            subprocess.run(["codesign", "--force", "--sign", "-", lib/binary], check=True)
    shutil.copyfile(ROOT/"crates/sdk-native/include/aevotum.h", include/"aevotum.h")
    shutil.copyfile(ROOT/"packages/sdk-cpp/include/aevotum.hpp", include/"aevotum.hpp")
    version = tomllib.loads((ROOT/"crates/sdk/Cargo.toml").read_text())["package"]["version"]
    (lib/"pkgconfig/aevotum.pc").write_text(
        "prefix=${pcfiledir}/../..\nlibdir=${prefix}/lib\nincludedir=${prefix}/include\n\n"
        f"Name: Aevotum\nDescription: Aevotum native evidence SDK\nVersion: {version}\n"
        "Libs: -L${libdir} -laevotum_sdk_native\nCflags: -I${includedir}\n")
    binding_files = {
        "cpp": ["CMakeLists.txt", "include/aevotum.hpp"],
        "python": ["pyproject.toml", "aevotum_sdk/__init__.py"],
        "jvm": ["pom.xml", "src/main/java/dev/aevotum/Verifier.java"],
        "swift": ["Package.swift", "Sources/Aevotum/Verifier.swift", "Sources/CAevotum/module.modulemap",
                  "Sources/CAevotum/shim.h"],
        "php": ["composer.json", "src/Verifier.php"],
    }
    for language, files in binding_files.items():
        for name in files:
            dest = kit/"bindings"/language/name
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT/"packages"/("sdk-" + language)/name, dest)
    for name in ("NOTICE", "LICENSE"):
        shutil.copyfile(ROOT/name, kit/name)
    shutil.copyfile(ROOT/"packages/README.md", kit/"README.md")
    shutil.copyfile(ROOT/"crates/evidence/schema/verification-report-v1.json", kit/"verification-report-v1.json")
    (kit/"THIRD-PARTY-NOTICES.txt").write_bytes(rust_notices(output, target, CRATE, "Aevotum Native SDK"))
    sysroot = Path(output("rustc", "--print", "sysroot").strip())
    shutil.copyfile(sysroot/"share/doc/rust/COPYRIGHT-library.html", kit/"RUST-LIBRARY-COPYRIGHT.html")
    archive = out/f"aevotum-sdk-{version}-{target}.zip"
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as z:
        for path in sorted(kit.rglob("*")):
            if path.is_file():
                z.write(path, path.relative_to(kit))
    print(archive)


if __name__ == "__main__":
    main()

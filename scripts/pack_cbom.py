#!/usr/bin/env python3
"""Package a native standalone Scanner with the license texts for its runtime libraries."""
import argparse
import hashlib
import os
from pathlib import Path
import subprocess
import zipfile

from desktop_notices import rust_notices
from dev import ROOT, rust_environment


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    env = rust_environment() if (ROOT/".tools/rustup").is_dir() else os.environ.copy()

    def output(*cmd):
        return subprocess.check_output(cmd, cwd=ROOT, env=env, encoding="utf-8")

    target = next(l.split(": ",1)[1] for l in output("rustc","-vV").splitlines() if l.startswith("host: "))
    env["CARGO_ENCODED_RUSTFLAGS"] = "\x1f".join([f"--remap-path-prefix={ROOT}=/aevotum",
        f"--remap-path-prefix={env.get('CARGO_HOME', Path.home()/'.cargo')}=/cargo"])
    subprocess.run(["cargo","build","--locked","--release","--target",target,"-p","aevotum-scanner","--bin","aevotum-cbom"],
                   env=env,cwd=ROOT,check=True)
    name = "aevotum-cbom" + (".exe" if os.name=="nt" else "")
    binary = Path(env.get("CARGO_TARGET_DIR",ROOT/"target"))/target/"release"/name
    dest = args.output.resolve()
    dest.mkdir(parents=True,exist_ok=False)
    archive = dest / f"aevotum-cbom-{target}.zip"
    sysroot = Path(output("rustc","--print","sysroot").strip())
    files = {name: binary.read_bytes(), "LICENSE": (ROOT/"LICENSE").read_bytes(),
             "NOTICE": (ROOT/"NOTICE").read_bytes(),
             "THIRD-PARTY-NOTICES.txt": rust_notices(output,target,"aevotum-scanner","Aevotum CBOM Scanner"),
             "RUST-LIBRARY-COPYRIGHT.html": (sysroot/"share/doc/rust/COPYRIGHT-library.html").read_bytes()}
    with zipfile.ZipFile(archive,"w") as z:
        for filename, contents in files.items():
            entry = zipfile.ZipInfo(filename, (1980,1,1,0,0,0))
            entry.create_system = 3
            entry.external_attr = (0o100755 if filename == name else 0o100644) << 16
            z.writestr(entry, contents, compress_type=zipfile.ZIP_DEFLATED)
    print(hashlib.sha256(archive.read_bytes()).hexdigest(),archive.name)


if __name__ == "__main__":
    main()

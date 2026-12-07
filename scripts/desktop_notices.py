"""Collect the attribution and source information that accompanies native binary downloads."""

from hashlib import sha256
import json
from pathlib import Path


def rust_notices(output, target, package, product="Aevotum Vault Desktop"):
    listing = output(
        "cargo",
        "tree",
        "--locked",
        "--target",
        target,
        "-p",
        package,
        "--edges",
        "normal",
        "--prefix",
        "none",
        "--format",
        "{p}",
    )
    resolved = {tuple(line.split()[:2]) for line in listing.splitlines()}
    metadata = json.loads(
        output(
            "cargo",
            "metadata",
            "--locked",
            "--filter-platform",
            target,
            "--format-version",
            "1",
        )
    )
    index = [f"Rust dependencies in the {product} build", target, ""]
    texts = {}
    packages = sorted(metadata["packages"], key=lambda p: (p["name"], p["version"]))
    for p in packages:
        name, version = p["name"], p["version"]
        if not p["source"] or (name, "v" + version) not in resolved:
            continue
        index.append(f"{name} {version} | {p['license'] or 'see source license'}")
        index.append(f"https://static.crates.io/crates/{name}/{name}-{version}.crate")
        root = Path(p["manifest_path"]).parent
        files = set()
        for item in root.iterdir():
            if item.name.upper().startswith(
                ("LICENSE", "LICENCE", "COPYING", "NOTICE", "COPYRIGHT")
            ):
                if item.is_dir():
                    files.update(f for f in item.rglob("*") if f.is_file())
                else:
                    files.add(item)
        if p.get("license_file"):
            files.add(root / p["license_file"])
        for path in sorted(files):
            contents = path.read_text(encoding="utf-8", errors="replace").strip()
            key = sha256(contents.encode()).hexdigest()
            texts.setdefault(key, contents)
            index.append(f"  {path.relative_to(root)} | {key}")
        index.append("")
    for key, contents in sorted(texts.items()):
        index.extend([key, contents, ""])
    return "\n".join(index).encode("utf-8")

"""Check the frontend production graph and its shipped license texts against the npm lock."""

import hashlib
import json
from pathlib import Path
import re

APP = Path(__file__).resolve().parents[1] / "apps/vault-desktop"
HEADER = re.compile(r"^## (.+?) - (\S+) \(([^\n]+)\)$", re.MULTILINE)
# Each expression has a reviewed, redistributable choice with the full text in the bundle.
LICENSE_FILE = {"MIT": "LICENSE", "Apache-2.0 OR MIT": "LICENSE-APACHE-2.0"}


def audit(notices, app=APP):
    lock = json.loads((app / "package-lock.json").read_bytes())["packages"]
    headings = list(HEADER.finditer(notices))
    bundled = {}
    for i, match in enumerate(headings):
        key = match.groups()
        if key in bundled:
            raise ValueError(f"Duplicate frontend notice for {key[0]}")
        end = headings[i + 1].start() if i + 1 < len(headings) else len(notices)
        bundled[key] = notices[match.end() : end].strip()
    expected = set()
    for path, entry in lock.items():
        if not path or entry.get("dev"):
            continue
        installed = app / path
        package = json.loads((installed / "package.json").read_bytes())
        key = (package["name"], entry["version"], entry["license"])
        if (package["version"], package["license"]) != key[1:] or key[
            2
        ] not in LICENSE_FILE:
            raise ValueError(f"Unreviewed version or license for {key[0]}")
        text = (installed / LICENSE_FILE[key[2]]).read_text(encoding="utf-8").strip()
        if not text or bundled.get(key) != text:
            raise ValueError(f"Missing or incomplete frontend license for {key[0]}")
        expected.add(key)
    if not expected or set(bundled) != expected:
        raise ValueError(
            "Bundled frontend packages differ from the locked production graph"
        )
    return sorted(
        f"{name}@{version} ({license})" for name, version, license in expected
    )


def check():
    notices = (APP / "dist/frontend-licenses.txt").read_text(encoding="utf-8")
    packages = audit(notices)
    font = APP / "src/dm-sans.woff2"
    copies = list((APP / "dist/assets").glob("*.woff2"))
    if len(copies) != 1 or copies[0].read_bytes() != font.read_bytes():
        raise ValueError("Review the fonts included in the frontend")
    terms = (font.parent / "dm-sans-OFL.txt").read_text(encoding="utf-8")
    if (
        "DM Sans Project Authors" not in terms
        or "SIL OPEN FONT LICENSE Version 1.1" not in terms
    ):
        raise ValueError("Missing DM Sans attribution or OFL terms")
    print(
        "Frontend licenses passed: " + ", ".join(packages) + "; DM Sans (OFL-1.1).",
        flush=True,
    )
    return {
        "npm": packages,
        "font": "DM Sans (OFL-1.1)",
        "notices_sha256": hashlib.sha256(notices.encode()).hexdigest(),
    }


if __name__ == "__main__":
    check()

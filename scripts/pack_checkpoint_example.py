#!/usr/bin/env python3
"""Package the public synthetic recovery fixture and a pinned example release subject."""
import argparse
import hashlib
import json
from pathlib import Path
import zipfile

from dev import ROOT


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bundle", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    reports = ROOT / "crates/evidence/tests/fixtures/reports"
    case = json.loads((reports/"matched.json").read_bytes())
    data = args.bundle.read_bytes()
    if hashlib.sha3_384(b"AEVOTUM/REPORT_INPUT/v1\0" + data).hexdigest() != case["input_digest"]:
        raise ValueError("Bundle differs from the public recovery fixture")
    # Exact UTF-8 release-manifest bytes. No external service or receipt is implied.
    subject = b'{"name":"aevotum-public-recovery-example","version":"1"}\n'
    digest = hashlib.sha256(subject).digest()
    genesis = case["trusted_genesis"]
    end = case["expected_endpoint"]
    count, height, execution = end["event_count"], end["height"], end["execution_digest"]
    descriptor = f"aev1:{genesis}:{count}:{height}:{execution}:{digest.hex()}".encode("ascii")
    pin = hashlib.sha3_384(b"AEVOTUM/EXTERNAL_CHECKPOINT/v1\0" + bytes.fromhex(genesis) +
                          int(count).to_bytes(8, "big") + int(height).to_bytes(8, "big") +
                          bytes.fromhex(execution) + digest).digest()
    with zipfile.ZipFile(args.output, "x", zipfile.ZIP_DEFLATED) as z:
        for name, value in {"release.json": subject, "recovery.evidence": data, "checkpoint.txt": descriptor,
                            "pin.bin": pin, "report.json": (reports/"matched.json").read_bytes(),
                            "README.txt": b"Public synthetic recovery fixture. pin.bin is a saved test pin. "
                                          b"In production authenticate the pin through your configured anchor.\n"
                                          b"See https://aevotum.dev/docs/#external-checkpoints\n"}.items():
            z.writestr(name, value)
    print(f"{args.output}: expected outcome verified at height {height}; commitment {pin.hex()}")


if __name__ == "__main__":
    main()

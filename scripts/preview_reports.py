#!/usr/bin/env python3
"""Regenerate the N0 Preview consumer fixtures in a new directory."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "crates/evidence/tests/fixtures/reports"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True, help="New directory for the evidence and reports")
    parser.add_argument("--binary", type=Path, help="Use this built CLI; skip Cargo")
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    if args.binary:
        binary = args.binary.resolve()
    else:
        subprocess.run([sys.executable, ROOT / "scripts/dev.py", "cargo", "build", "--release", "--locked",
                        "-p", "aevotum-cli"], cwd=ROOT, check=True)
        binary = ROOT / "target/release/aevotum"
    histories = output / "histories"
    subprocess.run([sys.executable, ROOT / "scripts/evidence_demo.py", "--binary", binary, "--output", histories],
                   cwd=output, check=True)
    (histories / "truncated.evidence").write_bytes((histories / "recovery.evidence").read_bytes()[:-1])
    catalog = json.loads((FIXTURES / "cases.json").read_bytes())
    # The producer's fixed, independently saved contexts precede these regenerated reports.
    for history in json.loads((histories / "results.json").read_bytes())["scenarios"]:
        if (history["external_expected_endpoint"] != catalog["endpoints"][history["scenario"]]
                or history["external_trusted_genesis"] != catalog["trusted_genesis"]):
            raise ValueError("Producer's checkpoint differs from the frozen context")
    schema = subprocess.check_output([binary, "evidence", "report-schema"])
    if schema != (ROOT / "crates/evidence/schema/verification-report-v1.json").read_bytes():
        raise ValueError("Embedded VerificationReport schema differs from the source file")
    (output / "verification-report-v1.json").write_bytes(schema)
    (output / "cases.json").write_bytes((FIXTURES / "cases.json").read_bytes())
    for case in catalog["cases"]:
        sample = histories / (case["input"] + ".evidence")
        frozen = json.loads((FIXTURES / (case["id"] + ".json")).read_bytes())
        result = subprocess.run([binary, "evidence", "report", sample, case["trusted_genesis"],
                                 catalog["endpoints"][case["endpoint"]]], capture_output=True, timeout=60)
        code = 0 if frozen["outcome"] == "verified" else 2
        report = json.loads(result.stdout)
        digest = hashlib.sha3_384(b"AEVOTUM/REPORT_INPUT/v1\0" + sample.read_bytes()).hexdigest()
        if result.returncode != code or result.stderr or report != frozen or report["input_digest"] != digest:
            raise ValueError("Unexpected consumer report: " + case["id"])
        (output / (case["id"] + ".json")).write_text(json.dumps(report, indent=2) + "\n")
    print(f"Verified {len(catalog['cases'])} frozen VerificationReport fixtures: {output}")


if __name__ == "__main__":
    main()

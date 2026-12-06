#!/usr/bin/env python3
"""Run PUBLIC SYNTHETIC N0 recovery scenarios. Never use fixture keys for assets."""
import argparse
import json
from pathlib import Path
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
TRUSTED = "23a499137752ee08769112a3bec5ebb5451079be32c5c24ce80ab9008ab3f10907d8db0714f270666bf8829f14a258a8"
NORMAL = [("height", 1), "create", ("height", 2), "fund-1000", ("height", 10), "begin", "spend-100",
          ("height", 11), "credit-50", ("height", 29), "complete", ("height", 30), "complete", "complete",
          ("height", 31), "spend-stale-epoch", "spend-old-key", "spend-new-0"]
PRE_FREEZE = [("height", 1), "create", ("height", 2), "fund-1000", ("height", 9), "spend-950",
              ("height", 10), "begin", ("height", 30), "complete"]


def manifest(directory, name, sequence):
    lines = []
    for event in sequence:
        if isinstance(event, tuple):
            lines.append(f"height {event[1]}")
        else:
            prefix = "" if event == "create" else "transitions/"
            lines.append(f"apply {prefix}{event}.cbor {prefix}{event}-witnesses.cbor")
    path = directory / (name + ".steps")
    path.write_text("\n".join(lines) + "\n")
    return path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True, help="New output directory, preferably under .local/")
    parser.add_argument("--binary", type=Path, help="Use an explicitly supplied built CLI; skip Cargo build")
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    if args.binary:
        binary = args.binary.resolve()
    else:
        subprocess.run([sys.executable, "scripts/dev.py", "cargo", "build", "--locked", "-p", "aevotum-cli"], cwd=ROOT, check=True)
        binary = ROOT / "target/debug/aevotum"
    inputs = output / "inputs"
    shutil.copytree(ROOT / "crates/policy/tests/fixtures", inputs)
    results = []
    for name, sequence, balances, fees in [("recovery", NORMAL, [944, 999048], 8), ("pre-freeze", PRE_FREEZE, [44, 999949], 7)]:
        steps = manifest(inputs, name, sequence)
        log = output / (name + ".local")
        run = subprocess.run([str(binary), "local", "run", str(steps), str(log), TRUSTED], capture_output=True, check=True)
        replay = subprocess.run([str(binary), "local", "replay", str(log), TRUSTED], capture_output=True, check=True)
        if run.stdout != replay.stdout:
            raise SystemExit(f"New-process replay differs: {name}")
        actual = json.loads(run.stdout)
        if actual["execution_profile"] != "local" or sorted(int(a["balance"]) for a in actual["state"]["accounts"]) != balances or int(actual["state"]["fee_pool"]) != fees:
            raise SystemExit(f"Unexpected accounting: {name}")
        (output / (name + ".json")).write_bytes(run.stdout)
        results.append({"scenario": name, "events": len(sequence), "balances": balances, "fee_pool": fees,
                        "summary": actual["summary"], "new_process_replay": "byte-identical"})
    (output / "results.json").write_text(json.dumps({"execution_profile": "local", "synthetic_public_inputs": True,
        "trusted_genesis": TRUSTED, "scenarios": results}, indent=2) + "\n")
    print(f"Local recovery and pre-freeze scenarios passed; new-process replay matched. Evidence: {output}")


if __name__ == "__main__":
    main()

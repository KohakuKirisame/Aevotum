#!/usr/bin/env python3
"""Build a public synthetic offline wallet case and replay its signed payment on the N1 application."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

from check_agreements import restrict_test_keys
from dev import ROOT, rust_environment


def frame(intent, witnesses):
    data = intent.read_bytes()
    return (len(data).to_bytes(4, "big") + data + witnesses.read_bytes()).hex()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path, help="New directory for public synthetic fixtures")
    parser.add_argument("--verify-export", type=Path, help="Verify an existing installed wallet export for 10 units, expiring at height 20")
    args = parser.parse_args()
    output = args.directory.resolve()
    output.mkdir(parents=True, exist_ok=False)
    env = rust_environment() if (ROOT / ".tools/rustup").is_dir() else os.environ.copy()
    cargo = shutil.which("cargo", path=env["PATH"])
    def run(program, *argv, capture=False):
        result = subprocess.run([program, *argv], cwd=ROOT, env=env, check=True,
                                stdout=subprocess.PIPE if capture else None)
        return json.loads(result.stdout) if capture else None

    target = Path(run(cargo, "metadata", "--locked", "--format-version", "1", "--no-deps", capture=True)["target_directory"])
    if (sys.platform == "darwin" or os.name == "nt") and not (ROOT / "apps/vault-desktop/dist/index.html").exists():
        subprocess.run([sys.executable, ROOT / "scripts/check_desktop.py", "--frontend-only"], cwd=ROOT, check=True)
    run(cargo, "build", "--locked", "--release", "-p", "aevotum-n1")
    run(cargo, "build", "--locked", "--release", "-p", "aevotum-vault-desktop", "--example", "wallet_payment_smoke")
    ext = ".exe" if os.name == "nt" else ""
    node = target / "release" / ("aevotum-n1" + ext)
    demo = target / "release/examples" / ("wallet_payment_smoke" + ext)
    inputs = ROOT / "crates/policy/tests/fixtures"
    subjects = run(demo, "--subjects", inputs, capture=True)
    genesis = run(node, "genesis", inputs, capture=True)
    with tempfile.TemporaryDirectory() as work:
        raw = Path(work)
        for name in ("bootstrap.cbor", "create.cbor"):
            shutil.copyfile(inputs / name, raw / name)
        worker = subprocess.Popen([node, "worker", raw / "store", inputs, genesis["genesis"]],
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        def request(**args):
            worker.stdin.write(json.dumps(args) + "\n")
            worker.stdin.flush()
            result = json.loads(worker.stdout.readline())
            if "error" in result:
                raise RuntimeError(result["error"])
            return result["ok"]

        def block(height, *transactions):
            result = request(op="finalize", height=height, txs=list(transactions))
            request(op="commit")
            return result

        def proof(height, key):
            return bytes.fromhex(request(op="query", height=height, key=key)["data"])

        try:
            # Matches the same N1 application that CometBFT calls. This fixture
            # establishes its own test checkpoint independently from the proof files.
            funded = block(1, frame(inputs / "create.cbor", inputs / "create-witnesses.cbor"),
                           frame(inputs / "transitions/fund-1000.cbor", inputs / "transitions/fund-1000-witnesses.cbor"))
            if funded["codes"] != ["OK", "OK"]:
                raise RuntimeError(funded)
            metadata = dict(network=genesis["chain_id"], chain_id=genesis["chain"],
                            genesis=genesis["genesis"], header_height=2, app_hash=funded["root"], **subjects)
            (raw / "funded.json").write_text(json.dumps(metadata))
            for name, key in [("meta", "meta"), ("sender", "account/" + subjects["sender"]),
                              ("recipient", "account/" + subjects["recipient"])]:
                (raw / (name + "-funded.proof")).write_bytes(proof(1, key))
            run(demo, "--fixtures", raw, output)
            restrict_test_keys(output)
            pin_path = output / "wallet-pin.json"
            pin = json.loads(pin_path.read_bytes())
            source_bundle = json.loads((output / "sender.avproof").read_bytes())
            controls = []
            def negative(label, code, *args):
                process = subprocess.run([demo, *args], cwd=ROOT, env=env, capture_output=True, text=True)
                if process.returncode == 0 or process.stderr.strip() != code:
                    raise RuntimeError((label, process.returncode, process.stderr))
                controls.append(dict(case=label, code=code))

            def inspect_args(cp, bundle, address):
                return ("--inspect", cp, bundle, address)

            negative("unrelated address", "WALLET_PROOF_REJECTED", *inspect_args(
                pin_path, output / "sender.avproof", subjects["recipient"]))
            for label, field, patch, code in [
                ("substituted AppHash", "app_hash", "00" * 32, "WALLET_PROOF_REJECTED"),
                ("wrong root header height", "header_height", "3", "WALLET_PROOF_REJECTED"),
                ("wrong application genesis", "genesis", "00" * 48, "WALLET_NETWORK_MISMATCH"),
                ("wrong consensus network", "network", "other-network", "WALLET_NETWORK_MISMATCH"),
            ]:
                altered = raw / "altered.json"
                altered.write_text(json.dumps({**pin, field: patch}))
                negative(label, code, *inspect_args(altered, output / "sender.avproof", subjects["sender"]))
            for label, field, value in [
                ("wrong authority carrier", "authority_intent", (inputs / "bootstrap.cbor").read_bytes().hex()),
                ("substituted account proof", "account_proof", source_bundle["meta_proof"]),
                ("oversized account proof", "account_proof", "00" * 26001),
            ]:
                changed = raw / "changed.avproof"
                changed.write_text(json.dumps({**source_bundle, field: value}))
                negative(label, "WALLET_PROOF_REJECTED", *inspect_args(pin_path, changed, subjects["sender"]))
            for label, amount, expiry, code in [
                ("insufficient balance including fee", "1000", "2", "WALLET_BALANCE"),
                ("expired inclusion", "1", "1", "WALLET_EXPIRY"),
                ("noncanonical decimal", "01", "2", "WALLET_AMOUNT"),
                ("zero payment", "0", "2", "WALLET_AMOUNT"),
            ]:
                negative(label, code, "--sign-fixtures", output, raw / "rejected.n1tx", amount, expiry)
            if (raw / "rejected.n1tx").exists():
                raise RuntimeError("rejected payment was exported")
            absent = "00" * 48
            absent_file = raw / "absent.avproof"
            absent_file.write_text(json.dumps(dict(meta_proof=source_bundle["meta_proof"],
                                                   account_proof=proof(1, "account/" + absent).hex())))
            unseen = run(demo, *inspect_args(pin_path, absent_file, absent), capture=True)
            if unseen["status"] != "absent" or unseen["present"] or unseen["balance"] is not None:
                raise RuntimeError(unseen)
            tx_path = output / "payment.n1tx"
            if args.verify_export:
                with args.verify_export.open("rb") as stream:
                    transaction = stream.read(1024 * 1024 + 5)
                if len(transaction) > 1024 * 1024 + 4:
                    raise ValueError("Oversized exported transaction")
                snapshot = raw / "installed.n1tx"
                snapshot.write_bytes(transaction)
                signed = run(demo, "--check-export", output, snapshot, "10", "20", capture=True)
            else:
                signed = run(demo, "--sign-fixtures", output, tx_path, "10", "20", capture=True)
                transaction = tx_path.read_bytes()
            tx = transaction.hex()
            check = request(op="check", tx=tx)
            result = block(2, tx, tx)
            if check["code"] != "OK" or result["codes"][0] != "OK" or result["codes"][1] != "REPLAYED_NONCE":
                raise RuntimeError((check, result))
            post_state = {}
            for name in ("sender", "recipient"):
                query = "account/" + subjects[name]
                file = raw / (name + "-post.proof")
                file.write_bytes(proof(2, query))
                post_state[name] = run(node, "verify", "3", result["root"], "2", query, file, capture=True)["value"]
            if ((post_state["sender"]["balance"], post_state["sender"]["payment_nonce"]) != ("989", "1")
                    or (post_state["recipient"]["balance"], post_state["recipient"]["payment_nonce"]) != ("999009", "1")):
                raise RuntimeError(post_state)
            frozen = block(3, frame(inputs / "transitions/begin.cbor", inputs / "transitions/begin-witnesses.cbor"))
            if frozen["codes"] != ["OK"]:
                raise RuntimeError(frozen)
            frozen_dir = raw / "frozen"
            frozen_dir.mkdir()
            (frozen_dir / "wallet-pin.json").write_text(json.dumps({**pin, "header_height": "4", "app_hash": frozen["root"]}))
            shutil.copyfile(output / "subjects.json", frozen_dir / "subjects.json")
            for name in ("sender", "recipient"):
                file = json.loads((output / (name + ".avproof")).read_bytes())
                file.update(meta_proof=proof(3, "meta").hex(), account_proof=proof(3, "account/" + subjects[name]).hex())
                (frozen_dir / (name + ".avproof")).write_text(json.dumps(file))
            pending = run(demo, *inspect_args(frozen_dir / "wallet-pin.json", frozen_dir / "sender.avproof",
                                               subjects["sender"]), capture=True)
            if pending["status"] != "recovery_pending" or pending["ready_height"] != "23" or pending["reserved_fee"] != "3":
                raise RuntimeError(pending)
            negative("payment while recovery frozen", "WALLET_FROZEN", "--sign-fixtures", frozen_dir,
                     raw / "frozen.n1tx", "1", "20")
            (output / "application-result.json").write_text(json.dumps(dict(
                profile="synthetic N1 application worker", signed=signed, sha256=hashlib.sha256(transaction).hexdigest(),
                check=check, result=result,
                negative_controls=controls, proven_absence=unseen, frozen_account=pending, post_state=post_state), indent=2) + "\n")
        finally:
            worker.stdin.close()
            try:
                worker.wait(timeout=10)
            except subprocess.TimeoutExpired:
                worker.kill()
                worker.wait()
        if worker.returncode:
            raise RuntimeError("N1 worker failed")
    print(output)


if __name__ == "__main__":
    main()

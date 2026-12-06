#!/usr/bin/env python3
"""Run the public synthetic Scanner → SDK → Vault → N0 → Rust recovery workflow."""
import argparse
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

from vault_demo import Exercise, ROOT, TRUSTED, endpoint, save, sha


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def build():
    for selection in (["-p", "aevotum-cli"],
                      ["-p", "aevotum-vault", "--example", "synthetic_recovery"],
                      ["-p", "aevotum-sdk", "--example", "prepare_recovery"],
                      ["-p", "aevotum-sdk", "--features", "signing", "--example", "recovery_cases"]):
        subprocess.run([sys.executable, "scripts/dev.py", "cargo", "build", "--release", "--locked", *selection],
                       cwd=ROOT, check=True)
    return ROOT / "target/release"


class Workflow:
    def __init__(self, root, private, binaries):
        self.root = root
        self.examples = binaries / "examples"
        self.vault = Exercise(root / "vault", private, binaries / "aevotum", self.examples / "synthetic_recovery")
        self.histories = root / "histories"
        self.histories.mkdir()
        self.cases = []
        self.endpoints = {}

    def record(self, name, journal, node):
        directory = self.histories / name
        directory.mkdir()
        log = directory / "ledger.local"
        shutil.copyfile(journal, log)
        expected = endpoint(node)
        self.endpoints[name] = expected
        # The producer's trusted channel records the endpoint before exporting this bundle.
        save(directory / "context.json", {"trusted_genesis": TRUSTED, "expected_endpoint": expected})
        save(directory / "node.json", node)
        require(self.vault.snapshot("local", "replay", log, TRUSTED) == node, f"fresh replay differed: {name}")
        bundle = directory / "history.evidence"
        self.vault.cli_result("evidence", "export", log, bundle, TRUSTED)
        report = self.vault.snapshot("evidence", "verify", bundle, TRUSTED, expected)
        require(report["outcome"] == "verified" and report["terminal"] == node["summary"], f"wrong endpoint: {name}")
        save(directory / "rust.json", report)

    def scan(self, name, bundle, node):
        root = self.root / ("scan-" + name)
        root.mkdir()
        manifest = root / "manifest.json"
        height = node["summary"]["height"]
        save(manifest, {"schema": "aevotum-scan-manifest-v1", "source_id": "public-recovery-demo",
                        "observed_height": height, "capabilities": {"knowledge": "known",
                        "environment_id": "synthetic-host", "suites": [1, 2]}, "subjects": []})
        output = root / "report"
        expected = endpoint(node)
        self.vault.cli_result("scan", "evidence", manifest, bundle, TRUSTED, expected, output)
        inventory = json.loads((output / "inventory.json").read_bytes())
        source = inventory["source"]
        require(source["kind"] == "verified_local_replay" and source["evidence"]["expected_endpoint"] == expected
                and source["evidence"]["trusted_genesis"] == TRUSTED and inventory["observed_height"] == height,
                "Scanner evidence provenance mismatch")
        payment = next(f for f in inventory["findings"] if (f["subject_id"], f["rule_id"], f["purpose"]) ==
                       (self.vault.subject, "SINGLE-FAMILY", "payment"))
        require(payment["observation"] == "observed", "expected a single-family payment policy")
        return {"subject": payment["subject_id"], "finding_id": payment["finding_id"],
                "inventory_digest": inventory["inventory_digest"], "expected_endpoint": expected}

    def prepare(self, observation):
        v = self.vault
        proposal = v.inputs / "begin.cbor"
        arguments = [proposal, v.inputs / "begin-pops.cbor", v.evidence, TRUSTED, v.before]
        example = self.examples / "prepare_recovery"
        # A second account really exists on the same ledger. Its scan cannot select this BEGIN.
        other = next(a["subject_id"] for a in v.pre["state"]["accounts"] if a["subject_id"] != v.subject)
        rejected = subprocess.run([example, other, *arguments], capture_output=True, timeout=30)
        require(rejected.returncode != 0 and not rejected.stdout and b"SUBJECT_MISMATCH" in rejected.stderr,
                "SDK accepted the other subject")
        self.cases.append({"id": "other-scan-subject", "stage": "sdk", "code": "SUBJECT_MISMATCH",
                           "subject": other})
        prepared = subprocess.run([example, observation["subject"], *arguments], capture_output=True, check=True, timeout=30)
        require(prepared.stdout == proposal.read_bytes(), "SDK changed the proposed canonical bytes")
        intent = self.root / "sdk-begin.cbor"
        intent.write_bytes(prepared.stdout)
        v.prepare_recovery(intent)
        return intent

    def trials(self, branch, starting_history, steps):
        directory = self.root / "trials"
        directory.mkdir(exist_ok=True)
        log = directory / (branch + ".local")
        shutil.copyfile(self.histories / starting_history / "ledger.local", log)
        before = self.vault.snapshot("local", "show", log, TRUSTED)
        for case, intent, witnesses, stage, code in steps:
            accepted = code == "OK"
            raw = self.vault.cli_result("local", "submit", log, intent, witnesses, TRUSTED, expected=0 if accepted else 3)
            after = json.loads(raw.stdout)
            receipt = after["events"][-1]
            result = receipt["result"]
            require(result["code"] == code and result["outcome"] == ("accept" if accepted else "reject")
                    and result.get("stage", "accepted") == stage, f"{case}: unexpected N0 result {result}")
            if not accepted:
                require(before["state"] == after["state"] and receipt["state_before"] == receipt["state_after"]
                        and receipt["budget_before"] != receipt["budget_after"], f"{case}: rejection accounting disagrees")
            self.cases.append({"id": case, "stage": stage, "code": code, "history": branch, "index": receipt["index"],
                               "intent_sha256": sha(intent), "witnesses_sha256": sha(witnesses)})
            before = after
        self.record(branch, log, before)
        return next(a for a in before["state"]["accounts"] if a["subject_id"] == self.vault.subject)

    def ledger_controls(self):
        v = self.vault
        folder = self.root / "controls"
        fixtures = ROOT / "crates/policy/tests/fixtures/transitions"
        spend = fixtures / "spend-100.cbor"
        subprocess.run([self.examples / "recovery_cases", "witnesses", v.begin_intent, v.witnesses, spend, folder],
                       check=True, timeout=30)
        # Keep the exact public test inputs alongside the generated controls.
        for name in ("spend-100.cbor", "spend-100-witnesses.cbor"):
            shutil.copyfile(fixtures / name, folder / name)
        spend, ordinary = folder / "spend-100.cbor", folder / "spend-100-witnesses.cbor"
        begin = (v.begin_intent, v.witnesses)
        pay = (spend, ordinary)
        self.trials("authority", "before", [
            ("payment-alone-begin", begin[0], folder / "payment-only.cbor", "structure", "UNEXPECTED_WITNESS"),
            ("split-members", begin[0], folder / "split-members.cbor", "authorization", "POLICY_UNSATISFIED")])
        self.trials("domain", "before", [
            ("wrong-signature-domain", spend, folder / "wrong-domain.cbor", "authorization", "SIGNATURE_INVALID"),
            ("ordinary-domain-control", *pay, "accepted", "OK")])
        first = self.trials("pay-first", "before", [
            ("pay-before-freeze", *pay, "accepted", "OK"), ("begin-after-pay", *begin, "accepted", "OK")])
        second = self.trials("begin-first", "before", [
            ("begin-before-pay", *begin, "accepted", "OK"), ("pay-after-freeze", *pay, "state", "ACCOUNT_FROZEN")])
        require(first["pending"] == second["pending"] and first["recovery_seq"] == second["recovery_seq"] == "1"
                and first["reserved_fee"] == second["reserved_fee"] == "3"
                and int(second["balance"]) - int(first["balance"]) == 101, "freeze race accounting changed")
        self.trials("nonce-replay", "domain", [("repeated-payment", *pay, "state", "REPLAYED_NONCE")])
        self.trials("epoch-replay", "recovered", [("old-epoch-begin", *begin, "state", "STALE_EPOCH")])

    def evidence_controls(self):
        directory = self.root / "invalid-evidence"
        directory.mkdir()
        frozen = self.histories / "begin-first" / "history.evidence"
        changed = directory / "changed-receipt.evidence"
        with changed.open("xb") as stream:
            subprocess.run([self.examples / "recovery_cases", "receipt", frozen,
                            self.histories / "domain" / "ledger.local"], check=True, stdout=stream, timeout=30)
        cases = [
            ("wrong-genesis", "recovered", "recovered", "00" * 48, "trust", "TRUST_ANCHOR_MISMATCH"),
            ("old-history", "before", "recovered", TRUSTED, "completeness", "INSUFFICIENT_HISTORY"),
            ("stale-checkpoint", "recovered", "before", TRUSTED, "endpoint", "ENDPOINT_MISMATCH"),
            ("wrong-fork-endpoint", "pay-first", "begin-first", TRUSTED, "endpoint", "ENDPOINT_MISMATCH"),
            ("changed-receipt", None, "begin-first", TRUSTED, "replay", "EVENT_MISMATCH")]
        for case, source, expected, anchor, stage, code in cases:
            data = self.histories / source / "history.evidence" if source else changed
            report = json.loads(self.vault.cli_result("evidence", "verify", data, anchor, self.endpoints[expected], expected=2).stdout)
            reason = report["error"]
            require((reason["stage"], reason["code"]) == (stage, code), f"unexpected evidence rejection: {reason}")
            if case == "changed-receipt":
                require(reason["event_index"] == "6" and reason["cause"] == "state/ACCOUNT_FROZEN", "wrong transplanted receipt")
            save(directory / (case + ".json"), report)
            self.cases.append({"id": case, "stage": stage, "code": code, "bundle": str(data.relative_to(self.root)),
                               "trusted_genesis": anchor, "expected_endpoint": self.endpoints[expected],
                               "bundle_sha256": sha(data)})

    def run(self):
        v = self.vault
        v.enroll()
        self.record("before", v.log, v.pre)
        scanned = self.scan("before", v.evidence, v.pre)
        prepared = self.prepare(scanned)
        v.recover()
        self.record("recovered", v.log, v.final)
        after = self.scan("after", v.public / "final.evidence", v.final)
        v.cli_result("scan", "diff", self.root / "scan-before/report/inventory.json",
                     self.root / "scan-after/report/inventory.json", self.root / "scan-diff")
        self.ledger_controls()
        self.evidence_controls()
        save(self.root / "results.json", {"execution_profile": "local", "synthetic": True,
             "operator": "two logical members on one Unix host with PTY confirmation", "scanner_before": scanned,
             "scanner_after": after, "sdk_intent_sha256": sha(prepared), "vault_request_sha256": sha(v.request),
             "member_response_sha256": [sha(f) for f in v.responses], "final_report": v.report,
             "histories": self.endpoints, "cases": self.cases})
        print(f"Integrated recovery verified at height {v.report['as_of_height']}. "
              f"{len(self.endpoints)} histories and {len(self.cases)} controls: {self.root}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True, help="New directory for public synthetic results")
    parser.add_argument("--bin-dir", type=Path, help="Use already built release binaries and examples")
    args = parser.parse_args()
    require(__debug__, "run without Python optimization so that demo assertions are active")
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    binaries = args.bin_dir.resolve() if args.bin_dir else build()
    with tempfile.TemporaryDirectory(prefix="aevotum-integration-") as private:
        Workflow(output, Path(private), binaries).run()


if __name__ == "__main__":
    main()

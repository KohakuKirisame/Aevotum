#!/usr/bin/env python3
"""Run the synthetic N0 Vault file exchange on Unix. Publish only public artifacts."""
import argparse
import errno
import hashlib
import json
import os
from pathlib import Path
import pty
import re
import secrets
import select
import shutil
import signal
import subprocess
import sys
import tempfile
import termios
import time

from recovery_demo import ROOT, TRUSTED

NEW = b"New key password: "
REPEAT = b"Repeat new key password: "
UNLOCK = b"Key password: "
PROVE = b"Type PROVE followed by a space and the full proof ID, or cancel: "
CONFIRM = b"Type SIGN followed by a space and the full request ID, or cancel: "


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def save(path, value):
    path.write_text(json.dumps(value, indent=2) + "\n")


def new_password():
    return secrets.token_urlsafe(32).encode("ascii")


def terminal_command(args, cwd, exchanges, *, expected=0, expected_error=None):
    """Drive the normal terminal UI. Answers exist only in the parent and PTY."""
    pid, fd = pty.fork()
    if pid == 0:
        try:
            os.chdir(cwd)
            os.execv(args[0], list(map(str, args)))
        finally:
            os._exit(127)
    transcript = bytearray()
    position = index = hidden = 0
    start = time.monotonic()
    deadline = start + 180
    reaped = False
    try:
        while time.monotonic() < deadline:
            if not select.select([fd], [], [], 0.25)[0]:
                continue
            try:
                chunk = os.read(fd, 4096)
            except OSError as error:
                if error.errno != errno.EIO:
                    raise
                break
            if not chunk:
                break
            transcript.extend(chunk)
            if len(transcript) > 65536:
                raise RuntimeError("Terminal output limit exceeded")
            if index < len(exchanges):
                prompt, answer, secret = exchanges[index]
                offset = transcript.find(prompt, position)
                if offset >= 0:
                    if secret:
                        if termios.tcgetattr(fd)[3] & termios.ECHO:
                            raise RuntimeError("Password prompt had terminal echo enabled")
                        hidden += 1
                    if prompt == PROVE and answer is None:
                        match = re.search(rb"Proof ID: ([0-9a-f]{96})\r?\n", transcript[position:offset])
                        if not match:
                            raise RuntimeError("Missing proof review fingerprint")
                        answer = b"PROVE " + match[1]
                    os.write(fd, answer + b"\n")
                    position = offset + len(prompt)
                    index += 1
        else:
            raise RuntimeError("Terminal command timed out")
        _, status = os.waitpid(pid, 0)
        reaped = True
        code = os.waitstatus_to_exitcode(status)
        if not termios.tcgetattr(fd)[3] & termios.ECHO:
            raise RuntimeError("Terminal echo was not restored")
        if any(secret and answer in transcript for _, answer, secret in exchanges):
            raise RuntimeError("Terminal echoed a password")
        if code != expected or index != len(exchanges):
            raise RuntimeError(f"Unexpected terminal result (exit {code}, prompts {index}/{len(exchanges)})")
        if expected_error and expected_error.encode() not in transcript:
            raise RuntimeError("Unexpected terminal rejection code")
        return {"pid": pid, "exit": code, "hidden_prompts_checked": hidden, "echo_restored": True,
                "approval_entries": sum(prompt in (CONFIRM, PROVE) or prompt.startswith(b"Type SIGN ") for prompt, _, _ in exchanges),
                "wall_seconds": time.monotonic() - start}
    finally:
        if not reaped:
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            os.waitpid(pid, 0)
        os.close(fd)


def endpoint(snapshot):
    s = snapshot["summary"]
    return f"{s['event_count']}:{s['height']}:{s['execution_digest']}"


class Exercise:
    """Synthetic producer, backup store, clean signers and local coordinator."""
    def __init__(self, public, private, cli, provisioner, prefix=(), password_factory=new_password):
        self.public = public
        self.private = private
        self.make_password = password_factory
        self.cli = Path(cli).resolve()
        self.provisioner = Path(provisioner).resolve()
        self.prefix = list(map(str, prefix))
        self.terminal_runs = []
        self.backup_passwords = {}
        self.restored_passwords = {}
        self.public.mkdir(parents=True, exist_ok=False)

    def cli_result(self, *args, expected=0):
        result = subprocess.run(self.prefix + [str(self.cli), *map(str, args)],
                                cwd=self.private, capture_output=True, timeout=180)
        if result.returncode != expected:
            # Protocol commands receive only public inputs. Do not copy raw output into logs.
            raise RuntimeError(f"Unexpected exit {result.returncode} for {args[0]} {args[1]}")
        return result

    def snapshot(self, *args):
        return json.loads(self.cli_result(*args).stdout)

    def interaction(self, label, args, folder, exchanges, **kwargs):
        record = terminal_command(self.prefix + list(map(str, args)), folder, exchanges, **kwargs)
        self.terminal_runs.append({"operation": label, **record})

    def provision(self):
        self.enroll()
        self.prepare_recovery(self.inputs / "begin.cbor")

    def enroll(self):
        staging = self.private / "fixture"
        source_keys = self.private / "source-keys"
        public_keys = self.private / "public-registration"
        source_keys.mkdir(mode=0o700)
        public_keys.mkdir()
        fixtures = ROOT / "crates/policy/tests/fixtures"
        create = self.snapshot("intent", "inspect", fixtures / "create.cbor")["canonical"]
        self.chain = create["2"]["0"]["bytes"]
        self.subject = create["8"]["1"]["bytes"]
        labels = []
        for i in [1, 2, 3]:
            for suite in [1, 2]:
                label = f"member-{i}-suite-{suite}"
                labels.append(label)
                password = self.backup_passwords[label] = self.make_password()
                member = bytes([i + 1] * 32).hex()
                pack = source_keys / (label + ".avkey")
                self.interaction("keygen_" + label, [self.cli, "vault", "keygen", self.chain, TRUSTED,
                                 self.subject, "recovery", "0", member, str(suite), pack], self.private,
                                 [(NEW, password, True), (REPEAT, password, True)])
                self.interaction("public_" + label, [self.cli, "vault", "public", pack,
                                 public_keys / (label + ".pub")], self.private, [(UNLOCK, password, True)])
        entries = []
        for label in ["payment-epoch-0", "payment-epoch-1"]:
            password = self.backup_passwords[label] = self.make_password()
            entries.extend([(NEW, password, True), (REPEAT, password, True)])
        self.interaction("synthetic_payment_fixtures", [self.provisioner, staging, public_keys], self.private, entries)
        for label in ["payment-epoch-0", "payment-epoch-1"]:
            shutil.move(staging / "backups" / (label + ".avkey"), source_keys)
        self.backups = self.private / "backup-media"
        self.backups.mkdir(mode=0o700)
        self.inputs = self.public / "inputs"
        shutil.copytree(staging / "public", self.inputs)
        shutil.rmtree(staging)
        self.log = self.public / "ledger.local"
        self.cli_result("local", "create", self.log, self.inputs / "bootstrap.cbor", self.inputs / "genesis-witnesses.cbor", TRUSTED)
        at_registration = self.snapshot("local", "advance", self.log, "1", TRUSTED)
        registration_evidence = self.public / "registration.evidence"
        self.cli_result("evidence", "export", self.log, registration_evidence, TRUSTED)
        proofs = []
        for label in ["payment-epoch-0", *labels]:
            proof = public_keys / (label + ".pop")
            self.interaction("prove_" + label, [self.cli, "vault", "prove", self.inputs / "create.cbor",
                             registration_evidence, TRUSTED, endpoint(at_registration),
                             source_keys / (label + ".avkey"), proof], self.private,
                             [(UNLOCK, self.backup_passwords[label], True), (PROVE, None, False)])
            proofs.append(proof)
        self.cli_result("vault", "merge-pops", self.inputs / "create-pops.cbor", *proofs)
        self.cli_result("local", "submit", self.log, self.inputs / "create.cbor", self.inputs / "create-pops.cbor", TRUSTED)
        for original in sorted(source_keys.iterdir()):
            label = original.stem
            copy = self.backups / original.name
            old = self.backup_passwords[label]
            new = self.make_password()
            self.interaction("backup_" + label, [self.cli, "vault", "backup", original, copy], self.private,
                             [(UNLOCK, old, True), (NEW, new, True), (REPEAT, new, True)])
            assert sha(original) != sha(copy) and copy.stat().st_mode & 0o077 == 0
            self.backup_passwords[label] = new
        # Discard the original key files. Recovery starts from backups in fresh processes.
        shutil.rmtree(source_keys)
        self.cli_result("local", "advance", self.log, "2", TRUSTED)
        self.cli_result("local", "submit", self.log, self.inputs / "fund-1000.cbor", self.inputs / "fund-1000-witnesses.cbor", TRUSTED)
        self.pre = self.snapshot("local", "advance", self.log, "10", TRUSTED)
        self.before = endpoint(self.pre)
        self.evidence = self.public / "before.evidence"
        self.cli_result("evidence", "export", self.log, self.evidence, TRUSTED)

    def prepare_recovery(self, intent):
        self.begin_intent = intent
        self.request = self.public / "recovery.avreq"
        self.cli_result("vault", "request", self.begin_intent, self.inputs / "begin-pops.cbor",
                        self.evidence, TRUSTED, self.before, self.request)

    def fresh_signer(self, name, request, expected_endpoint, labels):
        folder = self.private / name
        folder.mkdir(mode=0o700)
        local_request = folder / "request.avreq"
        shutil.copyfile(request, local_request)
        inputs = []
        for label in labels:
            backup = folder / "backup.avkey"
            shutil.copy2(self.backups / (label + ".avkey"), backup)
            local_key = folder / (label + ".avkey")
            old = self.backup_passwords[label]
            new = self.restored_passwords[label] = self.make_password()
            self.interaction("import_" + label, [self.cli, "vault", "import", backup, local_key], folder,
                             [(UNLOCK, old, True), (NEW, new, True), (REPEAT, new, True)])
            assert backup.read_bytes() != local_key.read_bytes() and local_key.stat().st_mode & 0o077 == 0
            backup.unlink()
            inputs.append(local_key)
        review = self.cli_result("vault", "inspect", local_request, TRUSTED, expected_endpoint).stdout
        match = re.search(rb"^Request ID: ([0-9a-f]{96})$", review, re.MULTILINE)
        if not match:
            raise RuntimeError("Review did not identify the request")
        response = folder / "response.avsig"
        answers = [(UNLOCK, self.restored_passwords[label], True) for label in labels]
        answers.append((CONFIRM, b"SIGN " + match[1], False))
        self.interaction("sign_" + name, [self.cli, "vault", "sign", local_request, TRUSTED,
                         expected_endpoint, response, *inputs], folder, answers)
        assert response.stat().st_mode & 0o077 == 0
        delivered = self.public / (name + ".avsig")
        shutil.copyfile(response, delivered)
        return delivered

    def recover(self):
        self.responses = [self.fresh_signer(f"signer-{i}", self.request, self.before,
                          [f"member-{i}-suite-1", f"member-{i}-suite-2"]) for i in [1, 2]]
        self.witnesses = self.public / "begin-witnesses.cbor"
        self.cli_result("vault", "assemble", self.request, TRUSTED, self.before, self.witnesses, *self.responses)
        pending = self.snapshot("local", "submit", self.log, self.begin_intent, self.witnesses, TRUSTED)
        event = pending["events"][-1]
        assert event["result"]["signature_checks"] == "11" and event["result"]["outcome"] == "accept"
        account = next(a for a in pending["state"]["accounts"] if a["status"] == "RECOVERY_PENDING")
        assert account["reserved_fee"] == "3" and account["pending"]["ready_height"] == "30"
        early = json.loads(self.cli_result("local", "submit", self.log, self.inputs / "complete.cbor",
                           self.inputs / "empty.cbor", TRUSTED, expected=3).stdout)
        assert early["events"][-1]["result"]["code"] == "RECOVERY_TOO_EARLY"
        self.cli_result("local", "advance", self.log, "30", TRUSTED)
        complete = self.snapshot("local", "submit", self.log, self.inputs / "complete.cbor", self.inputs / "empty.cbor", TRUSTED)
        account = next(a for a in complete["state"]["accounts"] if a["auth_epoch"] == "1")
        assert account["balance"] == "995" and account["reserved_fee"] == "0" and complete["state"]["fee_pool"] == "6"
        self.after = self.snapshot("local", "advance", self.log, "31", TRUSTED)
        self.after_endpoint = endpoint(self.after)
        self.after_evidence = self.public / "recovered.evidence"
        self.cli_result("evidence", "export", self.log, self.after_evidence, TRUSTED)
        self.payment_request = self.public / "payment.avreq"
        self.cli_result("vault", "request", self.inputs / "spend-new-0.cbor", self.inputs / "empty.cbor",
                        self.after_evidence, TRUSTED, self.after_endpoint, self.payment_request)
        response = self.fresh_signer("new-payment", self.payment_request, self.after_endpoint, ["payment-epoch-1"])
        witnesses = self.public / "payment-witnesses.cbor"
        self.cli_result("vault", "assemble", self.payment_request, TRUSTED, self.after_endpoint, witnesses, response)
        self.final = self.snapshot("local", "submit", self.log, self.inputs / "spend-new-0.cbor", witnesses, TRUSTED)
        assert sorted(int(a["balance"]) for a in self.final["state"]["accounts"]) == [894, 999099]
        assert self.final["state"]["fee_pool"] == "7"
        final_bundle = self.public / "final.evidence"
        self.cli_result("evidence", "export", self.log, final_bundle, TRUSTED)
        self.report = self.snapshot("evidence", "verify", final_bundle, TRUSTED, endpoint(self.final))
        assert self.report["terminal"] == self.final["summary"] and self.report["as_of_height"] == "31"
        signers = [r["pid"] for r in self.terminal_runs if r["operation"].startswith("sign_signer-")]
        assert len(set(signers)) == 2
        save(self.public / "verified.json", self.report)
        save(self.public / "results.json", {"scope": "synthetic logical members on one host",
             "genesis": TRUSTED, "before_endpoint": self.before, "final_endpoint": endpoint(self.final),
             "recovery_components": 4, "target_proofs": 7, "recovery_fee_pool": 6,
             "final_balances": [894, 999099], "final_fee_pool": 7, "terminal_processes": self.terminal_runs})


def build():
    for args in [["-p", "aevotum-cli"], ["-p", "aevotum-vault", "--example", "synthetic_recovery"]]:
        subprocess.run([sys.executable, "scripts/dev.py", "cargo", "build", "--release", "--locked", *args], cwd=ROOT, check=True)
    return ROOT / "target/release/aevotum", ROOT / "target/release/examples/synthetic_recovery"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path, help="A new directory for public synthetic artifacts")
    args = parser.parse_args()
    cli, provisioner = build()
    with tempfile.TemporaryDirectory(prefix="aevotum-vault-") as private:
        demo = Exercise(args.output.resolve(), Path(private), cli, provisioner)
        demo.provision()
        demo.recover()
    print(f"Two offline members signed, recovery completed and the new payment key spent. Public evidence: {args.output}")


if __name__ == "__main__":
    main()

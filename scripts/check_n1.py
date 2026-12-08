#!/usr/bin/env python3
"""Exercise four CometBFT validators with isolated Rust applications on loopback."""

import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import secrets
import shutil
import signal
import struct
import subprocess
import sys
import tempfile
import time
import urllib.request
from contextlib import contextmanager

from n1_relay import EDGES, Relay, free_base


ROOT = Path(__file__).resolve().parents[1]
GO_VERSION = "go1.27.4"
COMET_VERSION = "v0.38.27"
ALL = tuple(range(4))
ONLINE = (0, 1, 2)
HAS_NO_PROXY = urllib.request.build_opener(urllib.request.ProxyHandler({}))
FEE = 1
TOTAL = 1_000_000


def require(condition, detail):
    if not condition:
        raise AssertionError(detail)


def read_json(path):
    return json.loads(path.read_bytes())


def save_json(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def run(*arguments, cwd=ROOT, env=None, reject=False, timeout=90):
    cmd = [str(argument) for argument in arguments]
    result = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, timeout=timeout)
    if reject:
        require(result.returncode == 2, f"expected CLI rejection for {cmd}: {result}")
        return result.stderr.decode(errors="replace").strip()
    if result.returncode:
        raise RuntimeError(f"{cmd} failed ({result.returncode}):\n{result.stderr.decode(errors='replace')}")
    return result.stdout


def build(args, work):
    rust_bin = ROOT / "target/release/aevotum-n1"
    inspect_bin = ROOT / "target/release/aevotum"
    examples = ROOT / "target/release/examples"
    comet = args.comet or work / "n1-comet"
    bundled_go = ROOT / ".tools/n1/go/bin/go"
    go = args.go or (bundled_go if bundled_go.is_file() else "go")
    env = os.environ.copy()
    local_go = ROOT / ".tools/n1"
    env["GOTOOLCHAIN"] = "local"
    if (local_go / "gopath").is_dir():
        env.setdefault("GOPATH", str(local_go / "gopath"))
        env.setdefault("GOCACHE", str(local_go / "cache"))
    version = run(go, "version", env=env).decode().strip()
    require(version.split()[2] == GO_VERSION, f"expected {GO_VERSION}, got {version}")
    dev = (sys.executable, ROOT / "scripts/dev.py")
    if not args.reuse_rust:
        run(*dev, "cargo", "build", "--release", "--locked", "-p", "aevotum-n1",
            "-p", "aevotum-cli", timeout=900)
        run(*dev, "cargo", "build", "--release", "--locked", "-p", "aevotum-sdk",
            "--features", "signing", "--example", "generate_policy_fixtures",
            "--example", "generate_transition_fixtures", timeout=600)
    if args.comet is None:
        run(go, "build", "-mod=readonly", "-trimpath", "-o", comet, ".",
            cwd=ROOT / "network/n1", env=env, timeout=900)
    module_info = run(go, "version", "-m", comet, env=env).decode()
    module_match = re.search(r"\s+github\.com/cometbft/cometbft\s+(\S+)", module_info)
    require(module_info.splitlines()[0].split()[-1] == GO_VERSION, module_info)
    require(module_match is not None and module_match[1] == COMET_VERSION, module_info)
    require("=>" not in module_info, f"unexpected module replacement: {module_info}")
    rust_version = run(*dev, "rustc", "--version").decode().strip()
    return comet, rust_bin, inspect_bin, examples, {"go": version, "cometbft": COMET_VERSION, "rust": rust_version}


class RpcError(RuntimeError):
    pass


class Network:
    def __init__(self, comet, rust, fixtures, home, base, log_directory):
        self.comet = comet
        self.rust = rust
        self.fixtures = fixtures
        self.home = home
        self.base = base
        self.logs = log_directory
        self.processes = {}
        self.starts = [0] * 4
        self.logs.mkdir()
        self.genesis = home / "genesis.json"

    def __enter__(self):
        run(self.comet, "init", self.home, self.rust, self.fixtures, self.base, "relay")
        try:
            for index in ALL:
                self.start(index)
        except BaseException:
            self.__exit__()
            raise
        return self

    def __exit__(self, *_):
        for index in list(self.processes):
            self.stop(index)

    def node(self, index):
        return self.home / f"node{index}"

    def url(self, index):
        return f"http://127.0.0.1:{self.base + index}"

    def log(self, index):
        return self.logs / f"node{index}-{self.starts[index]}.log"

    def start(self, index):
        require(index not in self.processes, f"node {index} is already running")
        self.starts[index] += 1
        with self.log(index).open("wb") as stream:
            self.processes[index] = subprocess.Popen(
                [self.comet, "start", self.node(index), self.rust, self.fixtures],
                stdout=stream, stderr=subprocess.STDOUT, start_new_session=True,
            )

    def rejected_start(self, index, reasons):
        self.start(index)
        try:
            exit_code = self.processes[index].wait(timeout=15)
        except subprocess.TimeoutExpired as error:
            self.stop(index, hard=True)
            raise AssertionError(f"node {index} did not reject an invalid startup") from error
        log = self.log(index).read_text(errors="replace")
        self.stop(index)
        require(exit_code == 2 and all(reason in log for reason in reasons),
                f"unexpected startup rejection: {log[-4500:]}")
        return next(line for line in log.splitlines() if all(reason in line for reason in reasons))

    def stop(self, index, hard=False):
        process = self.processes.pop(index)
        try:
            if hard:
                os.killpg(process.pid, signal.SIGKILL)
            else:
                process.terminate()
            process.wait(timeout=5)
        except ProcessLookupError:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait(timeout=5)
        return process.returncode

    def check_running(self, nodes):
        for index in nodes:
            status = self.processes[index].poll()
            if status is not None:
                tail = self.log(index).read_text(errors="replace").splitlines()[-12:]
                raise AssertionError(f"node {index} exited ({status}):\n" + "\n".join(tail))

    def rpc(self, index, method, **params):
        payload = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
        request = urllib.request.Request(self.url(index), payload, {"Content-Type": "application/json"})
        with HAS_NO_PROXY.open(request, timeout=2) as response:
            value = json.loads(response.read(5 << 20))
        if "error" in value:
            raise RpcError(f"node {index} {method}: {value['error']}")
        return value["result"]

    def status(self, index):
        return self.rpc(index, "status")

    def heights(self, nodes=ALL):
        return {index: int(self.status(index)["sync_info"]["latest_block_height"]) for index in nodes}

    def peers(self, index):
        return {peer["node_info"]["id"] for peer in self.rpc(index, "net_info")["peers"] or []}

    def signer(self, index):
        return self.node(index) / "data/priv_validator_state.json"

    def snapshot(self, index):
        return self.node(index) / "data/application/committed.n1snapshot"

    def commit(self, index, height):
        return self.rpc(index, "commit", height=str(height))["signed_header"]

    def broadcast(self, index, tx):
        return self.rpc(index, "broadcast_tx_sync", tx=base64.b64encode(tx).decode())

    def wait(self, name, callback, nodes=ALL, seconds=90):
        deadline = time.monotonic() + seconds
        last_error = None
        while time.monotonic() < deadline:
            self.check_running(nodes)
            try:
                result = callback()
            except (OSError, RpcError) as error:
                last_error = error
            else:
                if result:
                    return result
            time.sleep(0.15)
        raise TimeoutError(f"{name} timed out after {seconds}s (last RPC error: {last_error})")

    def wait_height(self, height, nodes=ALL):
        return self.wait(f"nodes {nodes} reach height {height}",
                         lambda: min(self.heights(nodes).values()) >= height, nodes)


def operation(directory, name):
    intent = (directory / f"{name}.cbor").read_bytes()
    witnesses = (directory / f"{name}-witnesses.cbor").read_bytes()
    return struct.pack(">I", len(intent)) + intent + witnesses


def subject(inspect_bin, path):
    return json.loads(run(inspect_bin, "intent", "inspect", path))["canonical"]["8"]["1"]["bytes"]


def tx_result(net, index, tx):
    tx_hash = bytes.fromhex(sha256(tx))
    result = net.rpc(index, "tx", hash=base64.b64encode(tx_hash).decode(), prove=True)
    require(base64.b64decode(result["tx"]) == tx, "RPC transaction does not match submission")
    return result


def confirmed(net, tx):
    check = net.broadcast(0, tx)
    require(int(check.get("code", 0)) == 0, f"transaction failed CheckTx: {check}")
    receipt = net.wait("indexed committed transaction", lambda: tx_result(net, 0, tx))
    require(int(receipt["tx_result"].get("code", 0)) == 0, f"transaction failed in block: {receipt}")
    return int(receipt["height"])


def watermark(raw):
    record = json.loads(raw)
    return int(record["height"]), int(record["round"]), int(record["step"])


def committers(commit):
    return [entry for entry in commit["signatures"] if entry["block_id_flag"] == 2]


def resource_sample(net):
    pids = {process.pid: index for index, process in net.processes.items()}
    raw = run("ps", "-o", "pid=,rss=", "-p", ",".join(map(str, pids)))
    rss = {}
    for row in raw.decode().splitlines():
        pid, resident = map(int, row.split())
        rss[pids[pid]] = resident
    require(len(rss) == len(pids), "incomplete consensus process resource sample")
    return {"os": sys.platform, "architecture": platform.machine(), "consensus_process_rss_kib": rss}


class Checks:
    def __init__(self, output):
        self.output = output
        self.public = output / "public"
        self.public.mkdir(parents=True)
        self.results = {"checks": {}, "status": "in_progress"}
        self.began = time.monotonic()

    def save(self):
        self.results["seconds"] = round(time.monotonic() - self.began, 3)
        save_json(self.output / "results.json", self.results)

    @contextmanager
    def stage(self, name):
        start = time.monotonic()
        result = self.results["checks"][name] = {}
        print(f"N1 {name}", flush=True)
        try:
            yield result
        except BaseException as error:
            result.update(status="failed", error=str(error))
            raise
        else:
            result["status"] = "passed"
        finally:
            result["seconds"] = round(time.monotonic() - start, 3)
            self.save()

    def proof(self, net, index, anchor, height, query, name):
        path = self.public / f"{name}.bundle.json"
        run(net.comet, "fetch", net.url(index), net.genesis, anchor, height, query, path)
        report = json.loads(run(net.comet, "verify", net.rust, net.genesis, anchor, height, query, path))
        require(report["profile"] == "n1-comet-finality-v1", f"unexpected finality profile: {report}")
        application = report["application"]
        require(int(application["app_state_height"]) == height
                and int(application["root_header_height"]) == height + 1,
                f"proof did not bind application and header heights: {report}")
        return path, report

    def pin(self, net, index, prior, height, name):
        path = self.public / f"{name}.json"
        run(net.comet, "pin", net.url(index), net.genesis, prior, height, path)
        value = read_json(path)
        require(int(value["header_height"]) == height, f"incorrect pin height: {value}")
        return path, value


def funded_proofs(checks, net, sender, recipient, height):
    net.wait_height(height + 1)
    funded = {}
    anchor, anchor_value = checks.pin(net, 0, "genesis", height, "baseline-anchor")
    for label, query in (("meta", "meta"), ("sender", f"account/{sender}"),
                         ("recipient", f"account/{recipient}")):
        path, report = checks.proof(net, 0, anchor, height, query, f"{label}-funded")
        raw_path = checks.public / f"{label}-funded.proof"
        raw_path.write_bytes(base64.b64decode(read_json(path)["application_proof"], validate=True))
        funded[label] = {"query": query, "value": report["application"]["value"],
                         "proof": raw_path.name, "bundle": path.name}
    require(int(funded["sender"]["value"]["balance"]) == 1000, funded)
    require(int(funded["recipient"]["value"]["balance"]) == TOTAL - 1000 - FEE, funded)
    require(int(funded["sender"]["value"]["payment_nonce"]) == 0, funded)
    require(int(funded["recipient"]["value"]["payment_nonce"]) == 1, funded)
    require(int(funded["meta"]["value"]["fee_pool"]) == FEE, funded)
    info = {"synthetic": True, "app_state_height": height, "header_height": height + 1,
            "root_header_height": height + 1, "app_hash": report["application"]["app_hash"],
            "network": anchor_value["network"], "chain_id": anchor_value["chain_id"],
            "genesis": anchor_value["genesis"], "sender": sender, "recipient": recipient,
            "authority_intent": "create.cbor", "recipient_authority_intent": "bootstrap.cbor",
            "proofs": funded}
    save_json(checks.public / "funded.json", info)
    pin, _ = checks.pin(net, 0, anchor, height + 1, "funded-anchor")
    wallet_pin = checks.public / "funded-wallet-checkpoint.json"
    run(net.comet, "wallet-checkpoint", pin, wallet_pin)
    require(read_json(wallet_pin)["app_hash"] == info["app_hash"], "wallet checkpoint disagrees with funded proof")
    for label, carrier in (("sender", "create.cbor"), ("recipient", "bootstrap.cbor")):
        identity = info[label]
        wallet_input = checks.public / f"{label}-funded.avproof"
        run(net.comet, "wallet-proof", net.rust, net.genesis, anchor, height, identity,
            checks.public / funded["meta"]["bundle"], checks.public / funded[label]["bundle"],
            wallet_input, checks.public / carrier)
        wallet_data = read_json(wallet_input)
        require(wallet_data["meta_proof"] == (checks.public / funded["meta"]["proof"]).read_bytes().hex()
                and wallet_data["account_proof"] == (checks.public / funded[label]["proof"]).read_bytes().hex()
                and wallet_data["authority_intent"] == (checks.public / carrier).read_bytes().hex(),
                "exported wallet proof does not match the RPC-authenticated input")
    return anchor, info


def rpc_round_step(net, index):
    text = net.rpc(index, "consensus_state")["round_state"]["height/round/step"]
    return tuple(map(int, text.split("/")))


def partition_and_submit(net, relay, first, second, work):
    cross = {(left, right) for left, right in EDGES if left // 2 != right // 2}
    expected_edges = set(EDGES) - cross
    ids = {index: net.status(index)["node_info"]["id"] for index in ALL}
    relay.deny(cross)
    net.wait("2–2 peer separation",
             lambda: relay.active_edges() == expected_edges and
             all(net.peers(index) == {ids[index ^ 1]} for index in ALL))

    def common_plateau():
        heights = net.heights()
        return heights if len(set(heights.values())) == 1 else None

    plateau = net.wait("all sides settle on the same last committed height", common_plateau)
    baseline_rounds = {index: rpc_round_step(net, index) for index in ALL}
    submission_paths = []
    for tag, tx in (("first", first), ("second", second)):
        path = work / f"{tag}.n1tx"
        path.write_bytes(tx)
        submission_paths.append((path, sha256(tx)))
    for index in (0, 2):
        for path, digest in submission_paths:
            result = json.loads(run(net.comet, "submit", net.url(index), path))
            require(result == {"stage": "check_tx", "admission": "accepted", "rpc_tx_hash": digest.upper()},
                    f"same-nonce operation failed initial CheckTx: {result}")
    encoded = {base64.b64encode(tx).decode() for tx in (first, second)}
    net.wait("both same-nonce submissions propagate within both components",
             lambda: all(encoded <= set(net.rpc(index, "unconfirmed_txs", limit="10")["txs"] or [])
                         for index in ALL))
    window_start = time.monotonic()
    samples = 0
    while time.monotonic() - window_start < 5:
        net.check_running(ALL)
        require(net.heights() == plateau, "a 2–2 component committed while partitioned")
        require(relay.active_edges() == expected_edges, "relay topology changed while partitioned")
        require(all(net.peers(index) == {ids[index ^ 1]} for index in ALL),
                "a validator had an unexpected peer while partitioned")
        for index in (0, 2):
            for tx in (first, second):
                try:
                    tx_result(net, index, tx)
                except RpcError as error:
                    require("not found" in str(error).lower(), str(error))
                else:
                    raise AssertionError(f"partitioned node {index} indexed a submitted transaction")
        samples += 1
        time.sleep(0.3)
    end_rounds = {index: rpc_round_step(net, index) for index in ALL}
    signed = {index: watermark(net.signer(index).read_bytes()) for index in ALL}
    require(all(signed[index][0] == plateau[index] + 1 and signed[index][2] >= 2 for index in ALL),
            f"validators did not sign a vote at the stalled consensus height: {signed}")
    relay.deny([])
    return {"partitioned_height": plateau, "start_height_round_step": baseline_rounds,
            "end_height_round_step": end_rounds, "signer_height_round_step": signed,
            "advance_free_seconds": round(time.monotonic() - window_start, 3),
            "samples": samples, "connected_edges": sorted(expected_edges),
            "mempool_admission_tx_sha256": [digest for _, digest in submission_paths]}


def healthy_mesh(net, relay):
    ids = {index: net.status(index)["node_info"]["id"] for index in ALL}
    return relay.active_edges() == set(EDGES) and all(
        net.peers(index) == set(ids.values()) - {ids[index]} for index in ALL
    )


def compare_root(net, nodes, height, app_hash, minimum=3):
    header_height = height + 1
    net.wait_height(header_height + 1, nodes)
    samples = [net.commit(index, header_height) for index in nodes]
    require(all(sample == samples[0] for sample in samples), "nodes disagree on canonical signed header")
    signed = samples[0]
    header, commit = signed["header"], signed["commit"]
    require(header["app_hash"].lower() == app_hash, "RPC header and verified AppHashes disagree")
    require(int(header["height"]) == int(commit["height"]) == header_height,
            "canonical signed header is at the wrong height")
    votes = committers(commit)
    voters = {entry["validator_address"] for entry in votes}
    require(len(votes) == len(voters) >= minimum, "canonical header is missing distinct block precommits")
    require(all(entry["signature"] for entry in votes), "canonical header is missing signatures")
    committed = []
    for index in nodes:
        response = net.rpc(index, "block_results", height=str(height))
        require(int(response["height"]) == height, "wrong historical result height")
        committed.append(response["txs_results"])
    require(all(result == committed[0] for result in committed), "nodes disagree on historical execution results")
    return {"nodes": list(nodes), "height": height, "header_height": header_height,
            "app_hash": app_hash, "block_hash": commit["block_id"]["hash"].lower(),
            "validator_addresses": sorted(voters), "execution_results": committed[0]}


def voted_height(net, address, minimum):
    height = min(net.heights().values()) - 1
    if height < minimum:
        return None
    votes = committers(net.commit(0, height)["commit"])
    return height if any(entry["validator_address"] == address for entry in votes) else None


def balance(report):
    value = report["application"]["value"]
    return int(value["balance"]), int(value["payment_nonce"])


def conflict_proofs(checks, net, anchor, funded, txs, wallet_signed):
    indexed = [net.wait("finalized conflicting transaction", lambda tx=tx: tx_result(net, 0, tx))
               for tx in txs]
    h = int(indexed[0]["height"])
    require(all(int(result["height"]) == h for result in indexed),
            "same-nonce operations did not finalize in one block")
    net.wait_height(h + 2)
    accepted = []
    for result, tx, amount in zip(indexed, txs, (10, 100)):
        index = int(result["index"])
        success = int(result["tx_result"].get("code", 0)) == 0
        name = "allow" if success else "reject"
        accepted.append(success)
        bundle, trace = checks.proof(net, 0, anchor, h, f"receipt/{index}", f"receipt-{name}")
        receipt = trace["application"]["value"]
        tx_file = checks.public / f"{name}.n1tx"
        tx_file.write_bytes(tx)
        application_txid = run(net.rust, "tx-id", tx_file).decode().strip()
        require(receipt["transaction"] == application_txid, "receipt proves a different wire transaction")
        verify_tx = json.loads(run(net.comet, "verify-tx", net.rust, net.genesis, anchor, h, index, bundle, tx_file))
        require(verify_tx == trace, "transaction verification disagrees with independently verified receipt")
        require(receipt["code"] == ("OK" if success else "REPLAYED_NONCE"), receipt)
        require(receipt["code"] == result["tx_result"]["log"], "RPC and authenticated receipt disagree")
        require((receipt["before"] != receipt["after"]) == success, "failed operation changed application state")
        sender, recipient = funded["sender"], funded["recipient"]
        _, before_sender = checks.proof(net, 0, anchor, h, f"before/{index}/{sender}", f"before-{name}")
        _, after_sender = checks.proof(net, 0, anchor, h, f"after/{index}/{sender}", f"after-{name}")
        _, before_recipient = checks.proof(net, 0, anchor, h, f"before/{index}/{recipient}",
                                         f"before-recipient-{name}")
        _, after_recipient = checks.proof(net, 0, anchor, h, f"after/{index}/{recipient}",
                                        f"after-recipient-{name}")
        old_balance, nonce = balance(before_sender)
        new_balance, new_nonce = balance(after_sender)
        require((old_balance - new_balance, new_nonce - nonce) == ((amount + FEE, 1) if success else (0, 0)),
                "sender state projection disagrees with final execution")
        old_balance, nonce = balance(before_recipient)
        new_balance, new_nonce = balance(after_recipient)
        require((new_balance - old_balance, new_nonce - nonce) == ((amount, 0) if success else (0, 0)),
                "recipient state projection disagrees with final execution")
    require(sum(accepted) == 1, f"expected precisely one successful transaction: {accepted}")
    accepted_index = int(indexed[0 if accepted[0] else 1]["index"])
    wrong_tx = run(net.comet, "verify-tx", net.rust, net.genesis, anchor, h, accepted_index,
                   checks.public / "receipt-allow.bundle.json", checks.public / "reject.n1tx", reject=True)
    require("receipt belongs to another transaction" in wrong_tx, wrong_tx)
    amount = 10 if accepted[0] else 100
    _, meta = checks.proof(net, 0, anchor, h, "meta", "meta")
    _, recipient = checks.proof(net, 0, anchor, h, f"account/{funded['recipient']}", "recipient")
    _, account = checks.proof(net, 0, anchor, h, f"account/{funded['sender']}", "account")
    _, absent = checks.proof(net, 0, anchor, h, f"account/{'0' * 96}", "absent-account")
    require(not absent["application"]["present"] and absent["application"]["value"] is None,
            "absent account did not produce an authenticated nonmembership proof")
    require(balance(account) == (1000 - amount - FEE, 1), account)
    require(balance(recipient) == (TOTAL - 1000 - FEE + amount, 1), recipient)
    require(int(meta["application"]["value"]["fee_pool"]) == 2 * FEE, meta)
    require(balance(account)[0] + balance(recipient)[0] + 2 * FEE == TOTAL, "test assets were not conserved")
    root = account["application"]["app_hash"]
    evidence = compare_root(net, ALL, h, root)
    for index in ALL:
        _, replica = checks.proof(net, index, anchor, h, "meta", f"replica-{index}")
        require(replica == meta, f"independent finality verification disagrees on node {index}")
    case = {"synthetic": True, **evidence, "accepted_amount": amount,
            "receipt_allow_index": accepted_index, "wrong_transaction_rejection": wrong_tx,
            "receipt_reject_index": int(indexed[1 if accepted[0] else 0]["index"]),
            "sender": funded["sender"], "recipient": funded["recipient"],
            "anchor": anchor.name, "genesis": "trusted-genesis.json"}
    if wallet_signed:
        case["wallet_payment_committed"] = accepted[1]
    save_json(checks.public / "case.json", case)
    return case


def mutate_bit(value):
    first = ("0" if value[0] != "0" else "1")
    return first + value[1:]


def negative_proofs(checks, net, anchor, h, account_query, directory):
    proof = checks.public / "account.bundle.json"

    def mutated(name, mutation):
        value = read_json(proof)
        mutation(value)
        target = directory / f"{name}.bundle.json"
        save_json(target, value)
        return target

    def change_root(value):
        header = value["headers"][-1]["header"]
        header["app_hash"] = mutate_bit(header["app_hash"])

    def change_signature(value):
        vote = committers(value["headers"][-1]["commit"])[0]
        signature = bytearray(base64.b64decode(vote["signature"]))
        signature[-1] ^= 1
        vote["signature"] = base64.b64encode(signature).decode()

    def change_threshold(value):
        votes = committers(value["headers"][-1]["commit"])
        for vote in votes[2:]:
            vote.update(block_id_flag=1, validator_address="", signature=None,
                        timestamp="0001-01-01T00:00:00Z")

    def change_signer(value):
        votes = committers(value["headers"][-1]["commit"])
        votes[1].update(votes[0])

    def change_path(value):
        path = bytearray(base64.b64decode(value["application_proof"]))
        path[-1] ^= 1
        value["application_proof"] = base64.b64encode(path).decode()

    wrong_key = f"account/{mutate_bit(account_query.split('/')[1])}"
    variant_cases = {
        "wrong_key": (h, wrong_key, mutated("wrong-key", lambda doc: doc.update(query=wrong_key))),
        "wrong_requested_height": (h + 1, account_query,
                                   mutated("wrong-height", lambda doc: doc.update(state_height=str(h + 1)))),
        "wrong_header_root": (h, account_query, mutated("wrong-root", change_root)),
        "too_few_commit_votes": (h, account_query, mutated("below-quorum", change_threshold)),
        "tampered_signature": (h, account_query, mutated("bad-signature", change_signature)),
        "duplicate_signer": (h, account_query, mutated("duplicate-signer", change_signer)),
        "missing_final_header": (h, account_query, mutated("missing-header", lambda doc: doc["headers"].pop())),
        "tampered_state_path": (h, account_query, mutated("bad-path", change_path)),
    }
    rejected = {label: run(net.comet, "verify", net.rust, net.genesis, anchor, height, query, path, reject=True)
                for label, (height, query, path) in variant_cases.items()}
    value = read_json(anchor)
    value["block_hash"] = mutate_bit(value["block_hash"])
    wrong_anchor = directory / "wrong-anchor.json"
    save_json(wrong_anchor, value)
    rejected["wrong_trust_anchor"] = run(net.comet, "verify", net.rust, net.genesis, wrong_anchor,
                                         h, account_query, proof, reject=True)
    expected_reasons = {
        "wrong_key": "N1_Key", "wrong_requested_height": "header span", "wrong_header_root": "header is block",
        "too_few_commit_votes": "insufficient voting power", "tampered_signature": "wrong signature",
        "duplicate_signer": "validator address mismatch", "missing_final_header": "header span",
        "tampered_state_path": "application proof rejected", "wrong_trust_anchor": "invalid trusted checkpoint",
    }
    for label, reason in rejected.items():
        require(expected_reasons[label] in reason, f"unexpected rejection for {label}: {reason}")
    return rejected


def crash_and_rejoin(checks, net, relay, anchor, stale):
    crashed = 3
    address = net.status(crashed)["validator_info"]["address"]
    require(net.stop(crashed, hard=True) == -signal.SIGKILL, "validator did not hard-stop")
    signer = net.signer(crashed)
    persisted = signer.read_bytes()
    before = watermark(persisted)
    require(watermark(stale) < before, "saved rollback fixture does not predate the crash")
    stop_height = max(net.heights(ONLINE).values())
    height = stop_height + 3
    net.wait_height(height + 2, ONLINE)
    _, verified = checks.proof(net, 0, anchor, height, "meta", "quorum-three")
    evidence = compare_root(net, ONLINE, height, verified["application"]["app_hash"])
    require(len(evidence["validator_addresses"]) == 3 and address not in evidence["validator_addresses"],
            "offline validator incorrectly contributed to the three-validator quorum")
    require(signer.read_bytes() == persisted, "offline signer watermark changed before restart")

    signer.write_bytes(stale)
    try:
        rejected = net.rejected_start(crashed, ("signer watermark rollback",))
    finally:
        signer.write_bytes(persisted)
    net.start(crashed)
    net.wait("crashed validator rejoins mesh", lambda: healthy_mesh(net, relay))
    target = max(net.heights().values()) + 3
    header = net.wait("crashed validator signs a new canonical commit", lambda: voted_height(net, address, target))
    new_height = header - 1
    _, verified = checks.proof(net, crashed, anchor, new_height, "meta", "after-crash-restart")
    rejoined = compare_root(net, ALL, new_height, verified["application"]["app_hash"])
    after = watermark(signer.read_bytes())
    require(after > before, f"crashed validator did not resume from its persisted signer watermark: {before}, {after}")
    return {"offline_node": crashed, "offline_quorum": evidence, "resumed": rejoined,
            "watermark_before_restart": before, "watermark_after_restart": after,
            "persisted_watermark_sha256": sha256(persisted), "rollback_rejection": rejected}


def snapshot_app(checks, net, anchor, work):
    raw = net.snapshot(0).read_bytes()
    require(raw[:8] == b"AEVN1S01", "unexpected application snapshot profile")
    height = int.from_bytes(raw[56:64], "big")
    net.wait_height(height + 2)
    _, proof = checks.proof(net, 0, anchor, height, "meta", "snapshot-source")
    root = proof["application"]["app_hash"]
    require(root == raw[64:96].hex(), "live snapshot did not match the independently verified app hash")
    query = {"op": "query", "height": height, "key": "meta"}
    info = {"op": "info"}
    restore = {"op": "restore", "height": height, "root": root, "data": raw.hex()}
    app = work / "isolated-snapshot-application"
    inputs = (net.rust, "worker", app, net.fixtures, proof["checkpoint"]["genesis"])
    commands = [
        dict(restore, data=(raw + b"\x00").hex()), info,
        dict(restore, root=mutate_bit(root)), info,
        dict(restore, height=height + 1), info,
        restore, info, query,
    ]
    completed = subprocess.run(inputs, input="".join(json.dumps(command) + "\n" for command in commands),
                               capture_output=True, text=True, timeout=30, check=True)
    results = [json.loads(line) for line in completed.stdout.splitlines()]
    require(len(results) == len(commands), results)
    for position in (0, 2, 4):
        require("error" in results[position] and results[position + 1]["ok"]["height"] == 0,
                f"rejected snapshot changed the fresh worker: {results[position:position + 2]}")
    require(results[6] == {"ok": {}}, "valid snapshot restore failed")
    require((results[7]["ok"]["height"], results[7]["ok"]["root"]) == (height, root),
            "restored worker reports incorrect height or root")
    restarted = subprocess.run(inputs, input=json.dumps(query) + "\n",
                               capture_output=True, text=True, timeout=30, check=True)
    require(json.loads(restarted.stdout) == results[8], "restored application did not reopen")
    raw_query = work / "restored-meta.proof"
    raw_query.write_bytes(bytes.fromhex(results[8]["ok"]["data"]))
    decoded = json.loads(run(net.rust, "verify", height + 1, root, height, "meta", raw_query))
    require(decoded == proof["application"], "restored proof differs from the original authenticated application")
    return {"snapshot_height": height, "bytes": len(raw), "app_hash": root, "sha256": sha256(raw),
            "rejected_corruption": results[0]["error"], "rejected_wrong_root": results[2]["error"],
            "rejected_wrong_height": results[4]["error"], "reopened": True}


def state_sync_config(net, index, config, pin):
    path = net.node(index) / "config/config.toml"
    before, marker, after = config.partition("[statesync]\n")
    require(bool(marker), "missing upstream statesync configuration")
    section, next_section, rest = after.partition("\n[")
    settings = {
        "enable": "true", "rpc_servers": json.dumps(f"{net.url(0)},{net.url(1)}"),
        "trust_height": pin["header_height"], "trust_hash": json.dumps(pin["block_hash"]),
        "trust_period": '"1h"', "discovery_time": '"5s"', "chunk_request_timeout": '"5s"',
    }
    for key, value in settings.items():
        section, count = re.subn(rf"^{key}\s*=.*$", f"{key} = {value}", section, flags=re.MULTILINE)
        require(count == 1, f"unexpected upstream statesync config field {key}")
    path.write_text(before + marker + section + next_section + rest)


def state_sync(checks, net, anchor, work):
    index = 3
    address = net.status(index)["validator_info"]["address"]
    net.stop(index)
    old_signer = net.signer(index).read_bytes()
    old_height = watermark(old_signer)
    snapshot_height = ((old_height[0] + 4) // 5) * 5
    net.wait_height(snapshot_height + 2, ONLINE)
    cfg = (net.node(index) / "config/config.toml").read_text()
    data = net.node(index) / "data"
    original = work / "preserved-node3-data"
    data.rename(original)
    data.mkdir(mode=0o700)
    net.signer(index).write_bytes(old_signer)
    net.signer(index).chmod(0o600)
    require(sorted(entry.name for entry in data.iterdir()) == [net.signer(index).name], "fresh data directory is not empty")
    current = min(net.heights(ONLINE).values()) - 1
    _, trusted = checks.pin(net, 0, anchor, current, "state-sync-anchor")
    bad = dict(trusted, block_hash=mutate_bit(trusted["block_hash"]))
    state_sync_config(net, index, cfg, bad)
    rejected = net.rejected_start(index, ("expected header's hash", "light client"))
    require(net.signer(index).read_bytes() == old_signer and not net.snapshot(index).exists(),
            "a rejected state sync modified signer or application state")
    shutil.rmtree(data)
    data.mkdir(mode=0o700)
    net.signer(index).write_bytes(old_signer)
    net.signer(index).chmod(0o600)
    _, trusted = checks.pin(net, 0, anchor, min(net.heights(ONLINE).values()) - 1, "state-sync-retry-anchor")
    state_sync_config(net, index, cfg, trusted)
    net.start(index)

    def sync_record():
        log = net.log(index).read_text(errors="replace")
        return re.search(r"Snapshot restored\s+module=statesync height=(\d+) format=1 hash=([0-9A-Fa-f]+)", log)

    restored = net.wait("CometBFT authenticates and restores ABCI snapshot", sync_record, seconds=100)
    restored_height = int(restored[1])
    require(restored_height >= old_height[0], "state sync starts below persisted signed height")
    net.wait_height(restored_height + 4)
    require(int(net.status(index)["sync_info"]["earliest_block_height"]) >= restored_height,
            "rejoined validator populated a historical block store preceding the synced snapshot")
    # The synced node starts its Comet block history at the restored snapshot.
    # Anchor consecutive verification at a checkpoint authenticated by the archival peers.
    sync_pin, source = checks.pin(net, 0, anchor, restored_height + 1, "state-sync-snapshot-anchor")
    _, witness = checks.pin(net, 1, anchor, restored_height + 1, "state-sync-snapshot-witness")
    require(source == witness, "archival peers disagree on the authenticated snapshot header")
    # Keep the archival link as well as the short proof a pruned peer can serve.
    _, archival = checks.proof(net, 0, anchor, restored_height, "meta", "state-sync-archival-chain")
    require(archival["application"]["app_hash"] == source["app_hash"], "archival header proofs disagree")
    _, restored_proof = checks.proof(net, index, sync_pin, restored_height, "meta", "state-sync-snapshot")
    require(restored_proof["application"]["app_hash"] == source["app_hash"],
            "restored ABCI snapshot does not match its independently authenticated checkpoint")
    header = net.wait("restored validator votes on a canonical commit",
                      lambda: voted_height(net, address, restored_height + 3))
    low = header - 1
    _, report = checks.proof(net, index, sync_pin, low, "meta", "state-sync-restored")
    evidence = compare_root(net, ALL, low, report["application"]["app_hash"])
    validator_address = net.status(index)["validator_info"]["address"]
    require(validator_address == address, "restored validator changed identity")

    def sign_again():
        after = watermark(net.signer(index).read_bytes())
        return after if after > old_height else None

    after = net.wait("restored validator signs using preserved watermark", sign_again)
    return {"validator": validator_address, "authenticated_rejoined_state": evidence,
            "trusted_header_height": int(trusted["header_height"]), "snapshot_height": restored_height,
            "snapshot_sha256": restored[2].lower(), "snapshot_app_hash": source["app_hash"],
            "watermark_before": old_height,
            "watermark_after": after, "wrong_light_anchor_rejection": rejected}


def exercise(args, checks, work):
    with checks.stage("build_and_prepare") as evidence:
        comet, rust, inspect_bin, examples, versions = build(args, work)
        evidence.update(versions)
        fixtures = work / "fixtures"
        transitions = fixtures / "transitions"
        run(examples / "generate_policy_fixtures", fixtures, secrets.token_hex(32))
        run(examples / "generate_transition_fixtures", transitions, fixtures)
        sender = subject(inspect_bin, fixtures / "create.cbor")
        recipient = subject(inspect_bin, fixtures / "bootstrap.cbor")
        require(sender != recipient and len(sender) == len(recipient) == 96, "invalid fixture subjects")
        for name in ("bootstrap.cbor", "create.cbor"):
            shutil.copyfile(fixtures / name, checks.public / name)

    base = args.base_port or free_base()
    net = Network(comet, rust, fixtures, work / "network", base, checks.output / "logs")
    with Relay(base) as relay, net:
        with checks.stage("fund_and_verify") as evidence:
            net.wait("all six persistent peer links", lambda: healthy_mesh(net, relay))
            net.wait_height(2)
            shutil.copyfile(net.genesis, checks.public / "trusted-genesis.json")
            registered = confirmed(net, operation(fixtures, "create"))
            funded_height = confirmed(net, operation(transitions, "fund-1000"))
            anchor, funded = funded_proofs(checks, net, sender, recipient, funded_height)
            evidence.update(registered_height=registered, funded=funded, rpc_ports=[base + i for i in ALL])
            evidence["resources"] = resource_sample(net)
            negative_tx = bytearray(operation(transitions, "spend-10"))
            negative_tx[-2] ^= 1
            invalid = net.broadcast(0, negative_tx)
            require(int(invalid.get("code", 0)) != 0, "tampered payment entered mempool")
            evidence["tampered_payment_rejected"] = invalid.get("log", "")
            first_watermark = net.signer(3).read_bytes()

        ten = operation(transitions, "spend-10")
        hundred = operation(transitions, "spend-100")
        if args.wallet_example:
            with checks.stage("wallet_signed_payment") as evidence:
                wallet_tx = work / "wallet-payment.n1tx"
                report = json.loads(run(args.wallet_example, checks.public, wallet_tx, 100, funded_height + 50))
                require(report["sender"] == sender and report["recipient"] == recipient
                        and int(report["amount"]) == 100 and int(report["fee"]) == FEE
                        and report["app_hash"] == funded["app_hash"], "wallet review disagrees with verified inputs")
                hundred = wallet_tx.read_bytes()
                evidence.update(bytes=len(hundred), sha256=sha256(hundred), wallet_report=report)
                save_json(checks.public / "wallet-signer-result.json", evidence)
        with checks.stage("running_two_two_partition") as evidence:
            first, second = (hundred, ten) if args.wallet_example else (ten, hundred)
            evidence.update(partition_and_submit(net, relay, first, second, work))
        with checks.stage("four_replica_finality_and_atomic_conflict") as evidence:
            conflict = conflict_proofs(checks, net, anchor, funded, (ten, hundred), bool(args.wallet_example))
            evidence.update(conflict)
            if args.wallet_example:
                require(evidence["wallet_payment_committed"], "desktop-produced payment failed at execution")
            net.wait("all six persistent peer links recover", lambda: healthy_mesh(net, relay))
            post_pin, _ = checks.pin(net, 0, anchor, evidence["header_height"], "post-payment-anchor")
            _, report = checks.proof(net, 1, post_pin, evidence["height"],
                                    f"account/{sender}", "account-pinned")
            require(report["application"]["app_hash"] == evidence["app_hash"], "checkpoint resume disagrees")

        with checks.stage("reject_corrupt_proofs") as evidence:
            evidence.update(negative_proofs(checks, net, anchor, conflict["height"], f"account/{sender}", work))
        with checks.stage("three_of_four_crash_and_restart") as evidence:
            evidence.update(crash_and_rejoin(checks, net, relay, post_pin, first_watermark))
        with checks.stage("reject_and_restore_application_snapshots") as evidence:
            evidence.update(snapshot_app(checks, net, post_pin, work))
        with checks.stage("fresh_store_comet_state_sync") as evidence:
            evidence.update(state_sync(checks, net, post_pin, work))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True, help="new directory for synthetic evidence")
    parser.add_argument("--go", help="path to the pinned Go toolchain")
    parser.add_argument("--comet", type=Path, help="prebuilt n1-comet from this checkout")
    parser.add_argument("--reuse-rust", action="store_true", help="reuse current release Rust binaries")
    parser.add_argument("--wallet-example", type=Path, help="desktop wallet payment smoke executable")
    parser.add_argument("--base-port", type=int, help="use a specific free loopback port range")
    args = parser.parse_args()
    args.output = args.output.resolve()
    for executable in ("comet", "wallet_example"):
        path = getattr(args, executable)
        if path is not None:
            setattr(args, executable, path.resolve())
    if args.base_port is not None and not 1024 <= args.base_port <= 65500:
        parser.error("--base-port must be between 1024 and 65500")
    if args.output.exists():
        parser.error("--output must refer to a new directory")
    args.output.mkdir(parents=True, mode=0o700)
    checks = Checks(args.output)
    signal.signal(signal.SIGTERM, lambda *_: signal.raise_signal(signal.SIGINT))
    try:
        # Temporary validator identities and signing state remain out of the evidence directory.
        with tempfile.TemporaryDirectory(prefix="aevotum-n1-") as directory:
            exercise(args, checks, Path(directory))
    except BaseException as error:
        checks.results.update(status="failed", error=str(error))
        raise
    else:
        checks.results["status"] = "passed"
    finally:
        checks.save()
    print(checks.output / "results.json")


if __name__ == "__main__":
    main()

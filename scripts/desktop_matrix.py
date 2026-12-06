"""Reference outputs for the native review views, produced through separate public entry points."""

import json
from pathlib import Path
import subprocess


def capture(cli, sdk, root, catalog, dialogs):
    def output(args, expected):
        p = subprocess.run(
            [str(x) for x in args], cwd=root, capture_output=True, timeout=90
        )
        if p.returncode != expected:
            raise ValueError(
                f"{Path(args[0]).name} returned {p.returncode}, expected {expected}"
            )
        return p.stdout

    anchor = catalog["trusted_genesis"]
    endpoints = catalog["endpoints"]
    cases = [
        (c["id"], c["input"], c["trusted_genesis"], endpoints[c["endpoint"]])
        for c in catalog["cases"]
    ]
    cases += [
        ("bad-genesis", "bad-genesis", anchor, endpoints["recovery"]),
        ("mixed-receipt", "mixed-receipt", anchor, endpoints["recovery"]),
        ("missing-anchor", "recovery", "", endpoints["recovery"]),
        ("invalid-endpoint", "recovery", anchor, ""),
        ("u64-height", "recovery", anchor, "18:18446744073709551615:" + "0" * 96),
    ]
    matrix = []
    for name, source, genesis, end in cases:
        file = "preview/histories/" + source + ".evidence"
        trust = {"trusted_genesis": genesis, "expected_endpoint": end}
        code = 0 if name in ("matched", "historical") else 2
        cli_report = json.loads(
            output([cli, "evidence", "report", file, genesis, end], code)
        )
        timeline = output([cli, "evidence", "history", file, genesis, end], code)
        reference = output([sdk, file, genesis, end], code)
        if timeline != reference:
            raise ValueError(
                "CLI history differs from standalone SDK consumer: " + name
            )
        expected = json.loads(reference)
        if cli_report != expected["report"] or (expected["history"] is not None) != (
            code == 0
        ):
            raise ValueError("Report or history admission differs: " + name)
        if name == "mixed-receipt" and (
            cli_report["error"]["code"] != "EVENT_MISMATCH"
            or cli_report["error"]["event_index"] != "7"
            or not cli_report["error"]["cause"]
        ):
            raise ValueError("Missing indexed replay reason")
        if (
            name == "bad-genesis"
            and cli_report["error"]["cause"] != "authorization/INVALID_POP"
        ):
            raise ValueError("Missing genesis rejection reason")
        checkpoint = name + "-reference.json"
        # Invalid contexts must reach the diagnostic verifier through its manual fields.
        if name not in ("missing-anchor", "invalid-endpoint"):
            (root / checkpoint).write_text(json.dumps(trust), encoding="utf-8")
        dialogs.append(["evidence", file])
        if name not in ("missing-anchor", "invalid-endpoint"):
            dialogs.append(["checkpoint", checkpoint])
        matrix.append(
            {"name": name, "source": Path(file).name, "checkpoint": trust, **expected}
        )
    requests = []
    base = json.loads((root / "request-context.json").read_bytes())
    for name, proposal, proofs in (
        ("payment", "spend-100", "empty.cbor"),
        ("recovery", "begin", "target-pops.cbor"),
    ):
        path = name + ".avreq"
        body = "preview/histories/producer/inputs/transitions/" + proposal + ".cbor"
        fields = json.loads(
            output(
                [
                    sdk,
                    "before.evidence",
                    base["trusted_genesis"],
                    base["expected_endpoint"],
                    body,
                    proofs,
                ],
                0,
            )
        )
        review = (
            output(
                [
                    cli,
                    "vault",
                    "inspect",
                    path,
                    base["trusted_genesis"],
                    base["expected_endpoint"],
                ],
                0,
            )
            .decode()
            .replace("\r\n", "\n")
        )
        sdk_review = output(
            [sdk, "request", path, base["trusted_genesis"], base["expected_endpoint"]],
            0,
        )
        if review != sdk_review.decode().replace("\r\n", "\n"):
            raise ValueError("CLI and SDK differ on the same request file: " + name)
        canonical, exchange_id = review.rsplit("Request ID: ", 1)
        if "Intent ID: " + fields["intent_id"] not in canonical:
            raise ValueError("Vault CLI and SDK disagree on the canonical intent")
        requests.append(
            {
                "name": path,
                "canonical": canonical,
                "exchange_id": exchange_id.strip(),
                "fields": fields,
            }
        )
        dialogs.extend([["avreq", path], ["checkpoint", "request-context.json"]])
    failure = subprocess.run(
        [
            cli,
            "vault",
            "inspect",
            "changed.avreq",
            base["trusted_genesis"],
            base["expected_endpoint"],
        ],
        cwd=root,
        capture_output=True,
        timeout=60,
    )
    if (
        not failure.returncode
        or b"REQUEST_MISMATCH" not in failure.stderr + failure.stdout
    ):
        raise ValueError(
            "CLI accepted the changed request or returned an unexpected reason"
        )
    sdk_error = output(
        [
            sdk,
            "request",
            "changed.avreq",
            base["trusted_genesis"],
            base["expected_endpoint"],
        ],
        2,
    )
    if sdk_error.strip() != b"REQUEST_MISMATCH":
        raise ValueError("SDK and CLI differ on the changed request")
    dialogs.extend(
        [
            ["avreq", "changed.avreq"],
            ["checkpoint", "request-context.json"],
            ["evidence", "limit.evidence"],
            ["checkpoint", "limit-context.json"],
            ["evidence", None],
            ["evidence", "preview/histories/truncated.evidence"],
            ["checkpoint", "checkpoint.json"],
        ]
    )
    return {"evidence": matrix, "requests": requests}

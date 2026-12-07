"""Check the frozen package contract and compare actual installed-consumer observations."""
import hashlib
import json
import tomllib


def sha256(contents):
    return hashlib.sha256(contents).hexdigest()


def json_digest(value):
    return sha256(json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode())


def native_matrix(directory, oracle):
    """Project native results onto the fields observable through the three public methods."""
    names = {row["file"] for row in oracle["encodings"]}
    names.update(name for row in oracle["primitive"]["cases"] for name in row["files"])
    names.update(row["file"] for row in oracle["evidence"] if "file" in row)
    fixtures = {name: sha256((directory/name).read_bytes()) for name in sorted(names)}
    encodings = {}
    for row in oracle["encodings"]:
        i = row["inspect"]
        if "error" in i:
            result = {"stage": "format", "code": i["error"]}
        else:
            result = {"canonicalSha256": fixtures[row["file"]], "intentId": i["id"],
                      "diagnosticSha256": sha256(i["json"].encode()), "fee": i["fee"], "from": i["from"], "until": i["until"]}
        encodings[row["file"]] = result
    signatures = {row["name"]: {"suite": row["suite"], "stage": None if row["result"] == "OK" else "signature",
                                 "code": row["result"]} for row in oracle["primitive"]["cases"]}
    reports = {}
    for row in oracle["evidence"]:
        report = json.loads(row["report"])
        reports[row["name"]] = {"sha256": sha256(row["report"].encode()), "outcome": report["outcome"],
                                "asOfHeight": report["as_of_height"], "inputDigest": report["input_digest"],
                                "eventHead": (report["terminal"] or {}).get("event_head"), "error": report["error"]}
    authority = {row["case"]: {"outcome": row["operation"]["outcome"], "stage": row["operation"].get("stage"),
                               "code": row["operation"]["code"], "intent": row["intentFile"],
                               "canonicalId": encodings[row["intentFile"]].get("intentId"),
                               "index": row["index"], "receiptDigest": row["receiptDigest"]}
                 for row in oracle["authority"]}
    return {"fixtures": fixtures, "encodings": encodings, "signatures": signatures, "reports": reports, "authority": authority}


def check_runtime_matrix(native, node, browser, contract):
    for host, result in (("Node", node), ("Chromium", browser)):
        actual = result["matrix"]
        if actual.keys() != native.keys():
            raise ValueError(f"{host}: missing comparison sections")
        for group, rows in native.items():
            if rows.keys() != actual[group].keys():
                raise ValueError(f"{host}: incomplete {group}")
            for case, expected in rows.items():
                if expected != actual[group][case]:
                    raise ValueError(f"{host}: native mismatch in {group}/{case}")
    frozen = contract["regression"]
    if json_digest(native) != frozen["resultSha256"] or json_digest(native["fixtures"]) != frozen["inputSetSha256"]:
        raise ValueError("Native input set or outcomes differ from the frozen package checkpoint")
    return {"profile": "sdk-runtime-matrix-v1", "resultSha256": json_digest(native),
            "inputSetSha256": json_digest(native["fixtures"]), "native": native,
            "node": node["matrix"], "chromium": browser["matrix"]}


def verify_build_contract(root, package_dir, schema, wasm_record, contract):
    pkg = json.loads((package_dir/"package.json").read_bytes())
    lock = json.loads((package_dir/"package-lock.json").read_bytes())
    cargo = tomllib.loads((root/"Cargo.toml").read_text())
    target = contract["package"]
    if ({"name": pkg["name"], "version": pkg["version"]} != target or lock["version"] != target["version"]
            or lock["packages"][""]["version"] != target["version"] or pkg["exports"] != contract["exports"]):
        raise ValueError("Package identity, exports or npm lock disagree with the checkpoint")
    if (contract["rustSdk"]["version"] != cargo["workspace"]["package"]["version"]
            or contract["wasmBindgen"] != wasm_record["wasmBindgen"]):
        raise ValueError("Rust SDK or binding version disagrees with the checkpoint")
    files = {"cargo": root/"Cargo.lock", "npm": package_dir/"package-lock.json"}
    if {key: sha256(p.read_bytes()) for key, p in files.items()} != contract["lockSha256"]:
        raise ValueError("Dependency locks disagree with the frozen build")
    if sha256(schema.read_bytes()) != contract["schema"]["sha256"]:
        raise ValueError("VerificationReport schema digest disagrees with the checkpoint")

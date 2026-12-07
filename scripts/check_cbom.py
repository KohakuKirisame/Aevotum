#!/usr/bin/env python3
"""Check repository and inventory CBOMs against the pinned official CycloneDX schemas."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import urllib.request

from jsonschema import Draft7Validator
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT7

ROOT = Path(__file__).resolve().parents[1]
SCHEMA_COMMIT = "268705713f7096049b94bff0ad7a069ed693c350"
SCHEMAS = {
    "bom-1.6.schema.json": "18f57f7482593bad9f21b4feed09084640cbeff419d62ad5090c5ceccca5b37d",
    "bom-1.7.schema.json": "73308edec3ab2d38bfffd993e96a042b594314143b6971a6e9ed98bbb6bd76ce",
    "cryptography-defs.schema.json": "0f551d632ed351ffdadfec6f3f4c0583d80f5d21fe9e7abeea310578f0fd3eb5",
    "jsf-0.82.schema.json": "8bae002c25e723db7ee1f26afde680ae1a2b1a8f6b4b4b0fd65dc3becb090aae",
    "spdx.schema.json": "4b345e2329f209f34e960ae2a8e7cb46a166907e6a45e94978565925dc47b359"
}


def validators(directory):
    directory.mkdir(parents=True, exist_ok=True)
    resources = {}
    for filename, digest in SCHEMAS.items():
        path = directory / filename
        if not path.is_file():
            url = f"https://raw.githubusercontent.com/CycloneDX/specification/{SCHEMA_COMMIT}/schema/{filename}"
            with urllib.request.urlopen(url, timeout=30) as response:
                data = response.read(4 * 1024 * 1024 + 1)
            if hashlib.sha256(data).hexdigest() != digest:
                raise ValueError(f"Incorrect official schema digest: {filename}")
            path.write_bytes(data)
        data = path.read_bytes()
        if hashlib.sha256(data).hexdigest() != digest:
            raise ValueError(f"Incorrect cached schema digest: {filename}")
        resources[filename] = json.loads(data)
    registry = Registry().with_resources((s["$id"], Resource.from_contents(s, default_specification=DRAFT7))
                                         for s in resources.values())
    return {v: Draft7Validator(resources[f"bom-{v}.schema.json"], registry=registry,
                               format_checker=Draft7Validator.FORMAT_CHECKER) for v in ("1.6", "1.7")}


def check(bom, validator):
    validator.validate(bom)
    refs = [bom["metadata"]["component"]["bom-ref"], *(c["bom-ref"] for c in bom["components"])]
    if len(set(refs)) != len(refs):
        raise ValueError("Duplicate bom-ref")
    nodes = set(refs)
    for edge in bom["dependencies"]:
        if edge["ref"] not in nodes or not nodes.issuperset(edge["dependsOn"]):
            raise ValueError("Unresolved CBOM graph edge")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--schemas", type=Path, required=True, help="Cache for checksum-pinned official schemas")
    parser.add_argument("--file", type=Path, help="Validate an existing CBOM")
    parser.add_argument("--binary", type=Path, help="Standalone scanner binary")
    parser.add_argument("--cli", type=Path, help="Also test the existing Aevotum Scanner inventory export")
    parser.add_argument("--repository", type=Path, help="Source checkout to scan")
    parser.add_argument("--output", type=Path, help="New directory for the two repository CBOMs")
    args = parser.parse_args()
    schemas = validators(args.schemas)
    if args.file:
        bom = json.loads(args.file.read_bytes())
        check(bom, schemas[bom["specVersion"]])
        print(f"Validated CycloneDX {bom['specVersion']}: {len(bom['components'])} components")
        return
    if not all((args.binary, args.repository, args.output)):
        parser.error("Pass --file, or --binary, --repository and --output")
    args.output.mkdir(parents=True, exist_ok=False)
    binary = args.binary.resolve()
    with tempfile.TemporaryDirectory(prefix="aevotum-cbom-") as work:
        inventory = Path(work)/"inventory"
        if args.cli:
            subprocess.run([args.cli.resolve(), "scan", "manifest", ROOT/"crates/scanner/tests/fixtures/before.json", inventory],
                           check=True, stdout=subprocess.DEVNULL)
        for version in schemas:
            cmd = [binary, "repository", args.repository.resolve(), "--spec-version", version]
            data = subprocess.check_output(cmd)
            bom = json.loads(data)
            check(bom, schemas[version])
            if bom["specVersion"] != version or data != subprocess.check_output(cmd):
                raise ValueError("Wrong specVersion or nondeterministic evidence")
            (args.output/f"repository-{version}.cdx.json").write_bytes(data)
            if args.cli:
                args2 = ["cbom", inventory/"inventory.json", "--spec-version", version]
                data = subprocess.check_output([binary, *args2])
                if data != subprocess.check_output([args.cli.resolve(), "scan", *args2]):
                    raise ValueError("Aevotum CLI and standalone inventory exports differ")
                check(json.loads(data), schemas[version])
                (args.output/f"inventory-{version}.cdx.json").write_bytes(data)
            print(f"CycloneDX {version}: {len(bom['components'])} components, {len(bom['dependencies'])} graph nodes")


if __name__ == "__main__":
    main()

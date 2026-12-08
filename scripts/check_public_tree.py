#!/usr/bin/env python3
"""Keep local research and design material out of public Git trees and pushes."""

import argparse
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
PRIVATE_DIRS = (
    "archive/", "docs/", "spec/", "vectors/", "kotowari/", "reference/",
    "experiments/", "examples/", "bindings/", "releases/",
    ".local/", ".tools/", "artifacts/", "secrets/",
)
PRIVATE_FILES = {"AGENTS.md"}


def git(*args):
    return subprocess.check_output(["git", *args], cwd=ROOT)


def private(path):
    name = Path(path).name.casefold()
    return (
        path in PRIVATE_FILES
        or name in {"priv_validator_key.json", "node_key.json", "priv_validator_state.json", "signer-watermark.json"}
        or name.endswith((".avkey", ".avreq", ".avsig", ".agdoc", ".agopen", ".agreq", ".agsig", ".agledger", ".aggen", ".agrot", ".agproof", ".agvote", ".n1snapshot", ".n1tx", ".avproof"))
        or any(path == prefix.rstrip("/") or path.startswith(prefix) for prefix in PRIVATE_DIRS)
        or re.fullmatch(r"scripts/check_w\d{2}\.py", path) is not None
        or (name.endswith(".md") and "proposal" in name)
    )


def reject_private(paths, label):
    found = sorted(path for path in paths if path and private(path))
    if found:
        raise SystemExit(f"Private material in {label}:\n" + "\n".join(found))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--history", action="store_true", help="Check every local branch and tag.")
    parser.add_argument("--pre-push", action="store_true", help="Check outbound refs from Git's hook input.")
    args = parser.parse_args()
    reject_private(git("ls-files", "-z").decode().split("\0"), "the index")
    revisions = []
    if args.pre_push:
        for line in sys.stdin:
            local_ref, local_sha, remote_ref, _ = line.split()
            if set(local_sha) == {"0"}:
                continue
            if not remote_ref.startswith(("refs/heads/", "refs/tags/")):
                raise SystemExit(f"Only public branch and tag refs may be pushed: {remote_ref}")
            if local_ref.startswith(("refs/codex/", "refs/original/", "refs/backup/")):
                raise SystemExit(f"Local recovery/app ref cannot be published: {local_ref}")
            revisions.append(local_sha)
    if args.history:
        revisions.extend(["--branches", "--tags"])
    checked = 0
    if revisions:
        commits = git("rev-list", *revisions).decode().splitlines()
        trees = set()
        for commit in commits:
            tree = git("rev-parse", f"{commit}^{{tree}}").decode().strip()
            if tree in trees:
                continue
            trees.add(tree)
            paths = git("ls-tree", "-r", "--name-only", "-z", commit).decode().split("\0")
            reject_private(paths, f"history at {commit[:12]}")
            checked += 1
    print(f"Public-tree check passed (index; {checked} historical trees).")


if __name__ == "__main__":
    main()

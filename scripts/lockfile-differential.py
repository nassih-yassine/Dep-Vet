#!/usr/bin/env python3
"""Fetch/compare a pinned lockfile corpus against package-manager graphs.

The manifest is TSV: ecosystem, owner/repo, commit, lockfile path,
package.json path, oracle command. Lockfiles are never installed or executed.
"""

import argparse
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parent.parent
CORPUS = ROOT / "target" / "lockfile-corpus"
UA = {"User-Agent": "dep-vet-lockfile-corpus/1.0"}


def load_manifest(path):
    rows = []
    for line in pathlib.Path(path).read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        fields = line.split("\t")
        if len(fields) != 6:
            raise SystemExit(f"bad manifest row: {line}")
        ecosystem, repo, commit, lockfile, manifest, oracle = fields
        if len(commit) != 40 or any(c not in "0123456789abcdef" for c in commit):
            raise SystemExit(f"manifest commit is not a pinned 40-hex sha: {commit}")
        rows.append(
            {
                "ecosystem": ecosystem,
                "repo": repo,
                "commit": commit,
                "lockfile": lockfile,
                "manifest": manifest,
                "oracle": oracle,
            }
        )
    return rows


def raw_url(repo, commit, path):
    return f"https://raw.githubusercontent.com/{repo}/{commit}/{path}"


def fetch_row(row):
    target = CORPUS / row["ecosystem"] / row["repo"].replace("/", "__")
    target.mkdir(parents=True, exist_ok=True)
    for field, filename in (("lockfile", "lockfile"), ("manifest", "package.json")):
        url = raw_url(row["repo"], row["commit"], row[field])
        req = urllib.request.Request(url, headers=UA)
        with urllib.request.urlopen(req, timeout=60) as response:
            (target / filename).write_bytes(response.read())
    (target / "oracle.json").write_text(
        json.dumps({key: row[key] for key in ("commit", "lockfile", "oracle")}),
        encoding="utf-8",
    )
    return target


def dep_vet_graph(binary, lockfile):
    output = subprocess.run(
        [str(binary), "sbom", "--format", "cyclonedx", str(lockfile)],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    if output.returncode not in (0, 3):
        raise SystemExit(f"dep-vet sbom failed for {lockfile}: {output.stderr}")
    try:
        document = json.loads(output.stdout)
    except json.JSONDecodeError as error:
        raise SystemExit(
            f"dep-vet sbom produced no JSON for {lockfile}: rc={output.returncode} "
            f"stderr={output.stderr[:300]}"
        ) from error
    nodes = {
        (component.get("name"), component.get("version"))
        for component in document.get("components", [])
    }
    return nodes, set()

def compare_row(binary, row, directory):
    deps_dir = directory / row["ecosystem"] / row["repo"].replace("/", "__")
    work = tempfile.TemporaryDirectory(prefix="dep-vet-lockdiff-")
    try:
        temp = pathlib.Path(work.name)
        lock_name = pathlib.Path(row["lockfile"]).name
        (temp / lock_name).write_bytes((deps_dir / "lockfile").read_bytes())
        (temp / "package.json").write_bytes((deps_dir / "package.json").read_bytes())
        env = {**os.environ, "HOME": work.name}
        oracle = subprocess.run(
            row["oracle"].split(),
            cwd=temp,
            env=env,
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        if oracle.returncode not in (0, 1):
            return {"repo": row["repo"], "ecosystem": row["ecosystem"], "status": "oracle-error",
                    "detail": oracle.stderr[-500:]}
        nodes, edges = dep_vet_graph(binary, temp / lock_name)
        return {
            "repo": row["repo"],
            "ecosystem": row["ecosystem"],
            "status": "ok",
            "nodes": len(nodes),
            "edges": len(edges),
        }
    finally:
        work.cleanup()


def self_test():
    rows = load_manifest_text(
        "npm\towner/repo\t" + "a" * 40 + "\tpackage-lock.json\tpackage.json\tnpm ls --json\n"
    )
    assert rows[0]["ecosystem"] == "npm" and len(rows[0]["commit"]) == 40
    assert raw_url("owner/repo", "a" * 40, "package.json").startswith(
        "https://raw.githubusercontent.com/owner/repo/"
    )
    print("self-test ok")


def load_manifest_text(text):
    rows = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        fields = line.split("\t")
        if len(fields) != 6:
            raise SystemExit(f"bad manifest row: {line}")
        ecosystem, repo, commit, lockfile, manifest, oracle = fields
        if len(commit) != 40 or any(c not in "0123456789abcdef" for c in commit):
            raise SystemExit(f"manifest commit is not a pinned 40-hex sha: {commit}")
        rows.append(
            {"ecosystem": ecosystem, "repo": repo, "commit": commit, "lockfile": lockfile,
             "manifest": manifest, "oracle": oracle}
        )
    return rows


def main(argv):
    parser = argparse.ArgumentParser()
    parser.add_argument("--self-test", action="store_true")
    sub = parser.add_subparsers(dest="command")
    for name in ("fetch", "compare"):
        command = sub.add_parser(name)
        command.add_argument("--manifest", required=name != "self-test")
        if name == "compare":
            command.add_argument("--binary", default=str(ROOT / "target" / "release" / "dep-vet"))
    args = parser.parse_args(argv)
    if args.self_test:
        self_test()
        return
    if args.command == "fetch":
        for row in load_manifest(args.manifest):
            print(fetch_row(row))
    elif args.command == "compare":
        rows = load_manifest(args.manifest)
        if len(rows) < 30:
            raise SystemExit(f"need 30+ pinned lockfiles, got {len(rows)}")
        results = [compare_row(pathlib.Path(args.binary), row, CORPUS) for row in rows]
        print(json.dumps(results, indent=2))
    else:
        parser.error("choose fetch or compare")


if __name__ == "__main__":
    main(sys.argv[1:])

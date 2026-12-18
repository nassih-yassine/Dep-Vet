#!/usr/bin/env python3
"""Fetch/compare a pinned lockfile corpus against package-manager graphs.

The manifest is TSV: ecosystem, owner/repo, commit, lockfile path,
package.json path, oracle command. Lockfiles are never installed or executed.
"""

import argparse
import hashlib
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import urllib.parse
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


def row_dir(row, corpus=CORPUS):
    repo_key = row["repo"].replace("/", "__")
    identity = hashlib.sha256(
        f"{row['commit']}\0{row['lockfile']}".encode()
    ).hexdigest()[:16]
    return corpus / row["ecosystem"] / repo_key / row["commit"][:12] / identity


def fetch_row(row):
    target = row_dir(row)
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


def cyclonedx_graph(document):
    nodes = set()
    by_ref = {}
    project = document.get("metadata", {}).get("component")
    for component in list(document.get("components", [])):
        identity = (component.get("name"), component.get("version"))
        if identity[0] and identity[1]:
            nodes.add(identity)
        for key in ("bom-ref", "purl"):
            if component.get(key):
                by_ref[component[key]] = identity
    if isinstance(project, dict):
        identity = (project.get("name"), project.get("version"))
        if identity[0] and identity[1]:
            nodes.add(identity)
        for key in ("bom-ref", "purl"):
            if project.get(key):
                by_ref[project[key]] = identity
    edges = set()
    for dependency in document.get("dependencies", []):
        source = by_ref.get(dependency.get("ref"))
        if source is None:
            continue
        for target_ref in dependency.get("dependsOn", []):
            target = by_ref.get(target_ref)
            if target is not None and source != target:
                edges.add((source, target))
    return nodes, edges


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
    return cyclonedx_graph(document)


def oracle_graph(text):
    document = json.loads(text)
    nodes, edges = set(), set()

    def resolve_ref(ref):
        if not isinstance(ref, str):
            return None
        if ref.startswith("pkg:"):
            tail = ref.rsplit("/", 1)[-1]
            name, _, version = tail.rpartition("@")
            return (urllib.parse.unquote(name), version) if name and version else None
        if "@" in ref:
            name, version = ref.rsplit("@", 1)
            return (name, version)
        return None

    def walk(value, parent=None, name_hint=None):
        if isinstance(value, list):
            for item in value:
                walk(item, parent, name_hint)
            return parent
        if not isinstance(value, dict):
            return parent
        name = value.get("name") or name_hint
        version = value.get("version")
        identity = (name, version) if name and version else None
        if identity:
            nodes.add(identity)
        current = identity or parent
        dependencies = value.get("dependencies")
        if isinstance(dependencies, dict):
            for child_name, child in dependencies.items():
                child_identity = walk(child, current, child_name)
                if current and child_identity and current != child_identity:
                    edges.add((current, child_identity))
        elif isinstance(dependencies, list):
            for child in dependencies:
                if isinstance(child, str):
                    child_identity = resolve_ref(child)
                    if current and child_identity:
                        nodes.add(child_identity)
                        if child_identity != current:
                            edges.add((current, child_identity))
                else:
                    child_identity = walk(child, current)
                    if current and child_identity and current != child_identity:
                        edges.add((current, child_identity))
        return current

    walk(document)
    return nodes, edges


def compare_row(binary, row, directory):
    deps_dir = row_dir(row, directory)
    metadata_path = deps_dir / "oracle.json"
    if not metadata_path.is_file():
        return {"repo": row["repo"], "ecosystem": row["ecosystem"],
                "status": "cache-missing", "detail": str(deps_dir)}
    metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
    expected = {key: row[key] for key in ("commit", "lockfile", "oracle")}
    if metadata != expected:
        return {"repo": row["repo"], "ecosystem": row["ecosystem"],
                "status": "cache-mismatch", "detail": f"{metadata_path} does not match manifest row"}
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
        try:
            oracle_nodes, oracle_edges = oracle_graph(oracle.stdout)
        except (ValueError, json.JSONDecodeError) as error:
            return {"repo": row["repo"], "ecosystem": row["ecosystem"],
                    "status": "oracle-parse-error", "detail": str(error)}
        depvet_nodes, depvet_edges = dep_vet_graph(binary, temp / lock_name)
        if oracle_nodes == depvet_nodes and oracle_edges == depvet_edges:
            return {
                "repo": row["repo"],
                "ecosystem": row["ecosystem"],
                "status": "ok",
                "nodes": len(depvet_nodes),
                "edges": len(depvet_edges),
            }
        return {
            "repo": row["repo"],
            "ecosystem": row["ecosystem"],
            "status": "graph-mismatch",
            "nodes": {"depvet": len(depvet_nodes), "oracle": len(oracle_nodes)},
            "edges": {"depvet": len(depvet_edges), "oracle": len(oracle_edges)},
            "missing_nodes": sorted(oracle_nodes - depvet_nodes)[:10],
            "extra_nodes": sorted(depvet_nodes - oracle_nodes)[:10],
            "missing_edges": sorted(oracle_edges - depvet_edges)[:10],
            "extra_edges": sorted(depvet_edges - oracle_edges)[:10],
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
    assert row_dir(rows[0]) != row_dir({**rows[0], "commit": "b" * 40})
    nodes, edges = cyclonedx_graph({
        "components": [
            {"name": "a", "version": "1.0.0", "bom-ref": "ref-a"},
            {"name": "b", "version": "2.0.0", "bom-ref": "ref-b"},
        ],
        "dependencies": [{"ref": "ref-a", "dependsOn": ["ref-b"]}],
    })
    assert nodes == {("a", "1.0.0"), ("b", "2.0.0")}
    assert edges == {(("a", "1.0.0"), ("b", "2.0.0"))}
    oracle_nodes, oracle_edges = oracle_graph(
        '{"name":"root","version":"1.0.0","dependencies":{"a":{"version":"1.0.0"}}}'
    )
    assert oracle_nodes == {("root", "1.0.0"), ("a", "1.0.0")}
    assert oracle_edges == {(("root", "1.0.0"), ("a", "1.0.0"))}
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
        return 0
    if args.command == "fetch":
        for row in load_manifest(args.manifest):
            print(fetch_row(row))
        return 0
    if args.command == "compare":
        rows = load_manifest(args.manifest)
        if len(rows) < 30:
            raise SystemExit(f"need 30+ pinned lockfiles, got {len(rows)}")
        results = [compare_row(pathlib.Path(args.binary), row, CORPUS) for row in rows]
        print(json.dumps(results, indent=2))
        return 1 if any(row["status"] != "ok" for row in results) else 0
    parser.error("choose fetch or compare")


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))

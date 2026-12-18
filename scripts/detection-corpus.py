#!/usr/bin/env python3
"""Pinned malicious/benign detection corpus for dep-vet.

The corpus is data only: this script never installs or executes a package.
`measure` runs the dep-vet binary with package specs and records exit codes.
"""

import argparse
import concurrent.futures
import hashlib
import json
import os
import pathlib
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parent.parent
CORPUS_DIR = ROOT / "scripts" / "detection-corpus"
ECOSYSTEMS = [
    "npm",
    "pypi",
    "crates",
    "go",
    "jsr",
    "rubygems",
    "nuget",
    "maven",
    "composer",
    "pub",
]
MALICIOUS_ECOSYSTEMS = [
    "npm",
    "PyPI",
    "crates.io",
    "Go",
    "RubyGems",
    "NuGet",
    "Maven",
    "Packagist",
]
CLI_SUBCOMMAND = {
    "npm": "npm",
    "pypi": "pypi",
    "crates": "crates",
    "go": "go",
    "jsr": "jsr",
    "rubygems": "gem",
    "nuget": "nuget",
    "maven": "maven",
    "composer": "composer",
    "pub": "pub",
}
OSV_TO_CORPUS = {
    "npm": "npm",
    "PyPI": "pypi",
    "crates.io": "crates",
    "Go": "go",
    "RubyGems": "rubygems",
    "NuGet": "nuget",
    "Maven": "maven",
    "Packagist": "composer",
}
MALICIOUS_PER_ECOSYSTEM = 50
UA = {"User-Agent": "dep-vet-corpus/1.0"}


def load_tsv(path, expected_header):
    rows = []
    header = None
    with open(path, encoding="utf-8") as handle:
        for number, line in enumerate(handle, 1):
            line = line.rstrip("\n")
            if not line or line.startswith("#"):
                continue
            fields = line.split("\t")
            if header is None:
                header = fields
                if header != expected_header:
                    raise SystemExit(
                        f"{path}:{number}: expected header {expected_header}, got {header}"
                    )
                continue
            if len(fields) != len(expected_header):
                raise SystemExit(f"{path}:{number}: expected {len(expected_header)} fields")
            rows.append(dict(zip(header, fields)))
    if header is None:
        raise SystemExit(f"{path}: missing header")
    return rows


def write_tsv(path, header, rows, preamble=()):
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        for line in preamble:
            handle.write(f"# {line}\n")
        handle.write("\t".join(header) + "\n")
        for row in rows:
            handle.write("\t".join(str(row[column]) for column in header) + "\n")


def sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def verify_benign(path):
    rows = load_tsv(path, ["ecosystem", "name", "rank", "source"])
    counts = {ecosystem: 0 for ecosystem in ECOSYSTEMS}
    seen = set()
    for row in rows:
        ecosystem = row["ecosystem"]
        name = row["name"].strip()
        if ecosystem not in counts:
            raise SystemExit(f"{path}: unknown ecosystem {ecosystem!r}")
        if not name or (ecosystem, name) in seen:
            raise SystemExit(f"{path}: empty or duplicate package name {name!r} in {ecosystem}")
        seen.add((ecosystem, name))
        counts[ecosystem] += 1
    short = {ecosystem: count for ecosystem, count in counts.items() if count != 500}
    if short:
        raise SystemExit(f"{path}: expected 500 names per ecosystem, got {short}")
    return rows, counts


def verify_malicious(path):
    rows = load_tsv(
        path,
        ["ecosystem", "name", "version", "advisory", "url"],
    )
    seen = set()
    counts = {ecosystem: 0 for ecosystem in ECOSYSTEMS}
    for row in rows:
        if row["ecosystem"] not in counts:
            raise SystemExit(f"{path}: unknown ecosystem {row['ecosystem']!r}")
        key = (row["ecosystem"], row["name"], row["version"], row["advisory"])
        if key in seen:
            raise SystemExit(f"{path}: duplicate entry {key}")
        seen.add(key)
        counts[row["ecosystem"]] += 1
    if len(rows) < 200:
        raise SystemExit(f"{path}: expected at least 200 malicious cases, got {len(rows)}")
    return rows, counts


def fetch_json(url):
    request = urllib.request.Request(url, headers=UA)
    with urllib.request.urlopen(request, timeout=60) as response:
        return json.load(response)


def existing_seed(ecosystem):
    names = []
    path = ROOT / "data" / f"popular-{ecosystem}.txt"
    if not path.exists():
        return names
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            names.append(line)
    return names


def ecosyste_ms_names(registry, sort, limit=500):
    names = []
    seen = set()
    page = 1
    while len(names) < limit:
        url = (
            "https://packages.ecosyste.ms/api/v1/registries/"
            f"{registry}/packages?sort={sort}&order=desc&per_page=100&page={page}"
        )
        batch = fetch_json(url)
        if not batch:
            break
        for package in batch:
            name = (package.get("name") or "").strip()
            if name and name not in seen:
                seen.add(name)
                names.append(name)
                if len(names) >= limit:
                    break
        page += 1
        if page > 20:
            break
    if len(names) < limit:
        raise SystemExit(
            f"{registry}: ranking returned only {len(names)} unique names for {limit}"
        )
    return names[:limit]


def jsr_names(limit=500):
    """Rank JSR packages by dependent count, then score, then name.

    JSR has no public download leaderboard. This snapshot is still pinned and
    deterministic; it is a popularity proxy, and the report records that.
    """
    first = fetch_json("https://jsr.io/api/packages?limit=100&page=1")
    total = int(first.get("total", 0))
    pages = max(1, (total + 99) // 100)
    packages = list(first.get("items", []))
    with concurrent.futures.ThreadPoolExecutor(max_workers=12) as pool:
        futures = [
            pool.submit(fetch_json, f"https://jsr.io/api/packages?limit=100&page={page}")
            for page in range(2, pages + 1)
        ]
        for future in concurrent.futures.as_completed(futures):
            packages.extend(future.result().get("items", []))
    ranked = sorted(
        packages,
        key=lambda item: (
            -(item.get("dependentCount") or 0),
            -(item.get("score") or 0),
            item.get("scope", ""),
            item.get("name", ""),
        ),
    )
    names = []
    seen = set()
    for item in ranked:
        scope = (item.get("scope") or "").strip()
        name = (item.get("name") or "").strip()
        if not scope or not name:
            continue
        full = f"@{scope}/{name}"
        if full not in seen:
            seen.add(full)
            names.append(full)
            if len(names) >= limit:
                break
    if len(names) < limit:
        raise SystemExit(f"jsr: API returned only {len(names)} packages")
    return names[:limit]


def refresh_benign(path):
    rows = []
    sources = {
        "npm": ("existing", None),
        "pypi": ("existing", None),
        "crates": ("existing", None),
        "nuget": ("existing", None),
        "go": ("ecosyste.ms:proxy.golang.org:dependent_repos_count", "dependent_repos_count"),
        "rubygems": ("ecosyste.ms:rubygems.org:downloads", "downloads"),
        "composer": ("ecosyste.ms:packagist.org:downloads", "downloads"),
        "pub": ("ecosyste.ms:pub.dev:downloads", "downloads"),
        "maven": ("ecosyste.ms:repo1.maven.org:dependent_repos_count", "dependent_repos_count"),
    }
    for ecosystem in ECOSYSTEMS:
        if ecosystem == "jsr":
            names = jsr_names()
            source = "jsr.io/api/packages ranked by dependentCount,score"
        else:
            source, sort = sources[ecosystem]
            if source == "existing":
                names = existing_seed(ecosystem)[:500]
                source = f"data/popular-{ecosystem}.txt"
                if len(names) < 500:
                    raise SystemExit(f"data/popular-{ecosystem}.txt has only {len(names)} names")
            else:
                registry = source.split(":")[1]
                names = ecosyste_ms_names(registry, sort)
        for rank, name in enumerate(names, 1):
            rows.append(
                {"ecosystem": ecosystem, "name": name, "rank": rank, "source": source}
            )
    write_tsv(
        path,
        ["ecosystem", "name", "rank", "source"],
        rows,
        preamble=(
            "Benign corpus: top 500 names per ecosystem, pinned in this repository.",
            "Refresh with: python3 scripts/detection-corpus.py refresh-benign",
        ),
    )
    return rows


def refresh_malicious(path, tar_path, commit, upstream_path):
    selected = {}
    seen = set()
    with tarfile.open(tar_path, "r:gz") as archive:
        for member in archive:
            if (
                not member.isfile()
                or "/osv/malicious/" not in member.name
                or not member.name.endswith(".json")
                or "/MAL-" not in member.name
            ):
                continue
            extracted = archive.extractfile(member)
            if extracted is None:
                continue
            try:
                document = json.load(extracted)
            except (ValueError, UnicodeDecodeError):
                continue
            advisory = document.get("id", "")
            for affected in document.get("affected", []) or []:
                package = affected.get("package") or {}
                osv_ecosystem = package.get("ecosystem")
                ecosystem = OSV_TO_CORPUS.get(osv_ecosystem)
                name = (package.get("name") or "").strip()
                if not ecosystem or not name or not advisory:
                    continue
                versions = [
                    str(version)
                    for version in (affected.get("versions") or [])
                    if str(version).strip()
                ]
                if not versions:
                    versions = [""]
                for version in versions:
                    key = (ecosystem, name, version, advisory)
                    if key in seen:
                        continue
                    bucket = selected.setdefault(ecosystem, [])
                    if len(bucket) >= MALICIOUS_PER_ECOSYSTEM:
                        continue
                    seen.add(key)
                    bucket.append(
                        {
                            "ecosystem": ecosystem,
                            "name": name,
                            "version": version,
                            "advisory": advisory,
                            "url": f"https://osv.dev/vulnerability/{advisory}",
                        }
                    )
    rows = []
    for ecosystem in ECOSYSTEMS:
        bucket = selected.get(ecosystem, [])
        bucket.sort(key=lambda row: (row["name"], row["version"], row["advisory"]))
        rows.extend(bucket)
    write_tsv(
        path,
        ["ecosystem", "name", "version", "advisory", "url"],
        rows,
        preamble=(
            f"Malicious corpus from ossf/malicious-packages at {commit}.",
            f"Refresh with: python3 scripts/detection-corpus.py refresh-malicious --tar {tar_path} --commit {commit}",
        ),
    )
    upstream_path.write_text(f"ossf/malicious-packages {commit}\n", encoding="utf-8")
    return rows


def package_arg(row):
    ecosystem = row["ecosystem"]
    name = row["name"]
    version = row.get("version", "")
    if ecosystem == "pypi":
        return f"{name}=={version}" if version else name
    return f"{name}@{version}" if version else name


def clean_env(cache_dir):
    env = {
        key: value
        for key, value in os.environ.items()
        if not key.startswith("DEPVET_")
    }
    env.update(
        {
            "DEPVET_CACHE_DIR": str(cache_dir),
            "DEPVET_NO_UPDATE_CHECK": "1",
            "DEPVET_NO_NPMRC": "1",
            "DEPVET_NO_PIP_CONFIG": "1",
        }
    )
    return env


def run_case(binary, row, cache_dir, timeout):
    ecosystem = row["ecosystem"]
    command = [
        str(binary),
        "--no-color",
        CLI_SUBCOMMAND[ecosystem],
        "--",
        package_arg(row),
    ]
    started = time.monotonic()
    try:
        result = subprocess.run(
            command,
            env=clean_env(cache_dir),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=timeout,
            check=False,
        )
        return {
            "ecosystem": ecosystem,
            "name": row["name"],
            "version": row.get("version", ""),
            "exit": result.returncode,
            "outcome": "exit",
            "seconds": round(time.monotonic() - started, 3),
        }
    except subprocess.TimeoutExpired:
        return {
            "ecosystem": ecosystem,
            "name": row["name"],
            "version": row.get("version", ""),
            "exit": None,
            "outcome": "timeout",
            "seconds": round(time.monotonic() - started, 3),
        }


def summarize(results, kind):
    by_ecosystem = {}
    for result in results:
        ecosystem = result["ecosystem"]
        entry = by_ecosystem.setdefault(
            ecosystem,
            {"total": 0, "flagged": 0, "could_not_check": 0, "timeouts": 0, "exits": {"0": 0, "1": 0, "2": 0, "3": 0}},
        )
        entry["total"] += 1
        if result["outcome"] == "timeout":
            entry["timeouts"] += 1
            continue
        code = result["exit"]
        entry["exits"][str(code)] = entry["exits"].get(str(code), 0) + 1
        if code in (1, 2):
            entry["flagged"] += 1
        elif code == 3:
            entry["could_not_check"] += 1
    overall = {
        "total": len(results),
        "flagged": sum(entry["flagged"] for entry in by_ecosystem.values()),
        "could_not_check": sum(
            entry["could_not_check"] for entry in by_ecosystem.values()
        ),
        "timeouts": sum(entry["timeouts"] for entry in by_ecosystem.values()),
    }
    overall["rate"] = (
        round(overall["flagged"] / overall["total"], 4) if overall["total"] else 0.0
    )
    return {
        "kind": kind,
        "metric": "caught" if kind == "malicious" else "false_alarm",
        "overall": overall,
        "by_ecosystem": dict(sorted(by_ecosystem.items())),
        "cases": results,
    }


def measure(args):
    benign, _ = verify_benign(args.benign)
    malicious, _ = verify_malicious(args.malicious)
    cases = []
    for row in malicious:
        cases.append(("malicious", row))
    for row in benign:
        cases.append(("benign", row))
    cache_dir = pathlib.Path(args.cache_dir)
    cache_dir.mkdir(parents=True, exist_ok=True)
    results = {"malicious": [], "benign": []}
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.jobs) as pool:
        futures = {
            pool.submit(run_case, args.binary, row, cache_dir, args.timeout): kind
            for kind, row in cases
        }
        done = 0
        for future in concurrent.futures.as_completed(futures):
            kind = futures[future]
            results[kind].append(future.result())
            done += 1
            if args.progress and done % 100 == 0:
                print(f"measured {done}/{len(cases)}", file=sys.stderr)
    report = {
        "generated_at": int(time.time()),
        "binary": str(args.binary),
        "malicious": summarize(results["malicious"], "malicious"),
        "benign": summarize(results["benign"], "benign"),
    }
    out = pathlib.Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(
        f"malicious recall: {report['malicious']['overall']['flagged']}/"
        f"{report['malicious']['overall']['total']} = {report['malicious']['overall']['rate']}"
    )
    print(
        f"benign false-alarm rate: {report['benign']['overall']['flagged']}/"
        f"{report['benign']['overall']['total']} = {report['benign']['overall']['rate']}"
    )
    for ecosystem in sorted(
        set(report["malicious"]["by_ecosystem"]) | set(report["benign"]["by_ecosystem"])
    ):
        m = report["malicious"]["by_ecosystem"].get(ecosystem, {}).get("total", 0)
        caught = report["malicious"]["by_ecosystem"].get(ecosystem, {}).get("flagged", 0)
        b = report["benign"]["by_ecosystem"].get(ecosystem, {}).get("total", 0)
        flagged = report["benign"]["by_ecosystem"].get(ecosystem, {}).get("flagged", 0)
        print(f"  {ecosystem:<10} malicious {caught}/{m}  benign {flagged}/{b}")


def self_test():
    assert package_arg({"ecosystem": "pypi", "name": "x", "version": "1.0"}) == "x==1.0"
    assert package_arg({"ecosystem": "npm", "name": "@a/b", "version": ""}) == "@a/b"
    poison = [
        {
            "ecosystem": "npm",
            "exit": 0,
            "outcome": "exit",
        },
        {
            "ecosystem": "npm",
            "exit": 2,
            "outcome": "exit",
        },
        {
            "ecosystem": "pypi",
            "exit": 3,
            "outcome": "exit",
        },
        {
            "ecosystem": "pypi",
            "exit": None,
            "outcome": "timeout",
        },
    ]
    summary = summarize(poison, "malicious")
    assert summary["overall"]["flagged"] == 1, summary
    assert summary["overall"]["could_not_check"] == 1, summary
    assert summary["overall"]["timeouts"] == 1
    assert summary["by_ecosystem"]["npm"]["flagged"] == 1
    assert summary["by_ecosystem"]["pypi"]["flagged"] == 0
    assert summary["by_ecosystem"]["pypi"]["could_not_check"] == 1
    print("self-test ok")


def main(argv):
    parser = argparse.ArgumentParser()
    parser.add_argument("--self-test", action="store_true")
    sub = parser.add_subparsers(dest="command")
    sub.add_parser("verify-benign").add_argument("--path", default=str(CORPUS_DIR / "benign.tsv"))
    sub.add_parser("verify-malicious").add_argument(
        "--path", default=str(CORPUS_DIR / "malicious.tsv")
    )
    refresh_b = sub.add_parser("refresh-benign")
    refresh_b.add_argument("--path", default=str(CORPUS_DIR / "benign.tsv"))
    refresh_m = sub.add_parser("refresh-malicious")
    refresh_m.add_argument("--path", default=str(CORPUS_DIR / "malicious.tsv"))
    refresh_m.add_argument("--tar", required=True)
    refresh_m.add_argument("--commit", required=True)
    measure_parser = sub.add_parser("measure")
    measure_parser.add_argument("--binary", required=True)
    measure_parser.add_argument("--benign", default=str(CORPUS_DIR / "benign.tsv"))
    measure_parser.add_argument("--malicious", default=str(CORPUS_DIR / "malicious.tsv"))
    measure_parser.add_argument("--out", required=True)
    measure_parser.add_argument("--cache-dir", required=True)
    measure_parser.add_argument("--jobs", type=int, default=8)
    measure_parser.add_argument("--timeout", type=float, default=45)
    measure_parser.add_argument("--progress", action="store_true")
    args = parser.parse_args(argv)
    if args.self_test:
        self_test()
        return
    if args.command == "verify-benign":
        _, counts = verify_benign(args.path)
        print(f"benign ok: {sum(counts.values())} names across {len(counts)} ecosystems")
    elif args.command == "verify-malicious":
        _, counts = verify_malicious(args.path)
        print(f"malicious ok: {sum(counts.values())} cases: {counts}")
    elif args.command == "refresh-benign":
        rows = refresh_benign(pathlib.Path(args.path))
        print(f"wrote {len(rows)} benign rows to {args.path}")
    elif args.command == "refresh-malicious":
        rows = refresh_malicious(
            pathlib.Path(args.path),
            args.tar,
            args.commit,
            CORPUS_DIR / "UPSTREAM",
        )
        print(f"wrote {len(rows)} malicious rows to {args.path}")
    elif args.command == "measure":
        measure(args)
    else:
        parser.error("choose a command")


if __name__ == "__main__":
    main(sys.argv[1:])

#!/usr/bin/env python3
"""Fetch a ranking slice and run the typosquat seed-size experiment (npm)."""

import argparse
import concurrent.futures
import pathlib
import subprocess
import sys
import json
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parent.parent
UA = {"User-Agent": "dep-vet-seed-eval/1.0"}


def fetch_names(registry, limit):
    names, seen = [], set()
    pages = (limit + 99) // 100

    def page(number):
        url = (
            "https://packages.ecosyste.ms/api/v1/registries/"
            f"{registry}/packages?sort=downloads&order=desc&per_page=100&page={number}"
        )
        request = urllib.request.Request(url, headers=UA)
        last_error = None
        for attempt in range(3):
            try:
                with urllib.request.urlopen(request, timeout=30) as response:
                    return json.load(response)
            except Exception as error:
                last_error = error
                if attempt < 2:
                    import time
                    time.sleep(1 + attempt)
        raise RuntimeError(f"ranking page {number} failed: {last_error}")

    with concurrent.futures.ThreadPoolExecutor(max_workers=12) as pool:
        for batch in pool.map(page, range(1, pages + 1)):
            for package in batch:
                name = (package.get("name") or "").strip()
                if name and name not in seen:
                    seen.add(name)
                    names.append(name)
    return names[:limit]


def self_test():
    assert (700 + 99) // 100 == 7
    assert (20000 + 99) // 100 == 200
    print("self-test ok")


def main(argv):
    parser = argparse.ArgumentParser()
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--registry", default="npmjs.org")
    parser.add_argument("--limit", type=int, default=20000)
    parser.add_argument("--ranks", default="700,5000,20000")
    parser.add_argument("--out", default=str(ROOT / "target" / "phase4"))
    args = parser.parse_args(argv)
    if args.self_test:
        self_test()
        return
    out = pathlib.Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    try:
        names = fetch_names(args.registry, args.limit)
    except RuntimeError as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    (out / f"ranking-{args.limit}.txt").write_text("\n".join(names) + "\n")
    for rank in [int(value) for value in args.ranks.split(",")]:
        seed = out / f"seed-{rank}.txt"
        seed.write_text("\n".join(names[:rank]) + "\n")
        result = subprocess.run(
            [
                str(ROOT / "target" / "release" / "examples" / "seed_eval"),
                "npm",
                str(seed),
                str(ROOT / "scripts" / "detection-corpus" / "malicious.tsv"),
                str(ROOT / "scripts" / "detection-corpus" / "benign.tsv"),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        print(f"rank={rank} fetched={len(names)} {result.stdout.strip()} {result.stderr.strip()}")
        if result.returncode != 0:
            return result.returncode


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))

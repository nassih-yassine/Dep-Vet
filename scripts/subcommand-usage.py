#!/usr/bin/env python3
"""Count documented and tested top-level dep-vet subcommands (offline)."""

import argparse
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
CLI = ROOT / "src" / "cli.rs"
DOC_FILES = ["README.md", "CHANGELOG.md", "SECURITY.md", "llms.txt"]


def kebab(name):
    return re.sub(r"(?<!^)(?=[A-Z])", "-", name).lower()


def subcommands():
    text = CLI.read_text(encoding="utf-8")
    block = text.split("pub enum Command", 1)[1]
    block = block.split("\n}\n", 1)[0]
    names = []
    for line in block.splitlines():
        match = re.match(r"    ([A-Z][A-Za-z0-9_]*)\s*[\{,(]", line)
        if match:
            names.append(match.group(1))
    return names


def count_text(text, token):
    pattern = rf"(?<![A-Za-z0-9_-]){re.escape(token)}(?![A-Za-z0-9_-])"
    return len(re.findall(pattern, text))


def count_in(path, token):
    if not path.is_file():
        return 0
    return count_text(path.read_text(encoding="utf-8", errors="replace"), token)


def collect():
    rows = []
    for enum in subcommands():
        name = kebab(enum)
        docs = sum(count_in(ROOT / file, name) for file in DOC_FILES)
        tests = sum(
            count_text(path.read_text(encoding="utf-8", errors="replace"), name)
            for path in (ROOT / "tests").glob("*.rs")
        )
        workflows = count_in(ROOT / ".github" / "workflows" / "dep-vet.yml", name)
        action = count_in(ROOT / "action.yml", name)
        rows.append((name, docs, tests, workflows, action))
    return rows


def self_test():
    assert kebab("McpConfig") == "mcp-config"
    assert kebab("Workflows") == "workflows"
    rows = collect()
    assert len(rows) >= 30, len(rows)
    assert any(row[0] == "audit" for row in rows)
    assert count_text("cargo category go", "go") == 1
    assert count_text("cargo category go", "cargo") == 1
    assert count_text("`mcp-config` mcp-config", "mcp-config") == 2
    print("self-test ok")


def main(argv):
    parser = argparse.ArgumentParser()
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args(argv)
    if args.self_test:
        self_test()
        return
    print("subcommand\tdocs\ttests\taction_workflow\taction")
    for row in collect():
        print("\t".join(str(value) for value in row))


if __name__ == "__main__":
    main(sys.argv[1:])

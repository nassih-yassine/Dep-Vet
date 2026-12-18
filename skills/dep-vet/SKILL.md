---
name: dep-vet
description: "Vet a package before adding, updating, or installing a dependency. Use before npm, pnpm, yarn, pip, uv, cargo, go, gem, composer, nuget, maven, pub, or jsr installs; when reviewing a lockfile change; or when a package name looks like a typosquat. Runs read-only checks, returns evidence URLs, and uses exit code 3 when the check could not run."
license: MIT
compatibility: "Requires network access to package registries; uses the dep-vet binary or npx."
allowed-tools: "Bash(dep-vet:*) Bash(npx:*)"
metadata:
  author: nassih-yassine
  version: "1.10.0"
---

# Dep-Vet

Use Dep-Vet before adding or installing a dependency, before merging a lockfile
change, or when a package name looks suspicious. It is a pre-install check, not
a sandbox: it never installs or executes the package under review.

## When to use

- Before running `npm install`, `pnpm add`, `yarn add`, `pip install`,
  `uv add`, `cargo add`, `go get`, `gem install`, `composer require`,
  `nuget add`, Maven/Gradle dependency updates, `dart pub add`, or
  `jsr add`.
- When a pull request changes a lockfile and you need the new packages vetted.
- When a dependency name resembles a popular package, has an unexpected
  publisher, or ships install scripts.
- When asked to check whether a package is safe before trusting it.

## Step 1 — identify the exact package

Use the ecosystem name and exact version the user named. If the user gave a
range, ask for the exact version, or resolve the lockfile with `dep-vet lock`
or `dep-vet audit`. Never invent a version.

Ecosystems: `npm`, `pypi`, `crates`, `go`, `jsr`, `gem`, `nuget`, `maven`,
`composer`, `pub`.

## Step 2 — run

Single package:

```sh
dep-vet <ecosystem> <name>@<version>
# fallback when dep-vet is not installed:
npx -y @nassihyas/dep-vet@1.10.0 <ecosystem> <name>@<version>
```

Before running a package-manager command:

```sh
dep-vet guard --check -- <install command>
# e.g. dep-vet guard --check -- npm i left-pad@1.3.0
```

For a lockfile change:

```sh
dep-vet lock <lockfile> --base <ref>
```

For a whole tree:

```sh
dep-vet audit <lockfile>
```

MCP clients can call `vet_package`, `vet_command`, `vet_fix`,
`vet_lockfile_change`, `vet_lockfile`, `vet_manifest`, `scan_workflows`, and
`scan_mcp_config` instead of shelling out.

## Step 3 — interpret the exit code

- `0` — clean: no findings at the current threshold. Proceed.
- `1` — warnings: summarize the warnings and ask before proceeding.
- `2` — high risk: stop. Do not install. Quote the finding title and its
  evidence URL, then offer the fix (`dep-vet fix` or MCP `vet_fix`).
- `3` — could not check: never call it clean. Retry once if the failure looks
  transient; if it still fails, say the check could not run. Do not install
  while a required check is incomplete unless the user explicitly accepts it.

A missing signal is reported as `not checked`, never as clean. In strict
offline mode, cache misses, missing or over-age advisories, and an unrun public
dependency-confusion probe are incomplete (exit `3`).

## Step 4 — report

Keep the report short: the package and version, the verdict, the finding with
its evidence URL, and the recommended fix command. Do not paste raw JSON unless
the user asks for it. If a fix command is suggested, mention that `fix --apply`
is opt-in and is refused in offline mode.

## Step 5 — edge cases

- Private registries: the user must configure routes in `.depvet.toml` or
  `~/.config/dep-vet/registries.toml`; never ask for a token in chat or put one
  in a command.
- Offline: `--offline` (or `DEPVET_OFFLINE=1`) serves only cached data and
  never accesses the network; missing evidence exits `3`.
- Unsupported ecosystem or unresolved range: report that it could not be
  checked; do not guess.
- Transitive dependencies: `guard` checks only the packages named in the
  command; a whole-tree audit needs a lockfile and `audit`/`lock`.
- Huge lockfiles: prefer `dep-vet lock` for the changed packages; a complete
  audit can take time and may be bounded by network limits.

## Limits

Dep-Vet checks registry metadata, advisories, provenance, install scripts,
archive contents, workflows, and MCP configs. It does not prove a package is
safe, does not execute packages during `audit`/`lock`/`guard`/`inspect`/`diff`,
and does not replace OS sandboxing. Only `fix --apply` runs the package manager.

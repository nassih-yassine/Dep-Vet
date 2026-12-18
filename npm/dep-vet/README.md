# dep-vet

Vet a dependency for **supply-chain risk before it enters your lockfile**.
Ten ecosystems, one binary, no account, no code execution.

Not Mozilla's `cargo-vet` or the npm `vetdeps` package:
[how the tools differ](https://github.com/nassih-yassine/Dep-Vet/blob/main/COMPARISON.md).

```sh
npx @nassihyas/dep-vet npm crossenv
```

```
npm/crossenv@0.0.2-security

  verdict      HIGH (exit 2)
  first seen   2017-07-19
  published    2017-08-02
  maintainers  npm

  1 finding

  [HIGH]  name is close to a popular package
        'crossenv' is 1 edit(s) away from the popular package 'cross-env'
        -> https://www.npmjs.com/package/crossenv/v/0.0.2-security
```

## What it checks

- Advisories (OSV) with fixes, plus EPSS scores and CISA KEV "exploited in the wild" warnings, and typosquat names
- OpenSSF Scorecard for the source repository, with weak checks called out
- License and install-policy thresholds configured in `.depvet.toml`
- Install scripts, publisher changes, deprecation, freshness, recent release history
- Provenance: whether an attestation exists, verified offline for npm
- Invisible characters and text aimed at an AI reader, in code and readmes
- Lockfile diffs, dependency trees, archive inspection, release diffs, GitHub Actions workflow scan
- MCP server config scan: launchers, unpinned packages, plaintext secrets, unsafe URLs

Ecosystems: npm, PyPI, crates.io, Go, JSR, RubyGems, NuGet, Maven/AndroidX,
Composer, and Pub (Dart/Flutter).

## Common commands

```sh
dep-vet npm express@5.3.0            # one package
dep-vet audit package-lock.json      # the whole tree
dep-vet lock package-lock.json       # only what changed
dep-vet tree package-lock.json       # resolved graph
dep-vet inspect npm lodash@4.17.21   # download, verify, scan the archive
dep-vet diff npm lodash@4.17.20 lodash@4.17.21
dep-vet mcp                          # MCP server for AI agents
```

Exit codes: `0` clean, `1` warnings, `2` high risk, `3` the check could not run.

## MCP server

`dep-vet mcp` speaks stdio JSON-RPC with eight tools: `vet_package`,
`vet_command`, `vet_fix`, `vet_lockfile_change`, `vet_lockfile`, `vet_manifest`,
`scan_workflows`, and `scan_mcp_config`. It also serves the prompts
`vet-package-before-install` and `vet-install-command`, plus the resources
`dep-vet://docs/exit-codes` and `dep-vet://docs/limits`. Listed in the official
MCP Registry as `io.github.nassih-yassine/dep-vet`.

```sh
dep-vet mcp --print-config   # .mcp.json snippet and claude mcp add line
```

## Install

This package bundles the binary for Linux (x64, arm64), macOS (x64, arm64), and
Windows x64, and picks the right one at runtime. It has no install script and
downloads nothing during install.

```sh
npx @nassihyas/dep-vet --version
npm install --global @nassihyas/dep-vet
```

Other channels: `cargo install dep-vet`, `brew install nassih-yassine/tap/dep-vet`,
`docker run --rm -v "$PWD:/work" -w /work ghcr.io/nassih-yassine/dep-vet:v1.10.0`,
and prebuilt archives on the releases page.

## Verify what you downloaded

```sh
dep-vet inspect npm @nassihyas/dep-vet@1.10.0
```

GitHub release archives carry a `.sha256` sidecar and a SLSA attestation
(`gh attestation verify`); the Docker image is signed with cosign. `SECURITY.md`
in the repository lists what each channel proves.

## Links

- Source, issues, and full documentation: https://github.com/nassih-yassine/Dep-Vet
- Changelog: https://github.com/nassih-yassine/Dep-Vet/blob/main/CHANGELOG.md
- Security policy: https://github.com/nassih-yassine/Dep-Vet/blob/main/SECURITY.md

MIT licensed. It never executes package code during `audit`, `lock`, `guard`,
`inspect`, or `diff`.

<div align="center">

<img alt="Dep-Vet — know what you are trusting before you install it" src="assets/banner.png" width="760">

<h1>Dep-Vet</h1>

**Check a dependency before it enters your lockfile.**

Dep-Vet is a local CLI that checks the package about to be trusted — typosquats, install scripts, advisories, suspicious publishers — with every finding linked to its evidence and exit codes CI can gate on. No account, no API key, no telemetry, no score out of 100.

<p>
<a href="https://github.com/nassih-yassine/Dep-Vet/actions/workflows/ci.yml"><img alt="ci" src="https://github.com/nassih-yassine/Dep-Vet/actions/workflows/ci.yml/badge.svg"></a>
<a href="LICENSE"><img alt="license MIT" src=".github/badges/license.svg"></a>
<a href="https://registry.modelcontextprotocol.io/v0.1/servers?search=dep-vet"><img alt="MCP Registry" src=".github/badges/mcp-registry.svg"></a>
</p>

</div>

[Install](#install) • [Quick start](#quick-start) • [Commands at a glance](#commands-at-a-glance) • [Exit codes](#exit-codes-are-part-of-the-interface) • [CI/CD integration](#cicd-integration-github-actions) • [Agents and MCP](#agents-and-mcp) • [Security](SECURITY.md)

**Pick your path:**

| I want to | Start with |
|---|---|
| Try it without installing | `npx @nassihyas/dep-vet@1.10.0 npm express@5.3.0` |
| Install it | [one-line installer, npm, Cargo, Docker](#install) |
| Use it from an agent | `dep-vet mcp` · [client setup](#agents-and-mcp) |
| Add it to CI | [reusable workflow](#cicd-integration-github-actions) |
| Audit a whole lockfile | `dep-vet audit package-lock.json` |

One Rust binary. No account, no API key, no telemetry, no score out of 100. The
checks never install or execute the package under review; only `fix --apply`
runs your package manager, and it prints each command before running it.

<p align="center">
  <img alt="Dep-Vet flagging the crossenv typosquat, then verifying an archive" src="assets/demo.gif" width="760">
</p>

`crossenv` flagged as a typosquat before install (exit 2); `express@5.3.0` clean (exit 0).

- Never installs or executes the package under review.
- A missing signal is listed as `not checked`, never treated as clean.
- Exit 3 means the check could not run — never folded into 0/1/2.

Dep-Vet is not Mozilla's `cargo-vet` or the npm `vetdeps` package.
[See how the tools differ →](COMPARISON.md)

## Install

User-local, no admin rights, no Rust toolchain needed. Examples assume dep-vet 1.10.0.

macOS/Linux (pinned to `v1.10.0`):

```sh
curl --proto '=https' --tlsv1.2 -LsSf https://github.com/nassih-yassine/Dep-Vet/releases/download/v1.10.0/dep-vet-installer.sh | sh
```

Windows (PowerShell, pinned to `v1.10.0`):

```powershell
powershell -ExecutionPolicy Bypass -c "irm https://github.com/nassih-yassine/Dep-Vet/releases/download/v1.10.0/dep-vet-installer.ps1 | iex"
```

Verify the install:

```sh
dep-vet --version
```

```text
dep-vet 1.10.0
```

For a downloaded release archive, verify its `.sha256` checksum and SLSA
attestation before extracting (`gh attestation verify ... --source-ref
refs/tags/v1.10.0`); the exact commands are in
[SECURITY.md](SECURITY.md#verifying-what-you-download).

No install at all — needs Node only:

```sh
npx @nassihyas/dep-vet@1.10.0 npm express@5.3.0
```

The HTTP response body cap is 64 MB; a larger packument is a tool error (exit 3), not a truncated parse.

<details>
<summary>All install options</summary>

**npm**

```sh
npm install --global @nassihyas/dep-vet@1.10.0
```

**Cargo**

```sh
cargo install dep-vet --version 1.10.0 --locked
```

**Homebrew**

```sh
brew tap nassih-yassine/tap
brew trust nassih-yassine/tap
brew install dep-vet
```

**Windows — Scoop**

```powershell
scoop bucket add nassih-yassine https://github.com/nassih-yassine/scoop-bucket
scoop install nassih-yassine/dep-vet
```

**Docker**

```sh
docker run --rm -v "$PWD:/work" -w /work ghcr.io/nassih-yassine/dep-vet@sha256:531f1c0e91a372d009f8d6b57212d55617a550ec9b5b7a5e2397fce91c2362e7 audit package-lock.json
```

<details>
<summary>Moving latest tags (not immutable)</summary>

These tags move with new releases; pin the digest above when reproducibility matters.

```sh
docker run --rm -v "$PWD:/work" -w /work ghcr.io/nassih-yassine/dep-vet:latest audit package-lock.json
```

</details>

The image is built from source at the release tag with the `dist` profile and
signed with cosign/buildx provenance; release archives keep their separate SLSA
attestations. When `DOCKERHUB_USERNAME`/`DOCKERHUB_TOKEN` are configured, the
workflow also mirrors the image to `docker.io/nassihyas/dep-vet`.

**Prebuilt archives and packages:** Linux/macOS shell installer, Windows
PowerShell installer, `.deb`, `.rpm`, `.apk`, and pacman packages on the
[releases page](https://github.com/nassih-yassine/Dep-Vet/releases). AUR:
`packaging/aur/PKGBUILD` builds `dep-vet-bin` from the same static binaries.

**Completions and man page.** The binary can print both, so packaged installs do
not need a second artifact:

```sh
dep-vet completions bash > ~/.local/share/bash-completion/completions/dep-vet
dep-vet completions zsh  > ~/.zfunc/_dep-vet
dep-vet completions fish > ~/.config/fish/completions/dep-vet.fish
dep-vet man            # readable on a terminal
dep-vet man | man -l - # roff through the real paginator
dep-vet man --roff     # force the roff source
```

**Build requirements.** Rust 1.91 or newer (the `rust-version` in
`Cargo.toml`), edition 2024, and a working C toolchain (`cc`/`gcc`/`clang` on
Unix, MSVC Build Tools on Windows): `libsqlite3-sys` builds its bundled SQLite
with `cc` and `ring` builds its assembly. TLS is `rustls`, so OpenSSL is never
linked. Builds are tested and released for:

| Target | Released | Notes |
|---|---|---|
| `x86_64-unknown-linux-musl` | yes | static; used by the Docker image and Linux packages |
| `aarch64-unknown-linux-musl` | yes | static |
| `x86_64-unknown-linux-gnu` | yes | dynamic glibc |
| `aarch64-unknown-linux-gnu` | yes | dynamic glibc |
| `x86_64-apple-darwin` | yes | macOS 11+ |
| `aarch64-apple-darwin` | yes | Apple Silicon |
| `x86_64-pc-windows-msvc` | yes | Windows 10+ |
| other targets | no | `cargo install dep-vet` builds from source |

</details>

<a id="example-output"></a>

## Quick start

Check one package before you add it:

```sh
dep-vet npm express@5.3.0
```

```console
express@5.3.0 · npm
INFO (exit 0) · no findings
────────────────────────────────────────────────────────────────────

  first seen   2010-12-29
  maintainers  wesleytodd, jonchurch, ctcpip, ulisesgascon, sheplu
  repository   https://github.com/expressjs/express.git
  license      MIT

  no findings: nothing in the registry metadata stands out
```

And one you should not add:

```sh
dep-vet npm crossenv
```

```console
crossenv@0.0.2-security · npm
HIGH (exit 2) · 2 findings: 2 high
────────────────────────────────────────────────────────────────────

  first seen   2017-07-19
  published    2017-08-02
  maintainers  npm
  not checked  license

  2 findings

  [HIGH]  name is close to a popular package
        'crossenv' is 1 edit(s) away from the popular package 'cross-env'
        -> https://www.npmjs.com/package/crossenv/v/0.0.2-security

  [HIGH]  GHSA-c2m4-w5hm-vqjw affects this version
        crossenv is malware

  what to do
    use cross-env instead
      npm uninstall crossenv && npm install cross-env
```

Exit code is the verdict: 0 = no findings at WARN or above from the signals that ran · 1 = warnings, review before adding · 2 = high risk · 3 = the check could not run or finish. 3 is never folded into the others, so "scanner broke" is distinguishable from "package is risky."

Audit what a change adds, or the whole tree:

```sh
dep-vet lock package-lock.json --base origin/main   # PRs: only new packages
dep-vet audit package-lock.json                     # whole installed tree
```

## Next: on every pull request

```yaml
name: dependency review
on: pull_request
permissions:
  contents: read
  pull-requests: write
jobs:
  dep-vet:
    uses: nassih-yassine/Dep-Vet/.github/workflows/dep-vet.yml@v1.10.0
    with:
      lockfile: package-lock.json
      ref: v1.10.0
```

One sticky comment per PR; fails on exit 2/3, warnings pass with findings visible. Details: [CI/CD Integration](#cicd-integration-github-actions).

## Why vet a dependency before installing it?

`npm install` can run a `postinstall` hook before any audit runs, and resolves a tree nobody reads. A Python sdist runs a
build backend. A package can change hands between two releases.

Post-install tools answer a different question after the decision is made:

- `npm audit` tells you that a version already in your lockfile has a known
  advisory. It does not care that the package's `postinstall` already ran.
- Dependabot and Renovate track updates to dependencies you already trust.
- OSV-Scanner reads lockfiles, which exist only after the install.

Dep-Vet checks the package you are about to trust: what it runs at install time,
who published this version and before, whether the name is one edit away from
one you meant, which advisories apply to this exact version, whether it is
exploited in the wild, what the source repository looks like, and what text the
package ships. Every finding links to the evidence that produced it.

`axios@1.14.1` is the shape of the gap: one added dependency whose only job was
a `postinstall` hook — transitive, invisible in `package.json`, and already
running by the time an audit exists.

## What it checks

| Question | Signal |
|---|---|
| Is this version known-bad? | OSV advisories for the exact version, EPSS probability, CISA KEV listing |
| Is the name a trap? | typosquat distance to popular names and to your own lockfile |
| Will install run code? | npm `preinstall`/`install`/`postinstall` hooks, PyPI sdist-only releases |
| Who published it? | publisher vs maintainer list, publisher history, Sigstore provenance |
| What ships inside? | network and credential access, `eval` payloads, shell pipes, binaries, prompt-injection text |

Ten ecosystems, four exit codes, one static binary. Per-ecosystem gaps are below
in [Supported ecosystems](#supported-ecosystems); the full rule list is
[What gets checked](#what-gets-checked).

---

## Trust, scope, and limits

- **Exit 0 is not "safe".** It means no findings at WARN or above from the
  signals that actually ran, for this exact version. Signals that could not
  run are listed under `not checked`, never treated as a pass; a check that
  could not finish exits 3.
- **Every finding cites its evidence** — an OSV record, registry field,
  EPSS/KEV entry, Scorecard check, or workflow line. No LLM belongs in a
  verdict, and there is no score out of 100 hiding the evidence.
- **dep-vet never installs or executes the package under review** during
  `audit`, `lock`, `guard`, `inspect`, or `diff`. The one exception is
  `fix --apply`, which runs your package manager and prints each command first.
- **Accepted risk stays visible.** A `.depvet.toml` `[[allow]]` entry with a
  reason downgrades a finding; it remains in the report as `[ALLOWED]`.
- **Outbound requests are enumerated in [SECURITY.md](SECURITY.md#outbound-url-policy),**
  which is canonical for hosts, TLS, and token handling.

## Commands at a glance

| Command | Does | Try |
|---|---|---|
| `npm` · `pypi` · `crates` · `go` · `jsr` · `gem` · `nuget` · `maven` · `composer` · `pub` | Vet one package before adding it | `dep-vet npm express@5.3.0` |
| `audit` | Audit every package installed by a lockfile, declared in `package.json`, or under a workspace directory | `dep-vet audit package-lock.json` · `dep-vet audit package.json` · `dep-vet audit .` |
| `lock` | Audit every dependency a lockfile change adds | `dep-vet lock package-lock.json --base origin/main` |
| `watch` | Re-audit a lockfile every time it changes on disk | `dep-vet watch package-lock.json` |
| `inspect` | Inspect a release archive without installing it | `dep-vet inspect npm lodash@4.17.20` |
| `diff` | Compare two releases of the same package by archive contents | `dep-vet diff npm lodash@4.17.20 lodash@4.17.21` |
| `fix` | Print the update each finding needs, and optionally run it | `dep-vet fix package-lock.json --apply` |
| `plan` | Resolve a dependency tree without installing it | `dep-vet plan npm express@5` |
| `tree` | Show the dependency graph a lockfile already resolved | `dep-vet tree package-lock.json` |
| `guard` | Vet the packages an install command would fetch | `dep-vet guard --check -- npm i express` |
| `hook` | AI agent and git hooks (Claude, Cursor, Codex, OpenCode) | `dep-vet hook install cursor --write` |
| `workflows` | Scan GitHub Actions workflows for supply-chain risks | `dep-vet workflows .github/workflows` |
| `mcp-config` | Scan MCP server configs without starting the servers | `dep-vet mcp-config --user` |
| `instructions` | Scan agent instruction files for hidden or injected text | `dep-vet instructions AGENTS.md` |
| `outdated` | List lockfile packages behind their latest release | `dep-vet outdated package-lock.json --check` |
| `sbom` | Write a CycloneDX or SPDX inventory from a lockfile | `dep-vet sbom package-lock.json --format cyclonedx` |
| `cache` | Inspect, export, import, or clear the on-disk HTTP cache | `dep-vet cache info` · `dep-vet cache export cache.bundle.gz` |
| `init` | Adopt dep-vet here: config, CI caller, agent instructions, and optional package-manager cooldown configs | `dep-vet init` · `dep-vet init --cooldown-days 7` |
| `update` | Report the latest release and how to update this install | `dep-vet update` |
| `completions` | Print a shell completion script to stdout | `dep-vet completions bash` |
| `man` | Print the manual: readable text on a terminal, roff when piped | `dep-vet man` |
| `mcp` | Serve the Model Context Protocol over stdio | `dep-vet mcp` |

An audit prints a table, then the detail for anything above INFO; `--verbose`
shows every package:

```console
$ dep-vet audit package-lock.json
package-lock.json (every installed package)

  2 packages audited: 2 high

  PACKAGE                  VERDICT  FINDINGS  FIX
  crossenv@0.0.2-security  HIGH     2         → cross-env
  lodash@4.17.15           HIGH     5         4.18.0
```

## Exit codes are part of the interface

| Code | Meaning |
|---|---|
| `0` | no findings at WARN or above from the signals that ran, or informational findings only |
| `1` | warnings: review before adding |
| `2` | high risk: a HIGH finding such as malware-shaped install behavior or a near-identical name |
| `3` | the check could not run or could not finish (bad input, a registry request that failed, unreadable response, a lockfile package that could not be fetched) |

If only the advisory service is unreachable, the report lists
`advisories (source unavailable)` under `not checked` (the reason also lands in
the JSON `notes`) and the default `--fail-on warn` exits `1`; `--fail-on high`
lets that outage pass instead. `not checked` never reads as clean, and a
report whose packages could not be checked says `INCOMPLETE` on its verdict
line rather than `INFO`. `3` exists so CI can tell "this package is risky" from
"the scanner broke or was called wrong". clap's own usage-error exit is `2`, which would read as "high
risk", so parse failures are remapped to `3`; `--help` and `--version` still
exit `0`.

`--fail-on` moves the threshold that fails the run. The default, `warn`, is the
table above. `--fail-on high` reports warnings but exits `0` unless a HIGH
finding exists; `--fail-on info` fails on any finding, including an
informational one (that exits `1`, never `2`). JSON and SARIF carry the same
effective exit status under their own field names (`exit_code` and `exitCode`),
so a script reading either cannot disagree with the process. The flag applies to `audit`, `lock`, and the single-package checks (`npm`,
`pypi`, `crates`, `go`, `jsr`, `gem`, `nuget`, `maven`, `composer`, `pub`). Commands
that own their exit code (`guard`, `hook`, `update`, `plan`, `tree`, `sbom`,
`watch`, `inspect`, `diff`, `workflows`, `mcp-config`, `instructions`, `outdated`,
`mcp`, `fix`, `cache`, `completions`, `man`) refuse it with exit `3` rather than
ignoring it, including an explicit `--fail-on warn`; `guard` in particular keeps
the hook contract. `outdated --check` exits `1` when something is behind and `3`
when a package cannot be checked. `3` is never folded into `0`, `1`, or `2`.

A reproducible run on a real project, with captured output and why one audit
honestly exits `3`, lives in
[`examples/nodegoat`](examples/nodegoat).

## Four moments, four tools

### Before adding one package

```sh
dep-vet npm express@5.3.0            # pypi, crates, go, jsr, gem, nuget, maven, composer, pub
dep-vet npm crossenv --json
```

Reads registry metadata and OSV advisories for that exact version. In npm it
also reads the packument's install hooks. When a `package-lock.json` is nearby,
its names join the typosquat comparison; `--no-local` turns that off.

### Before merging a change

```sh
dep-vet lock package-lock.json --base origin/main
dep-vet audit package-lock.json
dep-vet watch package-lock.json       # re-audit on every save
```

`lock` audits only packages a change adds (a version bump counts as new).
`audit` audits the whole installed tree and reports the worst verdict. Supported
inputs:

| Input | Ecosystem | Incomplete when |
|---|---|---|
| `package-lock.json` v2/v3 | npm | v1 lockfile (upgrade with `npm install`) |
| `bun.lock`, `pnpm-lock.yaml` (v5/v6/v9), `yarn.lock` (classic/Berry) | npm | unreadable entries |
| `requirements*.txt`, `*-requirements.txt`, `Pipfile.lock`, `poetry.lock`, `uv.lock` | PyPI | unpinned lines, git/path/URL sources, `*` versions, private indexes |
| `Cargo.lock` | crates.io | git dependencies |
| `go.mod` | Go | unreadable require lines (`replace` is ignored) |
| `Gemfile.lock` | RubyGems | `PATH`/`GIT` sections |
| `packages.lock.json`, `packages.config` | NuGet | unresolved entries, project references |
| `composer.lock` | Composer | path/git/URL sources, entries without a name or version |
| `pubspec.lock` | Pub | `git`/`path`/`sdk` entries, private hosted registries |
| `gradle.lockfile`, `buildscript-gradle.lockfile`, `settings-gradle.lockfile` | Maven | unlocked configurations |
| `maven-tree.txt`, `dependency-tree.txt`, `mvn-dependency-tree.txt` | Maven | a malformed line or an empty tree |
| `deno.lock` | npm + JSR | JSR advisories do not exist |

For Maven, generate the input with Maven itself:

```sh
mvn dependency:tree -DoutputFile=maven-tree.txt
dep-vet audit maven-tree.txt
```

The file and the copied log both parse. Versions are Maven's decisions, never a
range; profiles and BOM imports are Maven's job. An unreadable line exits `3`.

#### Workspaces and multiple lockfiles

`dep-vet audit .` walks a directory tree and audits every supported lockfile
separately, with per-file attribution in the human table and the JSON envelope
(`kind: "workspace"`). It does not merge packages or verdicts across files: the
overall exit code is the worst file's, and an incomplete file exits `3` even when
a later lockfile is clean. That replaces a shell loop that overwrites the status
with the last iteration.

```sh
dep-vet audit .            # every lockfile under the current directory
dep-vet audit . --json     # per-file reports under files[]
```

Discovery skips symlinks and generated dependency/build trees (`node_modules`,
`target`, `.git`, `.hg`, `.svn`, `vendor`, `.venv`, `venv`, `.tox`, `.gradle`,
`__pycache__`) and is bounded at 1,000 lockfiles, 100,000 entries, and 64
directory levels; unreadable directories or a truncated walk are reported as
incomplete. Skipped directories whose bounded probe finds a supported lockfile
are listed in `skipped_directories` (and human output) as not audited, sorted
and capped at 20 with any overflow disclosed in `notes`; their presence never
changes the exit code. `--include-vendored` walks `vendor` and `target` only —
`.git`, `node_modules`, and the other generated trees stay skipped. Normal
workspace entry, lockfile, and depth limits still apply to included
vendor/target trees. Workspace
audit supports human and JSON output; SARIF and baseline
files apply to one lockfile, so pass that lockfile path instead. Output is
written atomically and refuses to overwrite a discovered lockfile, to travel
through a symlinked destination directory, or to replace a non-regular or
read-only destination; new report files are created private and replacing an
existing report keeps its permissions.

A pnpm workspace keeps one `pnpm-lock.yaml` at the root, so one run covers every
package; pass that file, not the per-package manifests. `dep-vet audit
package.json` vets the ranges a manifest declares before a lockfile exists, but
it is a preview: it resolves each range to the newest matching release, not the
versions a lockfile pins. A monorepo with npm and Cargo audits both, and each
report names its own lockfile. `--jobs` applies per file; workspace files run one
after another.

### Before installing a new tree

```sh
dep-vet plan npm express@5                 # resolve a range, print the tree
dep-vet plan maven com.example:app@1.0.0   # POMs, parents, BOMs, mediation
dep-vet plan maven ./pom.xml               # a local project's declared deps
dep-vet plan maven ./pom.xml -P native -Dskip.tests=true   # profiles + properties
dep-vet audit package.json                 # vet a manifest's declared deps + resolved tree
dep-vet tree package-lock.json             # the graph npm already resolved
```

`dep-vet audit package.json` reads `dependencies`, `devDependencies`,
`optionalDependencies`, and `peerDependencies`, resolves each declared range and
its transitive tree through the same bounded npm planner as `plan`, then audits
every resolved version. npm alias specs (`npm:real-package@1.0.0`) resolve and
audit the real package, never the alias key; the report keeps the alias key on
the package and dependency edge. It is a preview, not a lockfile verdict:
ranges resolve to the newest matching release the registry publishes,
unresolved specs (git, local, URL, workspace specs, malformed aliases, missing
versions, or truncation) are reported as not checked, and an incomplete
resolution still exits `3`.

`plan` never installs or downloads a tarball. npm ranges are resolved from
packuments; Maven is resolved from POMs, applying parent chains, properties,
`dependencyManagement`, imported BOMs, exclusions, and nearest-definition
mediation. Profiles are evaluated from `-P`, `-D` system properties, and the OS
family; JDK activation is reported `not checked` rather than guessed. Version
ranges and `LATEST`/`RELEASE` are reported as unresolved. Both resolvers are
bounded and exit `3` on a required unresolved edge or truncation.

`tree` is offline. It reads `package-lock.json` v2/v3, `Cargo.lock` v3/v4,
`yarn.lock` classic, `composer.lock`, `poetry.lock`, `uv.lock`,
`packages.lock.json`, and `Gemfile.lock`; the resolver never fetches anything.
`go.mod` and `gradle.lockfile` record no edges, so they are refused rather than
guessed. `--depth N` (alias `--level`) shows up to N dependency levels and
defaults to 1; `--depth all` or `--all` shows the full graph. `tree`, `sbom`,
and `watch` all default to the nearest supported lockfile (walking up from the
current directory, npm first), so a Yarn, Cargo, or Python repository needs no
path argument.

### After the verdict: fixing what it finds

```sh
dep-vet fix package-lock.json              # print the update each finding needs
dep-vet fix package-lock.json --apply      # run those commands, then re-audit
dep-vet fix Cargo.lock --apply --major     # allow a major-version jump
```

`fix` chooses the lowest fixed version above the current one and hands the work
to the ecosystem's own resolver (`npm install --package-lock-only`,
`cargo update --precise`, `composer update`, and so on), so the lockfile stays
valid instead of being rewritten by hand. Package-manager scripts stay off:
npm/pnpm/Bun get `--ignore-scripts`, Composer gets `--no-scripts --no-plugins
--no-install`, Yarn Classic gets `--ignore-scripts`, and Yarn Berry gets
`--mode=skip-build`. Yarn's dialect is read from `packageManager`, `yarnPath`,
and `.yarnrc.yml`; if those disagree or are unreadable the package is left out
of the plan with manual instructions, because a wrong dialect would run a
project script. Classic uses `yarn upgrade`; Berry uses `yarn up`. Bun gets
`--lockfile-only --exact`: it rewrites `package.json` to the exact pin and
`bun.lock` without installing into `node_modules`. `go get` writes `go.mod` and
downloads modules, and Yarn Berry runs the project install (`yarn up`), so
those do more than touch a lockfile.

`--apply` runs the plan in order, stops at the first failing command so the tree
stays consistent, and then re-audits to prove the finding is gone. Transitive
packages with no pinnable version and lockfiles without a lockfile-only update
command are reported, never guessed at.

### Before releasing, and inside agents

```sh
dep-vet inspect npm lodash@4.17.20            # download, verify, scan
dep-vet diff npm lodash@4.17.20 lodash@4.17.21
dep-vet workflows .github/workflows           # GitHub Actions rules
dep-vet mcp-config --user                     # MCP server configs, never started
dep-vet guard --check -- npm i express        # vet an install command
```

`inspect` verifies the archive's checksum, extracts it in memory, and scans
source text without executing it. `diff` compares two releases by publisher,
provenance, dependencies, integrity, and advisories. `guard` parses an install
command and audits the packages it names. `workflows` and `mcp-config` scan the
automation around your project.

## Supported ecosystems

| Ecosystem | Tier | Checked | Not checked |
|---|---|---|---|
| npm | Expanded | advisories, install scripts, typosquats, maintainers/publisher history, downloads, provenance and attestation verification, repository, deprecation, freshness, license, Scorecard, archive `inspect`, `tree`/`plan` | — |
| PyPI | Expanded | advisories, typosquats, sdist build, provenance presence, yanked releases, freshness, dependency history, repository, license, Scorecard, archive `inspect` | maintainers, downloads |
| crates.io | Expanded | advisories, owners, publisher, yanked releases, repository, typosquats, freshness, dependency history, license, Scorecard | install scripts (no file list), downloads, provenance |
| Composer | Expanded | advisories, typosquats, maintainers, abandoned flag, repository, freshness, dependency history, license, Scorecard, archive `inspect` | install scripts, downloads |
| Pub | Basic | advisories, publisher, discontinued flag, repository, dependency history, typosquats, freshness, Scorecard | install scripts, downloads, license, archive `inspect` |
| RubyGems | Basic | advisories, typosquats, yanked releases, repository, license, freshness, Scorecard | maintainers, downloads, install scripts, dependency history |
| NuGet | Basic | advisories, typosquats, deprecation, freshness, dependency history, license | repository, maintainers, downloads, install scripts, scorecard |
| JSR | Basic | repository, deprecation, freshness, typosquats, Scorecard | advisories (OSV does not publish JSR), maintainers, downloads, install scripts |
| Maven / AndroidX | Basic | advisories, typosquats, freshness, versions; `plan maven` reads POM trees (reactor + profiles) | repository, maintainers, downloads, install scripts, deprecation, scorecard |
| Go | Basic | advisories, typosquats, deprecation, freshness, versions | repository, maintainers, downloads, install scripts, dependency history, scorecard |

"Expanded" means the registry exposes these signals; per-run `not checked` and
Scope and limits still apply. "Basic" means the registry does not expose the
missing signals; the report lists them under `not checked` instead of treating
absence as a pass.

## What gets checked

| Area | Signals |
|---|---|
| Known risk | OSV advisories for this exact version, merged by alias (PYSEC/GHSA/CVE), with fixes when published; `MAL-` records are a HIGH known-malicious finding with removal advice |
| Exploitation | EPSS probability and percentile; CISA KEV listing as a separate WARN finding with ransomware context |
| Execution | npm `preinstall`/`install`/`postinstall` hooks; PyPI sdist-only releases (build backend runs) |
| Identity | Typosquat distance to popular names and to your local lockfile; publisher vs maintainer list; publisher history across every release the registry names; manifest name/version against the registry entry; remote or floating dependency specs |
| History | First publish, this version's publish date, release bursts, dormancy, install-script changes, dependency additions, repository changes, provenance drops |
| Source reputation | OpenSSF Scorecard overall score and five checks; license (SPDX-normalised); unmaintained releases as INFO |
| Archive contents | Network + credential access, encoded payloads passed to `eval`, shell pipes, binaries, prompt-injection text and invisible characters (tag-block text is decoded) |
| Automation | Unpinned actions and container images, `pull_request_target`/`issue_comment` checkouts, script injection, bot-condition gates, `write-all`, pipe-to-shell, secret echo and `toJSON(secrets)`, persisted credentials, artifact downloads, self-hosted PRs, `secrets: inherit`, `$GITHUB_ENV` writes, local actions after an untrusted checkout |
| Agent configs | Network launchers, unpinned MCP packages, literal secrets (redacted), non-https URLs, unknown script hosts, prompt-injection text, unreadable servers; instruction files through `instructions` |

## Configure it for your project

### Adopting on a repository that already has findings

`--write-baseline` records what is there today; `--baseline` then treats those
exact findings as known, so only new ones fail the run. A known finding stays in
the report, marked `known from baseline:`, with its evidence intact.

```sh
dep-vet audit package-lock.json --write-baseline .depvet-baseline.json
dep-vet audit package-lock.json --baseline .depvet-baseline.json   # exit 0
```

The match is strict on purpose: same package, same version, same rule, and the
same evidence digest. Bump a version or move an advisory URL and the finding
comes back, because that is new information. Paths resolve next to the lockfile,
so a repo can commit its baseline.

`dep-vet` reads the nearest `.depvet.toml` walking up, or the config path
passed to `--config`. Unknown keys and invalid values are exit `3`.

```toml
# Exceptions keep the evidence and stop affecting the exit code.
[[allow]]
package = "crossenv"
finding = "typosquat"          # required: an unscoped allow is refused
version = "4.17.21"            # optional; only this version is allowed
expires = "2027-01-31"         # optional; after this day the finding returns
reason = "internal fork, reviewed 2026-11"

# Install thresholds. Every key is optional and off by default.
[policy]
min_age_days = 30
min_release_age_days = 7      # warn while a version is newer than this
min_weekly_downloads = 1000
require_provenance = true
max_advisory_severity = "high"
allowed_licenses = ["MIT", "Apache-2.0", "BSD-3-Clause"]
denied_licenses = ["GPL-3.0-only"]  # always HIGH
severity = "warn"                   # info, warn, or high

# Archive inspection limits.
[inspect]
max_download_mb = 25
max_total_mb = 100
max_entries = 10000
max_file_mb = 5
max_decompressed_mb = 200   # config may raise caps up to 256; see inspect
disabled_rules = ["PY-IMPORT-001"]
```

A missing age, download figure, provenance signal, or license is reported as
`not checked`, never as passing. Caps are validated at parse time; an oversized
number is an error, not a wrapped limit.

`min_release_age_days` is dep-vet's check: a release younger than N days is a
finding, and `severity = "high"` turns it into exit `2` instead of the default
warn. Security upgrades are never gated by it. A cooldown delays a brand-new
release; it does not make an aged package safe, and it is not a substitute for
the rest of the audit.

`dep-vet init --cooldown-days N` emits the native setting for every package
manager, converted to each tool's own unit, so the same N-day window applies at
install time too. With `--write` it creates absent config files; existing
package-manager files are never overwritten, even with `--force` — their snippet
is printed to merge manually. `N` is 1-365 days (sub-day windows are not
supported; the tools' day-granularity settings are the floor). The generated
`.depvet.toml` gets the matching `min_release_age_days = N`.

| Tool | Setting | File | Unit | 7-day value |
|---|---|---|---|---|
| npm | `min-release-age` | `.npmrc` | days | `min-release-age=7` |
| pnpm | `minimumReleaseAge` | `pnpm-workspace.yaml` | minutes | `minimumReleaseAge: 10080` |
| Yarn Berry | `npmMinimalAgeGate` | `.yarnrc.yml` | duration | `npmMinimalAgeGate: "7d"` |
| Bun | `install.minimumReleaseAge` | `bunfig.toml` | seconds | `minimumReleaseAge = 604800` |
| uv | `exclude-newer` | `uv.toml` or `[tool.uv]` in `pyproject.toml` | duration | `exclude-newer = "7 days"` |
| pip | `--uploaded-prior-to` | `PIP_UPLOADED_PRIOR_TO` env | ISO-8601 `P<n>D` | `PIP_UPLOADED_PRIOR_TO=P7D` |
| Renovate | `minimumReleaseAge` | `renovate.json` | duration | `"minimumReleaseAge": "7 days"` |
| Dependabot | `cooldown.default-days` | `dependabot.yml` per `updates[]` entry | days | `default-days: 7` |

pip and Dependabot are printed as snippets, never created as files (the env
variable and per-ecosystem `updates[]` entries cannot be guessed safely), and
`uv.toml` is skipped when `pyproject.toml` exists because a sibling `uv.toml`
makes uv ignore `[tool.uv]`. Put the Dependabot snippet under
`.github/dependabot.yml` in each `updates[]` entry.

### Private registries

Route a scope or a name prefix to a company registry in
`~/.config/dep-vet/.depvet.toml`, or in a repository file passed with
`--config` (a project file is not trusted to route on its own):

```toml
[[registries]]
ecosystem = "npm"
match = "@acme"                  # a scope, or a name prefix like "acme-"
url = "https://npm.acme.internal"

[[registries]]
ecosystem = "pypi"
match = "internal-"              # a name prefix
url = "https://pypi.acme.internal/simple"
```

A PyPI entry points at the index root; dep-vet reads that project's PEP 691
simple page (JSON), so verification works on the mirrors companies actually
run instead of PyPI's JSON API. Versions, yank state, sdist-only and upload
times come from that document; fields it cannot answer (maintainers, license,
repository) are reported as `not checked`.

`match` is matched against the package name; the first matching entry wins, and
entries in the per-user file win over the repository's. A plain (non-scoped)
pattern is a prefix only in the per-user file, where you wrote it: a repository
file must name the package exactly, so a pull request cannot declare `lod` and
silently route `lodash` to a host it controls. Scope patterns always match the
whole scope. Credentials are never
read from a repository file: put the same entry in
`~/.config/dep-vet/registries.toml` and add

```toml
auth = "env:ACME_NPM_TOKEN"
```

Scope routes are also discovered, after the explicit entries above, from
`~/.npmrc` and the project's `.npmrc` (`@acme:registry=...`). Tokens in an
`.npmrc` are never read: keep `auth = "env:..."` in the per-user file. Only the
user file may set a private `registry=` default (and only when
`DEPVET_REGISTRY_BASE` is unset); a project `.npmrc` cannot, and it never
expands `${VAR}`, so a repository cannot read the environment. The reusable CI
workflow sets `DEPVET_NO_NPMRC=1`. Discovery can be turned off with
`DEPVET_NO_NPMRC=1`.

For Python, dep-vet also reads pip's own configuration (`PIP_INDEX_URL`,
`PIP_EXTRA_INDEX_URL`, and `pip.conf`). A configured index replaces PyPI for
every name, exactly as it does for `pip install`, and packages are read from
that index's simple API. Extra indexes are tried in order when a name is
missing from the primary. `DEPVET_PYPI_BASE` still wins, and
`DEPVET_NO_PIP_CONFIG=1` turns discovery off.

The token is sent as a bearer header to that host only. It never enters the
cache, a report, or a redirect, and the public download API never sees a routed
name. Unless the entry sets `probe_public = false`, dep-vet also asks the public
registry once whether the name exists there, because that is the
dependency-confusion check: a public copy at the same or a higher version is a
HIGH finding, older-only versions are a WARN, and a failed probe is INFO, never
silence. The probe is unauthenticated, always asks the public registry itself
(never a mirror routing could point elsewhere), and its answer is never cached.
The same rule applies to PyPI: the probe asks public PyPI, and
`DEPVET_PUBLIC_PYPI_BASE` exists only as a gated test/mirror override.

Trust is split by where a route came from. A project `.depvet.toml` is ignored
for routing and for `[inspect] disabled_rules` unless it is passed with
`--config`; only your own configuration (`~/.config/dep-vet/registries.toml`,
`~/.config/dep-vet/.depvet.toml`, your `~/.npmrc`, or pip's own config) may
route names, point at a private address, or switch the probe off. Mirror the entry into the user file when a company registry
lives on an internal address.

`https` is required; `http` only works under `DEPVET_ALLOW_INSECURE_BASES=1`
for a local mirror. The reusable CI workflow uses the base revision's
`.depvet.toml` and ignores `.npmrc`, so a pull request can neither add a route
nor point one at its own host. Each routed request is still exit `3` when the
host cannot be read: an unreachable private registry is not a clean package.

## CI/CD Integration (GitHub Actions)

Copy [`examples/github-action.yml`](examples/github-action.yml) into
`.github/workflows/`. It runs the reusable workflow on pull requests, diffs the
lockfile against the base, keeps one sticky comment, and fails on exit `2` or
`3`; warnings (`1`) pass with the findings visible.

```yaml
name: dependency review
on: pull_request
permissions:
  contents: read
  pull-requests: write
jobs:
  dep-vet:
    uses: nassih-yassine/Dep-Vet/.github/workflows/dep-vet.yml@v1.10.0
    with:
      lockfile: package-lock.json
      ref: v1.10.0
```

The action also evaluates `.depvet.toml` from the **base** revision, so a pull
request cannot add allow entries or loosen `[policy]` to pass its own check.
`ref` pins the binary; `uses:` alone only pins the workflow file. The workflow
installs that release by downloading the musl archive and checking its SLSA
attestation against this repository and tag with `gh attestation verify`; it
never executes a downloaded installer. If the tag has no release or the
attestation does not verify, it falls back to a locked source build at the same
ref.

For other CI systems:

```sh
dep-vet audit package-lock.json --format sarif -o results.sarif
```

SARIF is audit-only (`--format sarif`, which conflicts with `--json`); `sbom
--format` takes `cyclonedx` or `spdx`. `-o` writes the file but never changes the
exit code. SARIF maps High to `error`, Warn to `warning`, and
Info to `note`, and each rule carries GitHub's `security-severity` score, so code
scanning buckets a HIGH as High instead of Medium. The reusable workflow uploads
that report when the caller sets `upload_sarif: true` and grants
`security-events: write`.

The JSON shape is documented in
[`schema/report.schema.json`](schema/report.schema.json) and pinned by
`tests/schema.rs`, so a field cannot be added to the report without updating the
schema in the same change. Fields may be added for new ecosystems or signals;
existing fields are not removed or renamed within a major version, so consumers
should ignore unknown keys. `verdict` is the worst severity found and
`exit_code` is what the process returned. Package, audit, lock, and manifest
reports carry a `kind` (`package`, `audit`, `lock`, or `manifest`); a manifest
report names its `package.json` in `manifest` instead of `lockfile`. A
single-package report exposes its package as a one-element `packages[]`, the
same envelope an audit uses; the package fields are also flattened at the top
level for older consumers.

The reusable workflow above remains the attested path: it verifies the
downloaded binary's SLSA attestation before running it. The repository root
also ships a composite [`action.yml`](action.yml) for GitHub Marketplace
discovery. It downloads the release archive, verifies its SHA-256 checksum and
SLSA attestation with `gh attestation verify`, then runs `lock`, `audit`,
`outdated`, `workflows`, `mcp-config`, or `instructions` (path-based commands
only). Use `actions/checkout` with `fetch-depth: 0`; for `lock`, pass `base` or
let the action derive it from a pull request base or push before SHA:

```yaml
- uses: actions/checkout@v6
  with:
    fetch-depth: 0
- uses: nassih-yassine/Dep-Vet@v1.10.0
  with:
    command: lock
    target: package-lock.json
    base: origin/${{ github.base_ref }}
```

## Scanning the automation around your project

Three scanners cover files that package registries never see:

```sh
dep-vet workflows .github/workflows   # GitHub Actions rules over workflow YAML
dep-vet mcp-config --user             # Claude, Cursor, Windsurf, VS Code, Cline, Gemini, OpenCode, Codex
dep-vet instructions                  # AGENTS.md, CLAUDE.md, GEMINI.md, .cursor/rules
```

The workflow scan is a text pass, not a YAML engine: it flags unpinned actions,
`pull_request_target`/`issue_comment` checkouts, event data in shell scripts,
bot-condition gates, `write-all`, pipe-to-shell installers, secret echoes and
`toJSON(secrets)`, persisted credentials, `workflow_run` artifact downloads,
self-hosted PRs, `secrets: inherit`, `$GITHUB_ENV` writes, unpinned
container/service images, hardcoded container credentials, and local actions
after an untrusted checkout (`--allow-unsafe-pr-checkout` accepts that last
one). Every report carries its `not_checked` scope (anchors, includes, and
expressions are not evaluated) and points at zizmor/actionlint for a deeper
review. With no explicit path and no `.github/workflows` directory it exits `0`
with "nothing to scan"; a missing explicit path still exits `3`.

The MCP scan never starts a server. It reads JSON/JSONC/TOML configs - Gemini's
`httpUrl`, OpenCode's array `command` with an environment map (disabled servers
skipped), and Codex's `[mcp_servers.*]`, where `bearer_token_env_var` is a safe
reference - and reports network launchers, unpinned packages, literal secrets
(redacted), non-https URLs, unknown script hosts, text aimed at a model, and
entries it cannot read. Its report states the same scope: servers are never
started and environment variables are not resolved. The resolved command line is
never printed because its arguments can carry secrets.

The instruction scan applies the same injection, invisible-character, and
secret rules to the files agents are told to trust. Hidden Unicode tag text is
decoded and shown, hook commands in `.claude/settings.json` go through the
intent parser (never run), and the report says plainly that the phrase list is
narrow: a miss is not proof of safety.

<p align="center">
  <img alt="Dep-Vet scanning an MCP config: plaintext secret, network launcher, unpinned package" src="assets/demo-mcp.gif" width="760">
</p>

## Agents and MCP

### Install for agents

| Agent | Install |
|---|---|
| Claude Code plugin (includes the skill and MCP server) | `/plugin marketplace add nassih-yassine/Dep-Vet` then `/plugin install dep-vet@dep-vet` |
| Agent Skill | `gh skill install nassih-yassine/Dep-Vet` (or copy `skills/dep-vet/SKILL.md`) |
| Claude Code MCP | `claude mcp add dep-vet -- npx -y @nassihyas/dep-vet@1.10.0 mcp` |
| Codex MCP | `codex mcp add dep-vet -- npx -y @nassihyas/dep-vet@1.10.0 mcp` |
| OpenCode MCP | `opencode mcp add dep-vet -- npx -y @nassihyas/dep-vet@1.10.0 mcp` |
| Cursor / generic MCP | copy [`examples/mcp.json`](examples/mcp.json) |
| Project instructions | paste [`examples/agents/AGENTS.md`](examples/agents/AGENTS.md) into `AGENTS.md` or `CLAUDE.md` |
| Agent-readable summary | [`llms.txt`](llms.txt) |

The plugin pins the npm package at the release version, so the first MCP start
downloads that package through `npx` (about 30 MB); install the binary for
daily use and keep the client pinned to the same release. The skill is loaded
when the agent decides it is relevant; it does not run by itself. Use the hook
below when every install command must be intercepted.

`dep-vet guard --check -- npm i foo` parses an install command, audits the named
packages, and returns the normal verdict codes; without `--check` it only parses
the command, vets nothing, and exits `3`; `guard --stdin` reads the command
from standard input when an agent has it there. It is a best-effort parser, not
a shell: `$(...)`, `eval`, nested shells, URLs, VCS/path specs, and bare
`npm install` are noted, not silently passed.

```sh
dep-vet init --write                   # .depvet.toml + pinned CI caller
dep-vet init --write --cooldown-days 7 # above + native PM cooldown configs
dep-vet hook install claude --write     # Claude Code PreToolUse hook
dep-vet hook install cursor --write     # Cursor beforeShellExecution hook
dep-vet hook install codex --write      # Codex PreToolUse hook
dep-vet hook install opencode --write   # OpenCode execute.before plugin
dep-vet hook uninstall claude           # remove it again
dep-vet mcp                             # stdio JSON-RPC MCP server
dep-vet mcp --print-config              # .mcp.json snippet
```

<p align="center">
  <img alt="dep-vet guard blocking the crossenv typosquat before npm runs, then approving express" src="assets/demo-agent.gif" width="760">
</p>

`dep-vet guard --check` is the engine behind the hooks: it resolves the install
command, audits the named packages, and exits `2` on HIGH so the agent stops
before npm runs.

The Claude hook always exits `0` and prints one `hookSpecificOutput` object,
because Claude treats exit `2` as BLOCK while dep-vet uses it for HIGH. HIGH
denies, WARN asks (deny with `--strict`), clean allows, and an audit that cannot
run is allowed unless `--strict`.

Cursor gets a fail-closed `beforeShellExecution` handler that always answers
with Cursor's own JSON (an empty permission-hook response blocks). Codex gets a
`PreToolUse` command handler that never emits an unsupported `ask`: warnings
become a `systemMessage` and strict mode denies. OpenCode gets a marked plugin
that calls `dep-vet guard --check --json --stdin` and refuses HIGH (any failure
in strict mode). A plugin file dep-vet did not write is never replaced or
removed, and a malformed existing config is an error rather than an overwrite.
The project hook is written to `.opencode/plugins/dep-vet.ts`; it inspects
OpenCode's Bash/shell tool calls and fails closed in strict mode when the guard
cannot answer.

The MCP server exposes `vet_package`, `vet_command`, `vet_fix`,
`vet_lockfile_change`, `vet_lockfile`, `vet_manifest`, `scan_workflows`, and
`scan_mcp_config`. `vet_fix` turns a verdict into the exact-pin command that
closes it (build scripts off), so an agent that gets blocked also gets the fix.
`vet_manifest` applies the same manifest audit to a `package.json` inside the
working directory. Every tool carries a title and `readOnlyHint: true`,
`destructiveHint: false`, `idempotentHint: true`; `scan_workflows` and
`scan_mcp_config` set `openWorldHint: false` because they read local files,
while the package and lockfile tools query external registries. It also
advertises two MCP prompts, `vet-package-before-install` and
`vet-install-command`, and two read-only resources, `dep-vet://docs/exit-codes`
and `dep-vet://docs/limits`.
It is listed in the official MCP Registry as
`io.github.nassih-yassine/dep-vet`, and in the
[Glama MCP directory](https://glama.ai/mcp/servers/nassih-yassine/Dep-Vet).

In OpenCode, configure it under `mcp.servers`:

```jsonc title="opencode.jsonc"
{
  "$schema": "https://opencode.ai/config.json",
  "mcp": {
    "servers": {
      "dep-vet": {
        "type": "local",
        "command": ["dep-vet", "mcp"],
      },
    },
  },
}
```

<p align="center">
  <img alt="OpenCode calling dep-vet's vet_command over MCP and blocking npm install crossenv" src="assets/demo-opencode.gif" width="760">
</p>

## Output formats

```sh
dep-vet npm express --json                  # one package
dep-vet audit package-lock.json --json      # whole tree
dep-vet audit package-lock.json --format sarif -o results.sarif
dep-vet sbom package-lock.json --format cyclonedx
dep-vet sbom package-lock.json --format spdx -o sbom.json
dep-vet lock package-lock.json --base main --json
```

JSON findings include `severity` and `confidence`: how bad the finding would
be, and how sure the rule is. Human output is the default; colors appear only on
a terminal (`--no-color`/`NO_COLOR` off, `FORCE_COLOR` on, and
`FORCE_COLOR=0` or `FORCE_COLOR=false` turning them off). `--ascii` (or
`DEPVET_ASCII=1`) replaces box-drawing and status symbols with ASCII; a
non-UTF-8 locale or `TERM=dumb` selects the same fallback. Long package labels
are shortened in the tree table, and long evidence links wrap with an indented
continuation. The SBOM is an
inventory from lockfile data: licenses it cannot read stay `NOASSERTION`, and
provenance is never invented. Every checksum the lockfile records is carried
into it, components keep their dev/optional scope, and dependency relationships
are emitted for every format whose graph dep-vet can read.

## Staying current

`dep-vet update` reports the latest release and the command for the channel this
binary came from (Homebrew, Cargo, npm, Scoop, Docker, or a distro package).
`--check` exits `1` when a newer release exists and `0` when current; a failed
check is `3`, never `2`.

```sh
dep-vet update
dep-vet update --check
dep-vet update --json
```

## How Dep-Vet compares

| | Dep-Vet | `npm audit` | Socket.dev |
|---|---|---|---|
| Runs before install | **Yes** — checks a name/version or a lockfile tree before anything executes | No — needs a lockfile or an install, and reports after the fact | **Yes** — with Socket Firewall |
| Account / API key | None | None for the npm CLI; registry access only | Account and API token for full analysis |
| Speed / runtime | Single static Rust binary; public registry + OSV requests, with a local cache | npm CLI; network per run | Cloud analysis; depends on the service and plan |
| Evidence transparency | Every finding links to its OSV record, registry field, EPSS/KEV entry, Scorecard, or workflow line | Advisory IDs and severities from the npm advisory database | Proprietary risk signals and scores |
| CI exit codes | `0` no findings at WARN+, `1` warning, `2` high risk, `3` incomplete | `1` when vulnerabilities are found | CLI exit codes; cloud alerts are the primary channel |

Full comparison, including `cargo-vet`, `cargo-deny`, `cargo-audit`, and
`vetdeps`: [COMPARISON.md](COMPARISON.md).

## Cache and network

Responses are cached in `~/.cache/dep-vet` (platform equivalent elsewhere):
registry metadata for 24 hours, advisories for five minutes, verified archives
for 30 days. A fresh entry skips the network; a stale entry is used after a
network error, `5xx`, or `429`, and a `404` never falls back. `--no-cache`
bypasses it for one run.

`--offline` (or `DEPVET_OFFLINE=1`) makes strict offline mode: no request ever
leaves the machine. Cached fresh and stale entries are served; a missing
response, a missing or over-age advisory answer, an uncached archive, or an
incomplete dependency-confusion probe is reported as not checked and exits `3`,
never as clean. `--offline` conflicts with `--no-cache`, and it works for
`audit`, `lock`, `npm`/other ecosystem checks, `plan`, `inspect`, `diff`,
`guard`, `mcp`, and `update` when the needed entries are in the cache. `fix`
can still print an offline plan, but `fix --apply` is refused in offline mode
because it runs the package manager, which can use the network.

```sh
dep-vet cache info                   # path, size, entry count, age range, TTL
dep-vet cache verify                 # SQLite integrity check; exit 3 when corrupt
dep-vet cache clear                  # delete it; the next audit refetches
dep-vet cache export cache.bundle.gz # gzip bundle; prints its SHA-256
dep-vet cache import cache.bundle.gz --sha256 <hex> # optional transfer check
```

Bundles are versioned and bounded on both export and import (compressed and
decompressed size, entry count, and timestamp validation). Importing merges
entries by `fetched_at` so a newer local entry is never replaced by an older
one; entries past the 30-day retention window are skipped and counted. A bundle
carries raw response bodies without a signature or provenance: imported entries
are **not independently verified registry evidence**. Import only bundles from
a trusted source and protect exports like the cache itself. `cache import`
always warns that imported entries are producer-trusted offline evidence only;
passing `--sha256` verifies the compressed bundle's SHA-256 digest before
decompressing and is optional (it detects transfer corruption, not an
untrusted producer). Old bundles remain importable without the flag. Imported
entries live in a separate `imported_cache` table: only `--offline` serves
them, online checks never see them, and the origin `http_cache` table keeps its
v1 schema so an older binary sharing the cache stays compatible. Export writes
through a `0600` temporary file where the platform supports it and refuses the
database and its SQLite sidecars, so it cannot truncate a live cache including
through a hard-linked destination. Before upgrading, rolling back to an older
release, or switching binaries while `mcp`/`watch` processes are running, keep
a bundle with `cache export`: older binaries ignore imported rows, keep using
`http_cache`, and may not support offline mode themselves.

`DEPVET_CACHE_DIR` moves the database, `DEPVET_CACHE_TTL_SECONDS` changes the
metadata TTL, and `DEPVET_NO_CACHE=1` is the same as `--no-cache`. The cache is
never required online: a missing or corrupt database only means every request
goes to the network, so `cache clear` is always safe.

<details>
<summary>Benchmarks and jobs</summary>

What that buys, measured on a 1,090-package lockfile (OWASP NodeGoat pinned at
`c5cb68a`, release build, i7-11800H, 16 threads): 47.21 s cold at `--jobs 8` in
that measurement and 0.74 s warm, with 1,864 cache entries and 115 MiB after the cold
run. The same tree takes 56.61 s at `--jobs 4`, 27.90 s at `--jobs 16`, and
21.88 s at `--jobs 32`, with the same 1,090 packages and 305 advisories; the
previous 4-at-a-time build took 118.26 s. The script and method are in
[`examples/benchmark`](examples/benchmark/README.md).

`--jobs N` (or `DEPVET_JOBS`) sets how many packages are audited at once. The
default is the machine's cores capped at 16; the cap is 32, and `0` or a larger
value is exit `3`. Sixteen is the chosen default. Maven trees
stay one coordinate at a time because Central answers a burst with `403`. The
bench script times `--jobs 4` against `--jobs 8` as well.

</details>

Network errors, `429`, and `5xx` get two retries (three attempts) with
exponential backoff; `Retry-After` is honoured up to five seconds. An audit
shares one 120-second network budget across its advisory, download, and
per-package phases, so a hanging registry becomes exit `3` instead of an
unbounded wait; the passive update hint is the exception: one attempt, two
seconds, cached for 24 hours, with a six-hour negative cache. Disable it with `DEPVET_NO_UPDATE_CHECK=1` or
`NO_UPDATE_NOTIFIER=1`.

Archive, attestation, and NuGet registration-page URLs come from registry data
and are treated as untrusted: `https` only, known ecosystem hosts, no
credentials, no private or loopback addresses, manual redirects with no
downgrade, and DNS answers filtered before connecting. `HTTP_PROXY`,
`HTTPS_PROXY`, and `ALL_PROXY` are ignored, so an environment proxy cannot
resolve the target instead of the public-only resolver. The full rules are in
[SECURITY.md](SECURITY.md#outbound-url-policy). Development overrides require
`DEPVET_ALLOW_INSECURE_BASES=1` or `--dev-registry`, and may not embed
credentials.

TLS verification follows the machine instead of a frozen root list: the OS trust
store by default, so a corporate TLS-inspecting proxy works without flags.
`DEPVET_CA_BUNDLE` names a PEM bundle to trust instead, and `SSL_CERT_FILE` is
honoured when it is unset. A specific bundle **replaces** the store rather than
extending it, so include the public roots the machine needs. A bundle that
cannot be read or holds no certificate fails the check (exit `3`) and never
falls back to the bundled roots; `mcp` reports it as a tool error, `watch` keeps
running, and the agent hook fails open unless `--strict`. Verification cannot
be disabled.

## Verify what you downloaded

No channel asks for blind trust. Each proves something narrower than "safe":

| Channel | Integrity | Authenticity |
|---|---|---|
| GitHub release archives | `.sha256` sidecar and aggregate `sha256.sum` | SLSA provenance from `release.yml` |
| npm | registry tarball digest | SLSA provenance from `npm-publish.yml` for 1.0.1+ |
| Docker | image digest | cosign keyless signature, SBOM, and provenance |
| crates.io | `.crate` checksum from the index | none: crates.io does not sign artifacts |

Full commands: [Verify what you downloaded](SECURITY.md#verifying-what-you-download).
## Scope and limits

- **Not a replacement for `npm audit`, Dependabot, or a hosted service.** It
  adds the pre-install question those tools skip.
- **Not a risk score.** A number hides the evidence; findings name the rule,
  the value, and a link.
- **Advisories describe the named version**, not the transitive install scripts
  it would run.
- **Transitive coverage depends on input**: lockfiles give the installed tree,
  `plan` resolves npm/Maven, single-package commands are direct only.
- **Typosquatting is a seed list**, not a download ranking; names under four
  characters are skipped, and an established package is never flagged for
  resembling a nearby one.
- **Agent hooks are advisory against a hostile agent.** Absolute paths,
  `python -c`, nested subprocesses, and a bare `npm install` can bypass the
  command parser.
- **Workflow and MCP scans are text passes**, not YAML/semantic engines. They
  document what they cannot see; use zizmor/actionlint or a full analyzer when
  that matters.
- **Maven has no lockfile.** Trees come from `mvn dependency:tree`, or from
  `plan maven` resolving POMs, which now evaluates profiles and walks a
  multi-module reactor (local `relativePath` parents). Version ranges remain a
  documented limit.
- **Private-registry support is npm and PyPI.** Routing is by scope or name
  prefix; a routed name never falls back to the public registry, and a
  dependency-confusion probe is one unauthenticated lookup. Registries that
  expose only an HTML simple index are refused rather than scraped, and
  metadata a simple index cannot answer (maintainers, license, repository) is
  reported as `not checked`.

## Development

```sh
cargo test                              # unit + end-to-end suite
cargo test signals::                    # one module
cargo test --test cli fresh_package     # one end-to-end case
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```

Tests never touch the public registry: `tests/cli.rs` starts a local HTTP server
and points the binary at it through `DEPVET_*_BASE` variables, with the cache
disabled except in cache tests.

The standalone `fuzz/` crate is a separate Cargo workspace (not built by normal
`cargo test`) and uses a narrow optional `fuzz-api` feature. With a nightly
toolchain and `cargo-fuzz`, run a target from that directory:

```sh
cd fuzz
cargo fuzz run lockfile_parse -- -max_total_time=600 -max_len=65536
```

See `fuzz/README.md` for all nine targets and the committed seed corpus. The
weekly `fuzz` workflow is non-required and uploads crash artifacts on failure.

Enable the tracked hooks once per clone:

```sh
git config core.hooksPath .githooks
```

`pre-commit` vets staged lockfiles (`lock --base HEAD`; full `audit` for a newly
added file; blocks on exit 2/3). `pre-push` runs fmt, clippy, the full test
suite, then the workflow and MCP self-scans.

The CI `dogfood` job runs `dep-vet audit Cargo.lock`, scans every hand-written
workflow, and scans the MCP configs on every push. The generated
`release.yml` is printed to the step summary instead of failing the job.

### Layout

<details>
<summary>File layout</summary>

| File | Owns |
|---|---|
| `src/cli.rs` | clap surface |
| `src/model.rs` | specs, severity, findings, reports |
| `src/signals/` | the pure rule set: metadata in, findings out |
| `src/lockfile.rs` | lockfile parsing, git-ref diff, Maven tree text |
| `src/plan.rs`, `src/maven_plan.rs` | npm and Maven tree resolution |
| `src/registry.rs`, `src/pypi.rs`, `src/crates.rs` | npm, PyPI, crates.io clients |
| `src/go.rs`, `src/jsr.rs`, `src/rubygems.rs`, `src/nuget.rs`, `src/maven.rs`, `src/composer.rs`, `src/pubdev.rs` | other ecosystem clients |
| `src/osv.rs`, `src/exploit.rs` | advisories, EPSS, CISA KEV |
| `src/scorecard.rs`, `src/license.rs` | repository score, SPDX normalisation |
| `src/archive/`, `src/rules.rs`, `src/inspect.rs` | bounded archive extraction, source rules, release diff |
| `src/guard.rs`, `src/intent.rs`, `src/hook/`, `src/mcp.rs` | agent and CI surfaces |
| `src/workflows.rs`, `src/mcp_config.rs` | workflow and MCP config scans |
| `src/sbom.rs`, `src/sarif.rs` | inventory and code-scanning output |
| `src/http.rs`, `src/cache.rs`, `src/netpolicy.rs` | HTTP policy, cache, outbound URL checks |
| `src/fuzz_api.rs`, `fuzz/` | pure fuzz entry points and the standalone fuzz workspace |
| `src/report.rs`, `src/progress.rs` | rendering and the stderr progress bar |

</details>

## Roadmap

Maven version ranges and `LATEST`/`RELEASE` resolution, and JDK-based profile
activation (a JVM is not present). Those are the only unbuilt features; the
limits tables describe what registries publish, not missing work.

What is built and what is next lives in the
[wiki roadmap](https://github.com/nassih-yassine/Dep-Vet/wiki/Roadmap). Bugs and
feature requests go to the
[issue tracker](https://github.com/nassih-yassine/Dep-Vet/issues).

## License

MIT. Dep-Vet is not affiliated with npm, PyPI, crates.io, Go, JSR, RubyGems,
NuGet, Maven, Composer, pub.dev, OSV, FIRST, CISA, Google, OpenSSF, or Socket.

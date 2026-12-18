[← Back to README](README.md)

# Command reference

The install steps, exit codes, CI setup, and agent wiring live in [README.md](README.md); this page is the command-level detail.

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

[← Back to README](README.md)

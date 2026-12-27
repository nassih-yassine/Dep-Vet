# Changelog

## 1.11.0 — 2026-12-28

- **CI and release hardening.** Pull-request runs cancel superseded runs, and
  platform-independent checks (format, clippy, advisories, deny) run in a
  cached Linux job alongside the Ubuntu, macOS, and Windows test matrix.
  Python helper tests run on every OS, the npm package matrix runs on pull
  requests, release follow-up workflows only publish version tags, and every
  workflow job has a timeout.
- **Windows helper compatibility.** `scripts/cli-matrix.py` no longer assumes
  POSIX signals exist when timing out or stopping `watch`, and its tests cover
  the Windows signal layout.
- **Dependency and toolchain updates.** rusqlite 0.44, notify 9.0.1, tar
  0.4.47, zip 9.10.1, rustix 1.1.7, actions/cache 6.1.0, CodeQL upload-sarif
  4.39.7, and the Docker builder on Rust 1.100.

## 1.10.0 — 2026-12-18

- **Faster audits.** Downloads, advisory, and Scorecard lookups now overlap
  instead of running back to back, and npm provenance HEAD responses are
  cached, so repeated audits skip the metadata check.
- **Bounded `tree` depth.** `dep-vet tree` now defaults to one dependency level
  (`--depth 1`, with `--level` as an alias); `--depth all` or `--all` prints the
  full graph. Cargo's project root is counted as context rather than a level,
  so depth 1 still shows its direct dependencies.
- **Hardened input boundaries.** Hook stdin now checks the byte cap before
  UTF-8 decoding and treats invalid UTF-8 as could-not-check (deny under
  `--strict`, explicit note otherwise). Single-quoted backslashes no longer hide
  installs; Composer GitLab/Bitbucket repository paths are anchored; MCP
  configs check every URL and bracketed IPv6 loopback; git hook install and
  uninstall refuse symlinks, foreign hooks, and foreign `core.hooksPath`.
  Lockfile reads reject non-regular files and cap reads; deep node_modules
  graphs, long workflow lines, and multi-member gem decompression are bounded.
  JSONC stripping preserves UTF-8, and `at_ref` bounds `git show` output. Yarn
  `npm:` aliases resolve to the installed package, shell parsing preserves
  double-quoted backslashes and command substitutions, Windows environment
  lookups are case-insensitive, and hook installs preserve `core.hooksPath`
  whitespace and repository-local ownership. Corpus scripts report failed
  fetches and evaluator errors instead of treating them as clean results.
- **Shared parsing and configuration.** The shell tokenizer is shared by
  intent, MCP scanning, and hooks. A shared detailed lockfile entry point feeds
  flat audits and graph consumers. Environment configuration is read through
  one `Settings` snapshot installed by `main`; the removed unsafe `set_var`
  global flags are passed explicitly to hook children. Ecosystem audits now
  share one registry-trait path driven by `Profile`.
- **Smaller README, focused reference pages.** Command details, configuration,
  troubleshooting, and contributor notes moved to `COMMANDS.md`,
  `CONFIGURATION.md`, `TROUBLESHOOTING.md`, and `CONTRIBUTING.md`; the README
  keeps install, quick start, and exit codes up front.

## 1.9.0 — 2026-12-16

- **Package-manager cooldowns from `init`.** `dep-vet init --cooldown-days N`
  (1-365 days) emits each package manager's native release-age setting with
  the unit converted per tool: npm `min-release-age` (days), pnpm
  `minimumReleaseAge` (minutes), Yarn `npmMinimalAgeGate` (duration), Bun
  `install.minimumReleaseAge` (seconds), uv `exclude-newer` (duration), pip
  `PIP_UPLOADED_PRIOR_TO=PND`, Renovate `minimumReleaseAge` (duration), and a
  Dependabot `cooldown.default-days` snippet. Dry-run is the default; `--write`
  creates absent files and never overwrites or edits existing package-manager
  files, even with `--force` (their snippet is printed to merge manually).
  `uv.toml` is skipped when `pyproject.toml` exists so uv does not ignore
  `[tool.uv]`; pip and Dependabot stay print-only snippets. The generated
  `.depvet.toml` seeds the matching `min_release_age_days = N`, the starter
  template now documents that policy key, and the README documents
  `severity = "high"` for exit `2` plus the caveat that an aged package is not
  automatically safe.
- **Distribution packaging for agents and GitHub.** Added a root composite
  GitHub Action (`action.yml`) for path-based checks that verifies the release
  archive checksum and SLSA attestation before extracting the binary, derives a
  lock base from pull request/push events when omitted, and fails when no base
  is available. Added a Claude Code plugin and marketplace manifest, an Agent
  Skill, copy-paste MCP configs, `llms.txt`, Docker MCP catalog source copies,
  and a self-contained Dockerfile built with the `dist` profile. The Docker
  workflow now sets up QEMU/BuildKit with a GitHub cache, builds from source,
  and optionally mirrors to Docker Hub; the image is cosign/buildx-attested,
  not the release archive binary. MCP tools now expose titles and
  read-only/local annotations, and `dep-vet init` lists all eight tools and the
  hook install command. Existing pins remain at 1.9.0.
- **Empty npm ranges mean any version.** A `package.json` dependency range that
  is empty, whitespace-only, or has any empty `||` alternative (including
  `"||"` and `"1.x || "`) now resolves like `"*"`, matching npm semver.
  Malformed ranges still do not become wildcards, and exact keys, dist-tags,
  `x`, and `*` retain precedence.
- **Workspace skips are disclosed.** Human and JSON workspace reports list
  skipped directories that contain supported lockfiles (sorted, capped at 20
  with overflow in `notes`; the probe is bounded and does not follow symlinks),
  without changing the exit code. `audit --include-vendored` walks only
  `vendor` and `target`; `.git`, `node_modules`, and other generated trees stay
  skipped and disclosed. The JSON schema documents `skipped_directories`.
- **Readable cache-import errors.** `cache import` no longer repeats the OS
  cause in its error chain; the path and cause are printed once.
- **Standalone fuzzing.** Added the `fuzz/` Cargo workspace with nine bounded
  targets (lockfiles, archives, npm manifest/planning, registry JSON, cache
  bundles, dates/versions, install intents, workflows, and MCP configs),
  committed seed corpora, and a weekly non-required `fuzz` workflow that uploads
  crash artifacts. `fuzz-api` is optional and excluded from normal builds.
- **Security regression coverage and settings fix.** Added tests for URL
  normalization and ambiguous IPv4/IPv6 literals, userinfo redaction, redirect
  hop revalidation, bearer-token cache/error isolation, archive traversal,
  hard links, duplicates, truncation, and size lies, fix-argv metacharacters,
  workspace path replacement and output destinations, and hook settings. Hook
  settings now refuse to replace a read-only settings file and keep it intact.
- **npm alias specs in manifest vetting.** `audit package.json` (and MCP
  `vet_manifest`) resolves `npm:<real-package>@<range>` aliases, including
  scoped real packages and scoped alias keys, to the real registry package and
  audits that package and its transitive tree. Reports identify the real
  package and keep the alias key on the package and dependency edge; the alias
  key is never sent to the registry. Malformed aliases are explicit unresolved
  errors (exit `3`), never dropped or treated as wildcards. Empty npm ranges
  resolve like `"*"` while exact versions and dist-tags keep their precedence.
- **MCP prompts and resources.** `dep-vet mcp` now advertises two prompts
  (`vet-package-before-install`, `vet-install-command`) that guide an agent
  through the pre-install check with `vet_package`/`vet_command`, and two
  read-only documentation resources (`dep-vet://docs/exit-codes`,
  `dep-vet://docs/limits`). Adds `prompts/list`, `prompts/get`,
  `resources/list`, `resources/templates/list`, and `resources/read`; the
  initialize response advertises all three capabilities. No tools changed.
- **Hardening pass.** README installation examples pin `v1.8.0` installer URLs
  and a digest-pinned Docker image (moving tags are labelled separately), and
  the remote `img.shields.io` README badges are replaced with committed local
  SVGs. `dep-vet cache export` prints the compressed bundle SHA-256 and
  `cache import` warns that rows are producer-trusted offline evidence only,
  with an optional `--sha256 <hex>` transfer-integrity check before decoding.
  Expanded `cargo-deny` target coverage, property tests for cache bundles,
  workspace discovery and URL policy, and documented why reproducible builds
  are not currently claimed.

## 1.8.0 — 2026-12-16

- **Workspace audit.** `dep-vet audit .` discovers every supported lockfile
  under a directory, audits each file separately with per-file attribution in
  human and JSON output (`kind: "workspace"`), skips symlinks and generated
  dependency/build trees, bounds the walk, and takes the worst file exit code
  (an incomplete file still exits `3`, never hidden by a later clean one).
  Report output is staged atomically, keeps new files private while preserving
  an existing report's permissions, and refuses destinations that alias an
  input, pass through a symlinked directory, or are non-regular or read-only.
  Discovered lockfiles are parsed from the verified handle opened beneath the
  root, so a replacement symlink cannot redirect a workspace read. SARIF and
  baselines remain single-lockfile options and are refused for a workspace
  directory.
- **Distribution surfaces.** The README now routes terminal, installer, agent,
  CI, and lockfile readers from the first screen; `COMPARISON.md` explains the
  difference from `cargo-vet`, `cargo-deny`, `cargo-audit`, `npm audit`, Socket,
  and `vetdeps`; a guard demo and a 1280×640 social preview ship as assets; and
  `scripts/metrics.sh` records a weekly distribution snapshot with an offline
  contract test wired into CI. No scanner behavior changed.
- **Manifest vetting for npm.** `dep-vet audit package.json` reads declared
  dependency ranges and resolves their transitive tree through the bounded npm
  planner, audits every resolved version, and reports non-registry specs,
  resolution failures, and truncation as not checked (exit `3`). The human and
  JSON reports mark the result as a manifest preview, not a lockfile verdict,
  and `--baseline`/`-o` work on it like any other audit. MCP gains
  `vet_manifest` for a `package.json` inside the working directory.
- **Strict `--offline` and portable cache bundles.** `--offline` (or
  `DEPVET_OFFLINE=1`) never contacts the network: cached fresh and stale
  responses are used, cache misses and archives fail as not checked (exit `3`),
  stale advisories past the 24-hour cap are refused, missing offline advisory
  or dependency-confusion checks exit `3`, hooks preserve offline mode in their
  guard child, `fix --apply` is refused offline, and `--no-cache` conflicts
  with it. `dep-vet cache export <bundle.gz>` writes a versioned gzip bundle
  atomically and refuses cache storage/sidecars; `dep-vet cache import
  <bundle.gz>` merges one by newest `fetched_at`, with size, entry-count,
  format, version, and timestamp bounds; imported rows live in a separate table
  that only offline mode reads, keeping the origin cache schema and older
  binaries compatible. Corrected the v1.3.0 build note: source installs need a
  working C toolchain. Documented that npm publishing is
  OIDC-only and that cache bundles carry unsigned, unverified response bodies;
  they are imported only from trusted sources and are never used as online
  registry evidence.

## 1.7.0 — 2026-12-16

- **Polished human output.** `FORCE_COLOR=0` and `FORCE_COLOR=false` now
  disable ANSI colors; `--ascii` and `DEPVET_ASCII=1` (or a non-UTF-8 locale
  or `TERM=dumb`) fall back to ASCII symbols in human reports and the audit
  progress bar; overlong package labels are truncated in the tree table and
  long evidence links wrap with an indented continuation.
- **Smaller CLI cleanups.** `--config` is described as the config file instead
  of an allowlist; `dep-vet help` prints the same grouped index as
  `dep-vet --help`; the unused `HttpClient::head` helper is gone.
- **A malicious OSV record is a HIGH finding, not an advisory.** `MAL-` ids
  (and records that alias one) become `known-malicious` with removal advice;
  `fix` never plans an upgrade out of one, and a routed private name
  cross-references the public record instead of trusting it.
- **Metadata alerts come from the packument already fetched.** Remote or
  floating dependency specs, an npm shrinkwrap, and a manifest whose name or
  version disagrees with its registry entry are findings, each citing the
  registry URL.
- **Allow entries can expire and pin a version.** `expires = "YYYY-MM-DD"` and
  `version = "x.y.z"` on `[[allow]]`; an expired entry stops matching (the
  finding returns) and is disclosed, and a baseline older than a year is
  warned about.
- **`[policy] min_release_age_days` waits out brand-new releases.** It warns
  while the audited version is younger than N days, says `not checked` when
  the release time is unknown, and never gates a security upgrade.
- **The workflow scanner covers more GitHub Actions footguns.** Bot-condition
  gates, more injection fields (with contains/startsWith/endsWith exemptions),
  `ACTIONS_ALLOW_UNSECURE_COMMANDS`, unpinned container/service images,
  hardcoded container credentials, `toJSON(secrets)`, privileged
  `$GITHUB_ENV` writes, `issue_comment` checkouts, local actions after a PR
  checkout (`--allow-unsafe-pr-checkout` opts out) and `contains()` identity
  gates.
- **Gemini, OpenCode and Codex MCP configs are scanned too.** Gemini's
  `httpUrl`, OpenCode's array `command` with an environment map (disabled
  servers skipped), and Codex's TOML `[mcp_servers.*]`; a
  `bearer_token_env_var` reference is never flagged.
- **`dep-vet instructions` scans agent instruction files.** AGENTS.md,
  CLAUDE.md, GEMINI.md, `.cursor/rules` and `.claude/settings.json` hook
  commands, decoding invisible Unicode tag text and disclosing that the
  injection phrase list is narrow.
- **Lockfile hashes reach the SBOM.** Hashes are parsed from every format that
  records them, components carry dev/optional scope, and SBOMs emit dependency
  relationships for every graph-capable format.
- **`dep-vet outdated` lists what a lockfile is behind.** Current → latest with
  the bump class, the advisory-fixed version kept separate, deprecation, and a
  vulnerable-first sort; `--check` exits 1 when anything is behind and 3 when a
  package cannot be checked.
- **Review fixes for phase 1.** Instruction and hook-command findings redact
  flags, assignments, bearer headers and URL secrets; instruction scans skip
  symlinks; a routed private name stays a cross-reference even when
  `probe_public = false` (explicit `PackageMeta.routed`); confirmed malware
  suppresses upgrade advice everywhere while a private cross-reference keeps
  real fixes; uv marker versions resolve to their exact locked package; SBOMs
  keep local project-root edges, emit optional scope, and deduplicate
  CycloneDX `dependsOn`; later raw workflow field uses are no longer hidden by
  an exempt `contains()`; hook installers replace a strictness change and
  remove both variants; project installs no longer require `HOME`; `outdated`
  ranks exit 3 over 1, normalizes gem platform versions, keeps stale-cache
  warnings, and does not mark a routed name vulnerable from a public `MAL-`.
- **Hooks for Cursor, Codex and OpenCode.** `hook install` now writes Cursor's
  fail-closed `beforeShellExecution` JSON, Codex's `PreToolUse` handler, and a
  marked OpenCode plugin alongside Claude and git; a malformed existing config
  is refused and a plugin file dep-vet did not write is never replaced.

- **CLI dead ends closed.** `watch` validates the lockfile and ends with exit
  `3` before printing "watching" when the first audit fails; later failures
  say "audit failed; still watching". `lock` defaults to `origin/HEAD` (or
  `HEAD`) instead of hard-coding `main`, and a missing ref names the ref with
  `git fetch` / `--base` advice. `tree`, `sbom`, and `watch` share one nearest
  lockfile resolver over every supported format. A missing default
  `.github/workflows` directory is exit `0` ("nothing to scan"); explicit
  missing paths stay exit `3`.
- **Help and error wording match the code.** Top-level `--help` prints value
  names, possible values, and `-V, --version`; subcommand help no longer
  advertises `--fail-on`, `--jobs`, or `--no-local` where they do nothing;
  `hook install`/`uninstall` name both `claude` and `git`; `inspect` without a
  version says what to pass, an unknown ecosystem lists the accepted names,
  and an empty version says it is empty.
- **Both scans state their scope.** Workflow and MCP config reports carry
  `not_checked` in JSON and a `scope:` footer in human output (text pass only;
  workflow semantics are not evaluated; MCP servers are never started).
- **CI and release automation.** The reusable workflow caches
  `~/.cache/dep-vet`; `server.json` stays at the crate version (`1.7.0`).
  The weekly seed guard compares name sets rather than line positions, so
  download-order churn no longer fails the refresh before its PR opens.
- **Trust fixes from the repo scan.** The first-run hint now shows
  `guard --check -- npm install x` (without `--check` guard only parses and
  says so instead of printing a fake `INFO (exit 3)` verdict); incomplete
  reports are labelled `INCOMPLETE`, not `INFO`; `-o` writes a human report
  without ANSI escapes; missing, directory, and manifest paths get path errors
  instead of "unsupported lockfile", and the OS cause is no longer printed
  twice; the reusable workflow's opt-in SARIF upload runs in its own
  least-privilege job with `security-events: write`, which the old shared job
  could never receive; the input description that made the workflow invalid
  YAML is quoted. README's advisory-outage wording matches the code.
- **Yarn dialect detection no longer trusts `.yarnrc.yml` alone.** It reads
  `packageManager`, `yarnPath`, and the config file; conflicting, malformed, or
  missing-too-thin metadata skips the package with manual instructions instead
  of running `yarn up` (which Classic would treat as a project script).
  `vet_fix` over MCP uses the same detection, and Bun uses `--exact` so the
  manifest pin is exact.

## 1.6.0 — 2026-12-14

- **Review minors.** Dead finding ids left `KNOWN_FINDINGS`; the guard uses the
  shared verdict line; Windows `.cmd`/`.exe` installs are recognised; `-h` no
  longer counts as a secret header flag; the `dns` substring no longer
  mislabels a host; a project file cannot shrink `[inspect]` limits;
  `vet_lockfile` accepts `base` and fails loudly on a bad envelope.
- **`plan` bounds the frontier by work, not just by nodes.** It truncates to
  the remaining `MAX_NODES` room before fetching and fetches each name once per
  level, so a wide tree cannot issue thousands of requests or hold every
  packument at once.
- **MCP scanner paths cannot escape.** `scan_workflows` and `scan_mcp_config`
  skip symlinked entries, and their end-to-end and path-escape behaviour is
  tested.
- **The docs match the trust split.** The allow example names a finding, the
  routing section says a project file needs `--config`, the MCP tool list is
  complete, and the sample report shows the outage note and exit 1.
- **`--fail-on` decides what an advisory outage does.** The missing check is
  warning-level, not a hard exit: `--fail-on high` passes, the default fails.
- **`hook install git` writes at the repository root.** It resolves
  `git rev-parse --show-toplevel`, so running it from a subdirectory installs
  where git looks, and a dry run creates no directory.
- **`--help` lists `fix` and the global options** instead of hiding them.
- **The hook no longer loses an install past the command cap.** A command cut
  at 65,536 bytes is could-not-check (the child cannot see the cut), and
  non-strict fail-open always carries a `systemMessage`.
- **`guard` exits 3 when the advisory source is down.** An outage is an
  incomplete check, not a clean allow; the human report lists `not checked`.
- **Windows refusals read as refusals.** The transport-cause matcher now
  recognises Windows' "actively refused" wording and DNS "No such host"; the
  CI test uses a fixed privileged port so a mock registry cannot take it.
- **`dep-vet hook install git` writes the repository gate.** It creates
  executable `.githooks/pre-commit` (lock diff against `HEAD`) and `pre-push`
  (full audit) scripts; `--write` also sets `core.hooksPath`, a dry run prints
  the command instead.
- **Three more MCP tools.** `vet_lockfile` audits a whole lockfile with the
  `audit` envelope; `scan_workflows` and `scan_mcp_config` run the two scanners.
  Paths must stay inside the working directory (except `scan_mcp_config` with
  `user: true`). An incomplete check sets `isError`.
- **One verdict line and one JSON envelope.** Every human report ends with
  `<VERDICT> (exit N) · counts`, and every JSON report has a `kind`
  (`package`, `audit`, or `lock`); a single package is also exposed as a
  one-element `packages[]`. The flattened package fields stay for older
  consumers, so this is additive for them.
- **`--help` groups the commands.** Ecosystems, lockfiles, automation, and
  maintenance are separate sections, and each subcommand's help lists the
  globals once under `Global options`.
- **Transport errors name a cause.** A refused port reads `connection refused
  (the host is not listening)` instead of `os error 111`.
- **An advisory outage is `not checked`, not a finding.** OSV unreachable, or
  exploit data missing, now appears under `not checked` with the reason in the
  JSON `notes` array; the run still exits 1.
- **Each message prints once and lines fit 80 columns.** The stderr copy of
  the unofficial-registry banner is gone, two advisories fixed in the same
  release produce one action, and finding detail wraps at 80 columns.
- **`plan` fetches each frontier in parallel** through the worker pool;
  conflicts still resolve in queue order, so the tree is deterministic.
- **`audit` reads the lockfile once.** The dependency graph reuses the body
  already parsed instead of reading and parsing the file again.
- **Workspace links resolve to the package they point at.** `tree` no longer
  reports a workspace dependency as "not in the lockfile" or leaves its real
  entry orphaned.
- **A `plan` tree prints each package once.** The root is no longer counted as
  its own direct dependency, so direct subtrees are not repeated and the
  `direct` count excludes the root.
- **`plan` reads npm range syntax.** Space-separated comparators, hyphen
  ranges, `x` wildcards, and a bare `1.2` (1.2.x, not `^1.2`) resolve instead of
  failing or selecting the wrong line.
- **A pinned Maven version no longer rewrites the project's history.** The
  latest release, previous release, and recent-release count come from the
  artifact's unfiltered history; first-published already did.
- **Coverage gaps and outages are different findings.** `advisory-coverage-missing`
  says OSV does not cover the ecosystem; an outage is a `not checked` entry, not
  a finding. An allowlist entry for the coverage gap no longer hides the outage.
- **A remembered 404 is never served as stale data.** After the 300 s negative
  TTL expired, a transient network failure could hand the cache marker back as
  a body.
- **An MCP summary cuts on a character boundary.** A multibyte advisory summary
  longer than 20 KB used to panic the server instead of answering the client.

- **A same-version tarball swap is a new dependency.** The lockfile diff now
  compares the resolved URL and integrity as well as `name@version`, so
  re-published bytes are audited again. An npm entry whose `name` disagrees
  with the package in its `resolved` tarball is reported as not audited
  instead of being vetted under the wrong name.

- **The hook passes the CA bundle and explains a fail-open.**
  `DEPVET_CA_BUNDLE` reaches the child audit, and a non-strict allow after
  exit 3 carries a `systemMessage` saying it could not check.
- **The MCP scan sees a secret in a command line, a header, or a URL.**
  `--token` inside a single `command` string, `--header "X-Api-Key: …"`, and
  credentials in a URL now raise `mcp-plaintext-secret`, with the value
  redacted.
- **A project `.depvet.toml` cannot silence, disable, or route.** `[[allow]]`
  entries must name a finding, and `[inspect] disabled_rules` plus
  `[[registries]]` are honoured only from `--config` or
  `~/.config/dep-vet/`. The hook reads user-level config only unless
  `DEPVET_HOOK_TRUST_PROJECT_CONFIG=1`.
- **Subshells and path-qualified installs are noted, not passed.** An install
  inside `$(…)`, backticks, or `( … )`, and a binary invoked as
  `/usr/bin/npm`, now makes the guard exit 3 with a note instead of reading as
  "nothing to install".
- **An oversized hook request is not an allow.** stdin past the 1 MiB cap is
  treated as could-not-check: denied under `--strict` instead of reading as
  "nothing to install".


- **The README leads with install and a 30-second quickstart** instead of
  burying them under the explanation, exit codes are a top-level section,
  and SECURITY.md's outbound-host list is complete (pub.dev was missing)
  and pinned by a test so it cannot drift again. No behaviour change.

- **Scans stop missing what a hostile package can hide.** Multi-member gzip
  archives are fully read, registry-supplied attestation and NuGet page URLs go
  through the outbound policy, proxy environment variables can no longer bypass
  the DNS filter, and a PyPI confusion probe asks public PyPI instead of a
  configured mirror. Lock entries without a version are reported as `3` instead
  of being dropped, a `uv.lock` private index is skipped like a private Cargo
  registry, and a fully yanked release is no longer offered as latest.

- **Credentials are redacted on every error path.** `PolicyError` and
  `RegistryError` keep the host but drop userinfo, and a `DEPVET_*_BASE` value
  with embedded credentials is rejected.

- **One audit deadline, bounded parsing.** Audit network work shares a
  120-second budget, OSV detail fetches and download chunks run on the worker
  pool, and packument fetch/parse/inspect is limited to three at a time.

- **Rules and config scans cover more evasions.** `Function(`, `.constructor`,
  `vm`, `node:` specifiers, Python `os.system`/`os.popen`, decode-then-eval,
  single-quoted `on:`, block-list `runs-on:`, `/bin/bash` pipes, whole-block
  download-then-execute, shell-wrapper MCP launchers, and stricter Docker/npm
  pin checks are all reported. `hook claude` answers before override checks, and
  a closed stdout pipe no longer panics.

- **SARIF reaches GitHub code scanning with the right severity.** Rules now carry
  `security-severity`, so a HIGH finding annotates as High instead of Medium, and
  the reusable workflow uploads the report when the caller sets
  `upload_sarif: true` and grants `security-events: write`. Opt-in, because the
  full-tree audit costs more than the lockfile diff.

- **`dep-vet init` adopts the tool in one command.** It prints a starter
  `.depvet.toml`, the pinned reusable-workflow caller, and a short agent
  instruction block; `--write` creates the first two and refuses to overwrite an
  existing file without `--force`. The agent block is printed rather than
  appended, because `AGENTS.md` and `CLAUDE.md` belong to the repository.

- **`vet_fix` answers an agent's next question.** The MCP server had a verdict
  and no remediation: an agent that honoured a HIGH finding had to guess the
  command. `vet_fix` takes the same package arguments as `vet_package` and
  returns the target version plus the exact-pin update command, or says plainly
  that no lockfile-only command exists for that ecosystem.

- **A finding is baselined only when the baseline accepted it.** The verdict used
  to trust a detail string, so an advisory summary beginning "known from
  baseline" silenced its own HIGH finding and exited `0`.
- **A padded `.gem` cannot hide its own code.** More outer entries than the cap
  now discloses a partial scan, and a gem whose `data.tar.gz` was never reached
  says so instead of reporting clean.
- **A regex literal cannot blank a JavaScript file.** `/` after a control
  statement's `)` is read as a regex, and an unterminated block comment no longer
  hides the rest of the file.

- **The README leads with what it checks.** A five-row table answers "is this
  worth running" before the long explanation, the supported-lockfile table names
  every accepted file, and the claims that had drifted are corrected: no C
  toolchain is not true, `fix --apply` does run your package manager, SARIF uses
  `exitCode`, and `--format` is not audit-only.

- **The unsupported-lockfile error names every format it accepts** instead of
  four of them, and the list is built from the same table `detect` reads, so a
  new parser cannot ship unlisted.

- **TLS trust follows the machine.** Fetches verify against the OS trust store,
  so a corporate TLS-inspecting proxy works without flags. `DEPVET_CA_BUNDLE`
  replaces it with a PEM bundle (include the public roots) and `SSL_CERT_FILE`
  is honoured when it is unset; a bundle that cannot be read fails the check and
  leaves the client trusting nothing, never the bundled roots. Verification
  still cannot be disabled.

- **`man` is readable on a terminal.** It prints the manual text; piping it
  still produces roff for `man -l -`, and `--roff` forces the source.

- **`tree` reads every lockfile that records edges.** Cargo.lock (workspace
  roots, exact or unambiguous versions), yarn classic, composer.lock,
  poetry.lock, uv.lock, packages.lock.json, and Gemfile.lock. go.mod and
  gradle.lockfile record no edges and are refused explicitly. JSON and human
  output keep their shape.

- **Non-registry dependencies are noted, not audited as registry packages.**
  `git+`, `file:`, `link:`, `workspace:`, `github:`, and local paths in npm,
  yarn, and bun locks are reported as not audited, so no fake purl reaches the
  SBOM and no public package is audited under their name.
- **Windows hook paths that cannot be quoted safely are refused** (`%`, `!`,
  `^`, `"`, trailing `\`) instead of written broken.
- **`mcp-config` dedupes scans by real path**, so running it under `$HOME` no
  longer reports the same file twice.

- **`diff` compares files inside the archive root**, not full paths. A routine
  PyPI/crates/Go bump no longer reports every file as both added and removed.
- **`-o` and `--write-baseline` refuse a symlink that points at the lockfile.**
  The check now canonicalizes both sides, so a link cannot destroy the input.
- **`watch` ignores read events**, so the audit's own read of the lockfile no
  longer re-triggers it forever.
- **`mcp-config` scans project-scoped servers** under `projects.*.mcpServers`
  in `~/.claude.json`, where `claude mcp add -s local` writes them.
- **`license` is always present in JSON**, `null` when the registry has none,
  matching the shipped schema.
- **Sigstore crates moved to 0.18.0 together.**

- **Maven root management interpolates its own properties**, and an inherited
  dependency re-declared by the child no longer shows a phantom conflict.
- **`inspect` refuses a routed PyPI name** instead of sending it to pypi.org:
  private-index archive inspection is not implemented, and the name never
  leaves the machine.
- **The printed Go fix carries the `v`**, matching the command `fix --apply`
  runs.
- **The audit header counts only rows with findings**, so clean rows no longer
  add ``info`` to the summary.
- **`npx --package=pkg cmd` audits `pkg` only**, not the command token.
- **Yarn's lockfile marker requires a selector line**, not any line ending in
  a colon.

- **A report can no longer overwrite its own lockfile.** `audit -o`,
  `--write-baseline`, and `sbom -o` refuse a destination equal to the input.
- **Garbage lockfiles are not clean.** `yarn.lock`, `pnpm-lock.yaml`,
  `Gemfile.lock`, `go.mod`, `gradle.lockfile`, `composer.lock`, and
  `packages.lock.json` must contain a format marker; an empty file with the
  wrong content errors instead of reporting "no packages, INFO".
- **`fix` reports packages it could not check and exits 3**, and prints
  `go get pkg@vX.Y.Z` (Go rejects the version without the `v`).
- **An allowed typosquat no longer hides an advisory upgrade.** The replacement
  is dropped, the version fix stays.
- **Maven:** parent `<dependencies>` are inherited, a child's
  `dependencyManagement` wins, and the root's management applies to transitive
  dependencies. A deeply nested POM errors instead of overflowing the stack.
- **`inspect` uses the private-registry route** for a routed package instead
  of querying the public registry for the same name.
- **`guard` exits 3 when an install-like command was not parsed**, even beside
  a clean package; `npx --package=pkg` and `-ppkg` are audited.
- **pip continuations are flushed**, Poetry matches the PyPI host exactly, and
  Cargo requires a strict crates.io source URL.
- **baseline entries written before 1.5** treat a missing severity as INFO, so
  an escalation resurfaces.
- **Version ordering:** PEP 440 epochs are respected and numeric prereleases
  compare numerically (`rc10 > rc3`).
- **Security:** credential errors redact the token, hook installs print only
  changed lines, settings writes are owner-only and refuse a symlinked
  directory, and the gem reader honours the entry cap.
- **`cache verify` no longer calls a zero-byte database healthy**, and errors
  show their context chain (`{error:#}`) instead of just the outer message.

- **A clean audit no longer prints one row per package.** The table lists
  packages with findings; the counts line still totals everything, and
  `--verbose` restores the full list. `lock` always lists its new packages,
  because those are the answer.

- **`fix` ignores findings you allowed.** It planned a replacement for a
  typosquat that `.depvet.toml` (or a baseline) had already accepted, so
  `fix Cargo.lock` on dep-vet's own tree offered to swap `unarray` for
  `ndarray`. Accepted findings now produce no plan entry.

## 1.5.0 — 2026-12-12

- **The human report answers first.** A single package now opens with
  `name@version · ecosystem`, the verdict and a finding count on the next line,
  then a rule and the metadata. `audit` prints a table (package, verdict,
  finding count, fix) instead of one line per package, and `--verbose` shows
  every package's detail block. Advice ends with a pasteable command for the
  ecosystem. The wordmark is gone from reports; it stays out of `--help` too.

- **`fix` targets the version that closes every advisory.** It used to take the
  lowest fixed version in the union, so `lodash 4.17.15 -> 4.17.19` claimed five
  advisories while leaving four open. The target is now the highest of each
  advisory's own lowest fix, and `audit` shows the same version.

- **`fix` replaces a lookalike instead of upgrading it.** For `crossenv` it now
  prints `replace with cross-env` instead of `no fixed version published` and
  never emits an update command for the imposter.

- **Two installed versions of one package get two entries.** The old dedup kept
  only the first, leaving the second copy unfixed.

- **A failed `fix --apply` command exits 3.** It could exit 0 when the re-audit
  came back clean for a low-severity finding, reporting success after doing
  nothing.

- **pip-compile files audit cleanly.** Line continuations no longer poison the
  version, and `--hash=`, `-r`, `-c`, and index options are notes rather than
  "cannot check" errors.

- **Private Cargo and Poetry registries are skipped, not queried as public.**
  A corporate mirror audited against crates.io can return a clean verdict for a
  different artifact; it is now reported as not auditable.

- **A `pubspec.lock` with Unicode indentation is an error, not a panic.**

- **`lock --base` ignores skips already present on the base.** A pre-existing git
  dependency no longer makes every run exit 3.

- **Baselined findings pass `--fail-on info`, and an escalation resurfaces.** A
  finding that got worse since the baseline was written is new information.
  Allowed findings are no longer baked into the baseline.

- **A clean tree says what it did not check**, instead of only the per-package
  detail block doing so.

- **`completions` no longer panics on a closed pipe.** bash/fish/PowerShell
  output exceeds a pipe buffer, and `| head` exited 101.

- **The cache directory must be absolute.** `DEPVET_CACHE_DIR=""` could make
  `cache clear` delete `./http-cache.db`; sidecar paths no longer go through a
  lossy `display()`.

- **First contact is three commands, not a 28-line banner.** `--help` leads with
  usage; a bare invocation prints a short start list and points at `--help`.

- **An unreachable advisory service exits 1, not 0.** It is shown as a WARN, so
  an incomplete report cannot pass the default CI gate.

## 1.4.0 — 2026-12-12

- **Releases carry a CycloneDX SBOM.** `sbom.yml` runs after a successful
  Release, generates `dep-vet.cdx.json` from the tagged tree, refuses to publish
  a stub, attests the file, and attaches it to the GitHub release.

- **`dep-vet completions <shell>` and `dep-vet man`.** Completion scripts for
  bash, zsh, fish, elvish, and PowerShell, and the roff man page, are printed
  from the binary, so a package does not need to ship a second artifact. A
  closed pipe (`dep-vet man | head`) exits 0 instead of reporting a tool error.

- **Known-malicious corpus tests.** `tests/corpus.rs` pins the shapes that must
  stay flagged: documented and one-edit typosquats, and install hooks that fetch
  and run a script or eval a base64 blob on a fresh package. It also records the
  heuristic's known false positive (`ndarray` → `isarray`) rather than hiding
  it.

- **Workspace guidance.** README documents that one invocation reads one
  lockfile, with a loop that preserves the worst exit code, and notes that pnpm
  keeps one root lockfile.

## 1.3.0 — 2026-12-12

- **npm publishes only through trusted publishing.** The long-lived
  `NPM_TOKEN` branch is gone; 1.1.0 through 1.2.0 were published with OIDC, so
  there is no reason to keep a stealable credential in the workflow.

- **The benchmark can record peak memory.** `DEPVET_BENCH_MEMORY=1` adds one
  cold run under GNU `/usr/bin/time -v`. It is opt-in because it doubles the
  cold cost, and it prints `unavailable` instead of inventing a number.

- **A repository's registry route must name the package exactly.** Plain
  `match` patterns were applied as prefixes everywhere, so a pull request could
  declare `match = "lod"` and route `lodash` to a host it controls, replacing
  the metadata the audit trusts. Prefix matching now applies only to the
  per-user file; a project file matches exact names.

- **Site-local IPv6 (`fec0::/10`) is no longer treated as public**, and the
  archive-limit ceiling a `.depvet.toml` may set is lowered (256 MiB
  decompressed, 512 MiB total, 128 MiB per file) so a checked-in config cannot
  turn `inspect` into a memory bomb.

- **The dogfood job evaluates the base revision's policy.** `ci.yml` audited
  `Cargo.lock` with the pull request's own `.depvet.toml`, so a PR could
  allowlist the finding it introduced. It now restores the base file first, and
  both workflows remove the path before writing so a committed symlink cannot
  redirect the write.

- **`dep-vet cache info|verify|clear`.** The cache had no way to see what it
  holds or remove it without finding the platform path by hand. `info` prints
  path, size, entry count, age range, and TTL; `verify` runs SQLite's integrity
  check and exits 3 when the database is unusable; `clear` deletes the database
  and its WAL sidecars. The cache stays optional: clearing it only costs a
  refetch.

- **README images are local.** The nine `shields.io`/`glama.ai` images are
  gone; the remaining badges are SVGs committed in `.github/badges`, so opening
  the README no longer fetches anything from a third party. The live version
  badges were dropped rather than kept as remote images.

- **The audit JSON has a committed schema.** `schema/report.schema.json`
  documents the shape and `tests/schema.rs` fails if the schema and the sample
  report drift, so a new field cannot land undocumented. The stability rule is
  stated: fields are added, never removed or renamed within a major version.

- **Property tests cover the untrusted parsers.** Arbitrary strings now drive
  every lockfile parser, `.depvet.toml`, archive entry paths, and URL policy.
  The invariants: never panic, never accept an absolute or `..` archive path,
  and never accept a non-https or credential-bearing URL without an explicit
  override.

- **README documents the build floor and release targets.** Rust 1.91
  (edition 2024), a working C toolchain (`libsqlite3-sys` builds bundled SQLite
  and `ring` builds assembly with `cc`), and a table of the seven released
  targets. OpenSSL is not required.

- **The reusable action verifies what it installs.** It used to pipe a
  downloaded installer into `sh`. It now downloads the musl archive, checks its
  SLSA attestation with `gh attestation verify` against this repository and the
  requested tag, and only then runs the binary; a missing release or failed
  verification falls back to `cargo install --locked` at the same ref.

- **CI runs `cargo deny`.** `deny.toml` pins the licence allow list to what the
  graph actually uses, denies wildcard dependencies, unknown registries and git
  sources, and bans a second TLS stack (`openssl`, `native-tls`).

- **`fix --apply` no longer runs package scripts on Yarn or Bun.** Yarn 1 and
  Yarn 2+ were given the same `yarn up` command; Yarn 1 has no `up` and treats
  it as `yarn run up`, so a project script of that name would have executed.
  Classic is now detected by the absence of `.yarnrc.yml` and runs
  `yarn upgrade --ignore-scripts`; Berry runs `yarn up --mode=skip-build`.
  Bun now gets `--lockfile-only --ignore-scripts`, and Composer adds
  `--no-plugins --no-install`. Package names and versions from a lockfile are
  rejected before they reach argv if they are option-shaped or contain
  whitespace. `0.x` minor jumps (0.9 to 0.10) now count as major.

- **`go get` is documented as the exception.** It rewrites `go.mod` and
  downloads modules; it is not lockfile-only, and the code comment no longer
  claims every planned command is.

- **Pub (Dart and Flutter) support.** `dep-vet pub http@1.2.2` reads
  `pub.dev`'s package document and publisher endpoint, and `audit`/`sbom`/MCP
  accept `pubspec.lock`. Hosted entries are audited; `git`, `path`, and `sdk`
  entries are reported as not auditable instead of silently skipped. The report
  marks execution, downloads, and license as `not checked`, and a failed
  publisher lookup says maintainers are unknown rather than listing none.

## 1.2.0 — 2026-12-11

- **Audits overlap their two network phases.** Advisories (OSV) and download
  counts (npm) ran back to back before any package work started, which was
  measured at roughly ten seconds of dead time on a large lockfile. They are
  independent requests, so they now run concurrently.

- **Scoped npm packages are fetched in parallel.** npm's bulk downloads
  endpoint rejects scoped names, so they were requested one at a time — 52
  sequential round trips on one real tree. They now go through a six-way pool.

- **Baselined findings stay visible.** They rendered as a bare `INFO` with no
  evidence, because the tree report only printed detail blocks above INFO. They
  now carry a `[BASELINED]` label and their evidence, so the baseline cannot act
  as a silent allowlist.

## 1.1.1 — 2026-12-11

- **Re-release of 1.1.0.** npm accepted `1.1.0` (provenance and metadata
  present) but its tarball returned 404 within minutes, so `npx` and `npm i`
  could not fetch it. Same code, new patch version.

## 1.1.0 — 2026-12-11

- **`dep-vet audit --write-baseline` and `--baseline`.** Record today's findings
  once, then fail only on new ones. Known findings stay visible with a
  `known from baseline:` prefix and their evidence. The match is strict:
  package, version, rule and evidence digest must all agree, so a version bump
  or a moved advisory URL re-surfaces the finding.

- **`dep-vet fix`** prints the exact update command each finding needs (and with
  `--apply` runs it, then re-audits). It delegates to the ecosystem's own
  resolver, so lockfiles stay valid; every npm/pnpm/composer command runs with
  install scripts disabled, so fixing never executes the hook the tool flagged.
  `--major` is required to cross a major version, and unsupported lockfiles are
  reported, never guessed at.

- **Faster audits.** Default concurrency is 16 instead of 8 (measured 29.7 s →
  7.5 s on a 317-package cold audit); 404 responses are negative-cached for five
  minutes instead of re-asked every run; typosquat scanning skips candidates
  whose length makes a two-edit match impossible; and lockfile diffs build the
  base set once instead of a linear scan per package.

## 1.0.1 — 2026-12-11

- **Dependency updates.** `owo-colors` 4.4.2, `sha2` 0.11.3, `toml` 1.2.3 and
  `zip` 9.9.0, plus `pin-project-lite` 0.2.19, `serde` 1.0.230 and
  `serde_json` 1.0.157 — moving off yanked releases (`pin-project-lite`
  0.2.18, `serde` 1.0.229) and the `serde_json` advisories
  RUSTSEC-2026-0649/0650/0659.

- **MSRV corrected from Rust 1.88 to 1.91.** The declared floor was below what
  the lockfile builds: `zip`/`aes` require 1.89 and `notify` 9 requires 1.91,
  so building on 1.88 would have failed despite the metadata. The crate now
  declares the compiler it actually needs.

- Documentation and package-metadata sync: npm keywords now cover all nine
  ecosystems (`go`, `nuget`, `rubygems`, `jsr` added, capped at 20); the
  ecosystem matrix matches the per-ecosystem signal profiles (Scorecard cells
  corrected); `SECURITY.md` examples quote the current release tag, and the
  pin-guard tests now cover `SECURITY.md` and the npm README. npm 1.0.0 still
  carries no provenance attestation (see 1.0.0 entry).

## 1.0.0 — 2026-12-01

- **npm 1.0.0 was published from a workstation, without provenance.** The
  `npm-publish` job failed with `ENEEDAUTH` again (account 2FA blocks trusted
  publishing, and the environment has no token). The package was rebuilt from
  the attested release assets with `scripts/build-npm-packages.py`, checksums
  and attestations verified, and published by hand as
  `@nassihyas/dep-vet@1.0.0`. Same binaries, no provenance attestation.

- **`plan maven` resolves multi-module reactors and profiles.** A local
  `<parent>` is read from its `relativePath` (default `../pom.xml`) before
  falling back to Central, `<modules>` are walked into an effective reactor,
  and internal dependencies resolve to the reactor version. `-P`/`--profiles`
  and `-D`/`--define` activate profiles by name and system property, plus OS
  family; JDK activation is reported `not checked` rather than guessed.

## 0.17.0 — 2026-11-26

- **npm 0.17.0 was published from a workstation, without provenance.** Trusted
  publishing is still blocked by account-level 2FA, and the `npm-publish`
  workflow failed with `ENEEDAUTH` because its environment has no token. The
  package was rebuilt from the attested release assets with
  `scripts/build-npm-packages.py` (checksums and attestations verified) and
  published by hand as `@nassihyas/dep-vet@0.17.0`. It runs the same binaries
  but carries no provenance attestation; `npx @nassihyas/dep-vet@0.17.0
  --version` reports the release. CI remains the intended path.

- **Security fixes from the pre-release review.** A repository `.npmrc` could
  expand `${VAR}` into a route URL and send CI tokens to its own host; project
  files are now parsed without environment expansion, and a project
  `registry=` is ignored. Only user-level configuration may point a route at a
  private address or set `probe_public = false`, so a pull request cannot widen
  that access or switch the check off. The confusion probe is pinned to the
  public registry and never cached (a mirror could otherwise answer 404 and
  silence it). Package names are no longer sent to the public downloads API
  when the default registry is a discovered private mirror, and the reusable
  workflow sets `DEPVET_NO_NPMRC=1` because only `.depvet.toml` is replaced
  from the base revision.

- **pip's index replaces PyPI for Python audits.** `PIP_INDEX_URL`,
  `PIP_EXTRA_INDEX_URL`, and `pip.conf` are read the way pip reads them; the
  primary index is used for every name and packages come from its PEP 691
  simple API, with extra indexes tried in order when a name is missing from the
  primary. `DEPVET_PYPI_BASE` still wins and `DEPVET_NO_PIP_CONFIG=1` disables
  discovery. The dependency-confusion probe is skipped for a general index (it
  proxies public names by design).

- **`.npmrc` scope routes are discovered.** `@scope:registry` from the user and
  project `.npmrc` is used after explicit `[[registries]]` configuration, and a
  private `registry=` becomes the default npm registry only when no
  `DEPVET_REGISTRY_BASE` exists. Tokens in `.npmrc` are never read; keep
  `auth = "env:VAR"` in `~/.config/dep-vet/registries.toml`. Disable with
  `DEPVET_NO_NPMRC=1`.

- **Private PyPI indexes.** `[[registries]]` with `ecosystem = "pypi"` routes
  a name prefix to a PEP 691 simple index. Versions, yank state, sdist-only and
  PEP 700 upload times come from that document; maintainers, license, and
  repository are `not checked` rather than guessed. The same dependency
  confusion probe applies, and a routed name never falls back to PyPI's JSON
  API.

- **Dependency confusion is detected for routed names.** After fetching a
  private package, dep-vet asks the public registry once whether the same name
  exists there. A public copy at the same or a higher version is HIGH, older
  versions only are WARN, and a failed probe is INFO, never silence. The probe
  sends no token and can be turned off per entry with `probe_public = false`
  for a registry that intentionally mirrors public packages.

- **Private npm registries.** `[[registries]]` in `.depvet.toml` routes a
  scope or name prefix to a company registry; `auth = "env:VAR"` is only read
  from `~/.config/dep-vet/registries.toml`, so a repository can route but never
  attach a token. A routed name never reaches the public registry, not even for
  a download count. The token is not cached, not reported, and dropped on
  redirects. Only the exact configured host may resolve to a private address.

- **`--jobs N` (or `DEPVET_JOBS`) sets how many packages are audited at
  once.** The default is the machine's cores capped at 8, `0` or a value above
  32 is exit `3`, and `--jobs` wins over the environment. A work queue replaces
  the old fixed batches of four, so a worker no longer idles behind the slowest
  package in a batch; output order still follows the sorted lockfile diff.
  Maven trees stay serial because Central answers a burst with `403`. The MCP
  lockfile diff and `guard` share the same pool. On the 1,090-package OWASP
  NodeGoat lockfile (i7-11800H, cold cache) a full audit drops from 118.26 s
  to 47.21 s at the default, 27.90 s at `--jobs 16`, and 21.88 s at `--jobs 32`,
  with the same 1,090 packages and 305 advisories. The bench script times
  `--jobs 4` against `--jobs 8`.

- **Bulk work is deduplicated within a run.** A tree that pins several
  versions of one package asks npm's download endpoint once, and concurrent
  workers asking about one repository share a single deps.dev scorecard lookup
  (`memo::LookupMemo`), memoised for the `Auditor` that `watch` and the MCP
  server reuse across reports. The HTTP cache opens in WAL
  with a five-second busy timeout so a second dep-vet process waits instead of
  failing with "database is locked".

- **`--fail-on warn|high` (and `info`) chooses what fails a run.** `audit`,
  `lock`, and the single-package checks now take a threshold: the
  default `warn` keeps today's `0`/`1`/`2` codes, `high` lets warnings pass
  with exit `0`, and `info` fails on any finding, because "we noticed
  something" is not "nothing found". JSON and SARIF reports carry the same
  effective `exit_code` as the process. Commands that own their exit code
  (`guard`, `hook`, `update`, `plan`, `tree`, `sbom`, `watch`, `inspect`,
  `diff`, `workflows`, `mcp-config`, `mcp`) reject the flag, even an explicit
  `--fail-on warn`, with exit `3` instead of silently ignoring it; `guard`'s
  hook contract is unchanged, and `3` is never folded into another code.

- **The docs' release pins are test-enforced.** README and
  `examples/github-action.yml` quoted `v0.16.0` while the reusable workflow
  already defaulted to `v0.16.1`, so a copied snippet installed an older
  binary. `tests/docs.rs` reads the workflow default and fails on any drift.

## 0.16.1 — 2026-11-25

- **npm was published from a workstation, without provenance.** The
  trusted-publishing step is still blocked by account-level 2FA and the
  `npm-publish` workflow had no token, so `@nassihyas/dep-vet@0.16.1` was built
  from the attested release assets and published by hand. It runs the same
  binaries, but it carries no provenance attestation. CI remains the intended
  path; this entry records the exception.

- **The MCP tools now describe their parameters.** Every `inputSchema` property
  carries a description, and the three tool descriptions state what the tool
  does and what it refuses, so an agent can choose between `vet_package`,
  `vet_command`, and `vet_lockfile_change` without guessing. Behaviour is
  unchanged; a test now fails if a parameter is added without a description.

- **Maven planning is bounded against hostile POMs.** Property interpolation
  stops at 64 KiB or 10,000 replacements and reports the dependency as
  unresolved ("property expansion too large") instead of growing without bound.
  Local POMs over 4 MiB are refused before parsing, and fetched POMs over 4 MiB
  are rejected before parsing, both as exit `3`.
- **The passive update hint is bounded to one short attempt.** It now uses its
  own 24-hour cache (the `update` command keeps 5 minutes), makes a single
  attempt with a 2-second end-to-end budget instead of the normal 20-second,
  three-try client, and remembers a failure for 6 hours. An offline machine
  pays the delay at most once per window and never blocks exit past the budget.
- **SECURITY.md now lists every outbound request, including the update hint.**
  The previous "nothing else" sentence was false: an interactive run also
  fetches the latest release from `api.github.com` once per 24 hours. The page
  now names the request, its user agent, what it reveals, when it is skipped,
  and both opt-outs (`DEPVET_NO_UPDATE_CHECK`, `NO_UPDATE_NOTIFIER`).

## 0.16.0 — 2026-11-25

- **`plan maven group:artifact@version` resolves a POM tree.** It fetches POMs
  from Maven Central, applies parent chains, properties, classifiers,
  exclusions, `dependencyManagement`, and imported BOMs, follows
  compile/runtime dependencies, and applies Maven's nearest-definition
  mediation. Profiles are never evaluated; ranges and `LATEST`/`RELEASE` are
  reported as unresolved; a missing POM or required edge exits `3`.
- **`plan maven ./pom.xml` reads a local project.** The same resolver builds the
  project's effective model (its parent and BOMs are fetched, the project itself
  is not) and walks its declared compile/runtime dependencies. A parent that
  exists only beside the project is reported as unresolved.
- **npm 0.16.0 was published from the release assets by hand.** Trusted
  publishing is still blocked until the npm account has account-level 2FA, and
  the CI token is empty. The upload was built and checksum/attestation-verified
  from the GitHub release, but a workstation upload carries no npm provenance
  attestation. This is the documented fallback, not the normal path.

## 0.15.0 — 2026-11-25

- **Publisher history covers every release where the registry names the
  publisher.** npm and crates.io reports now compare the current account
  against every prior publisher, not the last ten, and `publisher-changed` says
  either that the account has never published the package or when it last did.
  The list is deduplicated and capped at 1,000 names. Other ecosystems still
  expose only the immediately previous publisher.
- **The two scanners are safer and less silent.** `mcp-config` now accepts JSONC,
  scans per-user Claude/Cursor/Windsurf/VS Code/Cline configs with `--user`,
  reports unreadable server entries instead of dropping them, flags secrets in
  arguments and query strings, and redacts or escapes every value it prints.
  `workflows` pins Docker images by digest, scans `github-script` blocks, reports
  PR-target checkouts per job, catches process-substitution downloads, and adds
  WARN rules for persisted checkout credentials, `workflow_run` artifact
  downloads, self-hosted pull requests, `secrets: inherit`, and `$GITHUB_ENV`
  injection. The reusable Action now evaluates the base revision's
  `.depvet.toml`, so a pull request cannot loosen its own policy.
- **Old packuments no longer fail the whole audit.** Some real packages publish
  a non-string `scripts` value or a list under `repository`; the npm parser now
  keeps only string install hooks and reads the first repository URL instead of
  rejecting the package as unreadable.
- **Maven trees can be audited from Maven's own output.** `dep-vet audit
  maven-tree.txt` reads `mvn dependency:tree -DoutputFile=...` (or the copied
  log), audits every resolved `group:artifact:version` through the existing
  Maven path, and exits `3` on an unreadable line or an empty tree. Versions are
  Maven's decisions; dep-vet never resolves ranges or POM inheritance.
- **A reproducible real-world example lives in `examples/nodegoat`.** It pins
  OWASP NodeGoat at one commit, runs the package, workflow, archive, and tree
  checks, and records how to read the output, including an honest exit `3` when
  a lockfile references a version that no longer exists.
- **npm 0.15.0 was published from the release assets by hand.** Trusted
  publishing is still blocked until the npm account has account-level 2FA, and
  the CI token is empty. The upload was built and checksum/attestation-verified
  from the GitHub release, but a workstation upload carries no npm provenance
  attestation. This is the documented fallback, not the normal path.

## 0.14.0 — 2026-11-25

- **Advisories now say whether the vulnerability is exploited in practice.**
  OSV advisories with a CVE are checked against FIRST's EPSS scores and the CISA
  Known Exploited Vulnerabilities catalog. A KEV hit is a separate WARN
  `known-exploited` finding with the date added and ransomware use; EPSS appears
  as an evidence line with its percentile. Neither changes the advisory's
  severity, and EPSS alone never creates a finding. If either lookup fails, the
  advisory is still reported and one INFO `threat-data-unavailable` finding says
  the exploit check did not run. Both feeds are cached for 24 hours.
- **Repository scores come from OpenSSF Scorecard through deps.dev.** When a
  package declares a GitHub, GitLab, or Bitbucket repository, the report shows
  the overall score and the Maintained, Code-Review, Branch-Protection,
  Signed-Releases, and Dangerous-Workflow checks. A score below 5 becomes an
  INFO `low-scorecard` finding only when the same release also changed
  publisher. A missing score is `not checked`, never a clean 10.
- **GitHub Actions workflows are scanned for supply-chain risks.** The new
  `dep-vet workflows [path]` command checks `.github/workflows` (one file or a
  directory) without a YAML dependency. It flags action references that are not
  a full commit SHA, `pull_request_target` combined with a checkout of the PR
  head, attacker-controlled event fields inside `run:`, `permissions:
  write-all`, `curl`/`wget` piped into a shell, and secrets echoed to the log.
  Comments are ignored; a local `./` action is not flagged. Exit `1` for
  warnings, `2` for a HIGH finding, `3` when the path cannot be read. Findings
  name the file and line and are not package allowlist entries.
- **MCP configs are scanned, never started.** `dep-vet mcp-config` reads
  `.mcp.json`, `claude_desktop_config.json`, `.cursor/mcp.json`, and
  `.vscode/mcp.json` with `serde_json`, supports both `mcpServers` and
  `servers`, and reports network launchers, unpinned packages, literal secrets,
  non-https URLs, unknown fetch hosts, and text aimed at a model. Secret values
  are redacted; `${VAR}`, `op://`, and placeholders are not treated as secrets.
  Loopback `http` URLs are allowed. Malformed JSON and unreadable paths exit
  `3`; finding no config files is a clean, empty result.
- **npm 0.14.0 was published from the release assets by hand.** Trusted
  publishing is still blocked until the npm account has account-level 2FA, and
  the CI token is empty. The upload was built and checksum/attestation-verified
  from the GitHub release, but a workstation upload carries no npm provenance
  attestation. This is the documented fallback, not the normal path.
- **Install policy thresholds and license rules are configurable.** A new
  `[policy]` section in `.depvet.toml` accepts `min_age_days`,
  `min_weekly_downloads`, `require_provenance`, `max_advisory_severity`,
  `allowed_licenses`, `denied_licenses`, and `severity`. Violations become
  `policy-*` findings; a denied license is always HIGH. Licenses come from
  registry metadata, normalised to SPDX ids, and an unpublished or unreadable
  value is `not checked` instead of assumed allowed.

## 0.13.6 — 2026-11-24

- **Invisible characters and prompt-injection text are flagged.** `inspect` and
  `diff` now read every extracted text file, not just code, and report zero-width
  and bidi control characters (`TEXT-INVISIBLE-001`) plus phrases addressed to a
  model rather than a person (`TEXT-INJECTION-001`). Both are WARN with medium
  confidence, capped at five hits per archive, and can be disabled with
  `disabled_rules`. This closes the gap where a readme could hide text from a
  reviewer or instruct an agent reading the report.

## 0.13.5 — 2026-11-24

- **Findable on npm.** The package now carries search keywords (`security`,
  `supply-chain`, `dependency`, `vulnerability`, `advisory`, `cve`, `typosquat`,
  `scanner`, `audit`, `sast`, `devsecops`, `sbom`, `mcp`), a description that
  leads with the terms people search for, and a `bugs` URL. crates.io keywords
  swap `cli` for `vulnerability`.

## 0.13.4 — 2026-11-24

- **The crate is published from CI.** `cargo-publish.yml` runs on the Release
  workflow, checks out the tag, skips when crates.io already has the version,
  and publishes inside the `crates-io` environment.
- **Docs tell the truth about npm provenance.** No published npm version has an
  attestation, because npm blocks trusted publishers until the account has 2FA;
  `SECURITY.md` now says so instead of pointing at a version that cannot verify.
- **The container is tested before it is tagged.** The workflow builds amd64
  locally, runs `--version` and `--help` offline, and only then pushes the
  multi-arch index, so a broken image cannot take `latest`.
- **Linux packages are attested.** The eight package files get build provenance
  from `actions/attest-build-provenance`, matching the release archives.
- **`update` trusts only release URLs under this repository and re-asks GitHub
  after five minutes**, instead of printing any `html_url` the API returns and
  waiting a day for a fresh answer.

- **`dep-vet update`.** Reports the latest release, detects the install channel
  (Homebrew, Cargo, npm, Scoop, Docker, or a distro package) and prints the
  command that updates it. `--check` exits `1` for "newer available", `0` for
  current, and `3` when the check fails, so it can never be confused with a HIGH
  verdict.
- **One-line update hint.** Interactive runs print a single stderr line when a
  newer release exists, cached for 24 hours. Never in CI, machine output,
  hooks, MCP, guard, watch, or after a HIGH or failed check; opt out with
  `DEPVET_NO_UPDATE_CHECK=1` or `NO_UPDATE_NOTIFIER=1`.
- **Linux packages.** Every release now carries `.deb`, `.rpm`, `.apk`, and
  pacman packages for amd64 and arm64, built with nfpm from the attested musl
  binaries. They install one binary and contain no maintainer scripts.
- **AUR package.** `packaging/aur/PKGBUILD` builds `dep-vet-bin` from the same
  static binaries, so Arch users install without a Rust toolchain.

## 0.13.3 — 2026-11-24

- **npm publishes with provenance from CI.** `.github/workflows/npm-publish.yml`
  builds the package from the attested release assets and publishes with
  `--provenance`, then dogfoods the result: it installs the published version
  and requires `dep-vet inspect npm` to verify the signature. Trusted publishing
  (OIDC) is used when configured; a token in the protected `npm-publish`
  environment is the fallback.
- **Distribution now checks authenticity, not only integrity.** The npm build
  verifies every release archive with `gh attestation verify`, pinned to
  `release.yml` and the tag, in addition to the `.sha256` check. Docker does the
  same for both musl assets.
- **Docker is signed and digest-pinned.** The image is built for amd64 and arm64
  from a pinned distroless digest, carries buildx SBOM and provenance
  attestations, and is signed keyless with cosign by digest. `latest` only moves
  for stable tags, and the dispatch tag is validated before use.
- **The npm page has a readme.** The packed tarball now ships a readme, and the
  build fails when it is missing or too short, so the package page shows install
  and usage instead of a blank body. It lands on npm with 0.13.3.
- **npm package hardening.** Archive members are matched by exact basename with
  ambiguity treated as an error, the packed tarball is rejected unless every
  bundled binary is executable, the launcher restores the executable bit when
  npm drops it, and a three-OS workflow installs the packed tarball and runs it.

## 0.13.2 — 2026-11-23

- **Listed in the official MCP Registry.** `server.json` describes the stdio
  MCP server (`npx @nassihyas/dep-vet mcp`) and `.github/workflows/mcp-registry.yml`
  publishes it with GitHub OIDC after the npm package exists, verifying the
  publisher binary's pinned checksum and validating `server.json` first.
- **Multi-arch Docker image.** `ghcr.io/nassih-yassine/dep-vet` now carries
  `linux/amd64` and `linux/arm64` in one index, built from distroless static so
  the container holds only the binary and runs as non-root. The workflow smoke
  tests `--version` and a HIGH finding's exit code against the published image.
- **npm 0.13.2 carries no provenance.** npm refuses trusted-publisher and token
  changes while the account has no 2FA, so this version was published with the
  existing CLI session. Provenance starts with the first version published from
  CI once 2FA is enabled.

## 0.13.1 — 2026-11-23

- **npm distribution.** `@nassihyas/dep-vet` bundles the five prebuilt binaries
  in one package and selects one at runtime, with no install script and no
  download during install. `npx @nassihyas/dep-vet` works without a Rust
  toolchain. The earlier per-platform packages are deprecated.
- **Homebrew tap updates itself.** The tap rewrites its formula from the public
  release API daily and commits only when the version moves, so `brew install`
  follows a release without a manual checksum edit.
- **Homebrew and Docker distribution.** `brew install
  nassih-yassine/tap/dep-vet` installs the prebuilt binary, and
  `ghcr.io/nassih-yassine/dep-vet:v0.13.1` carries the static Linux binary.
- **RUSTSEC-2026-0594 fixed.** Bumped the transitive `cookie` crate from 0.18.2
  to 0.18.3 for the private nonce fork advisory. Dogfood and `cargo audit` are
  clean again.
- **crates.io distribution.** `cargo install dep-vet` is the Rust install
  path from crates.io.
- **Recent publisher history.** npm and crates.io audit reports now remember the
  publishers from the last 10 releases (deduplicated). A different
  maintainer who is not in that window gets a clearer `publisher-changed`
  detail. No extra network request is made.

## 0.13.0 — 2026-11-22

- **Dependency tree.** `dep-vet tree package-lock.json` shows the graph npm
  already resolved: nodes, parent-to-child edges (normal, dev, optional, peer),
  and direct flags, as a human tree or `--json`. Nested versions resolve to the
  nearest `node_modules`; cycles are cut; a dependency named but absent from the
  lockfile is listed, never dropped. No network, no install, no execution.
- **Security and correctness remediation.** MCP `vet_lockfile_change` now uses
  the same differential audit as `lock`, including JSR packages, skipped
  entries, notes, and dependency paths; it no longer reports an incomplete tree
  as clean. Archive caps are validated at parse time with documented maximums and
  checked arithmetic, so huge `*_mb` values cannot wrap. MCP rejects non-2.0
  JSON-RPC requests, invalid IDs, and batch arrays before any tool runs, while
  valid notifications stay response-free. URL-policy tests now cover mixed and
  changing DNS answers, special redirect targets, and invalid overrides; the
  address filter also rejects local-use NAT64, benchmarking, ORCHID, SRv6, and
  deprecated 6to4-relay ranges. Provenance HEAD redirects are followed and
  validated. MCP keeps string errors for compatibility and adds structured
  `error_details`; base lockfile notes are prefixed and preserved. Archive
  maximums were lowered to keep extraction within a realistic memory budget.
  Release-mode hook tests are gated because their test seam is debug-only. The
  Composer origin comes from `source.url` only, requires the fixed provider set,
  and the downloaded archive must declare the requested package name before it
  is reported.
- **Outbound URL policy follow-up.** IPv6 NAT64 (`64:ff9b::/96`),
  IPv4-compatible, and 6to4 addresses now inherit their embedded IPv4 verdict,
  while Teredo, discard-only `100::/64`, and `3fff::/20` are refused. Composer
  code hosts are no longer broadly trusted: outside Packagist, the origin comes
  from `source.url` only, the dist host must be in the fixed
  GitHub/GitLab/Bitbucket set, and the source host must match that provider.
  GitHub owner/repo matching is case-insensitive, and the dist URL never
  declares itself. The DNS resolver reads dev overrides once at construction
  instead of on every lookup. `--dev-registry` remains and is covered by an
  end-to-end test alongside the environment gate.
- **Outbound URL policy.** Archive and provenance URLs from registry JSON now
  require https, an ecosystem host allowlist, no userinfo or non-default ports,
  and a public IP literal. Archive fetches follow at most three redirects
  manually with validation per hop and no https-to-http downgrade. A custom DNS
  resolver filters non-public answers before connecting. `DEPVET_*_BASE`
  overrides require `DEPVET_ALLOW_INSECURE_BASES=1` or `--dev-registry`, emit
  one warning, and mark reports `unofficial_registry`; refusals exit `3`.
- **`plan` for npm ranges.** `dep-vet plan npm express@5` resolves the
  dependency tree from packuments without downloading tarballs or running
  scripts, with normal/optional/peer edges, multiple-version reporting, cycle
  termination, and a 2,000-package/50-level cap. Required unresolved edges and
  truncation exit `3`; optional and peer misses do not. Non-semver specs and
  npm's hoisting algorithm are reported as limits, not guessed at.
- **Differential trust analysis in `diff`.** npm publisher accounts, verified
  attestation status and signer identity, declared dependency additions and
  removals, and checksum regressions are compared alongside file changes.
  OSV is queried for both versions, so advisories introduced by the new release
  are listed with their severity and link, and resolved ones are noted. If
  either advisory lookup fails, the delta is reported as not checked.
- **Typosquat regression set and stronger lookalikes.** Adjacent transpositions
  now count as one edit, so `lodahs` is a HIGH finding instead of a weak
  distance-2 match that age could suppress. Cyrillic, Greek, and fullwidth
  lookalikes fold to ASCII before comparison. A 56-case regression set
  (`tests/fixtures/typosquat-cases.tsv`) covers documented attacks, synthetic
  mutations, and legitimate neighbours; tests require precision and recall
  floors and catch every documented attack.
- **SBOM output.** `dep-vet sbom <lockfile> --format cyclonedx|spdx` writes a
  CycloneDX 1.5 or SPDX 2.3 inventory from the resolved lockfile, offline. npm
  adds PURLs, SHA checksums from `integrity`, the project component, and
  dependency edges; other formats list PURLs without edges. Skipped entries are
  disclosed as properties/annotations, and metadata the lockfile does not carry
  is omitted or `NOASSERTION`. Both formats validate against their schemas.
- **Opt-in publisher trust policy.** `[provenance]` can require an attestation
  or a verified source, and `[trusted_publishers]` can allow GitHub
  organizations, repositories, or workflow paths. `inspect npm` compares the
  verified signer identity and OIDC issuer against the policy and emits WARN
  findings (`PROVENANCE-TRUST-001/002/003`); a valid signature alone is not
  trust. Defaults are off, and non-npm ecosystems report the policy as not
  checked instead of claiming an attestation is missing.
- **SARIF 2.1.0 output.** `audit --format sarif -o results.sarif` emits one
  result per finding with stable rule ids, SARIF severity levels, evidence
  URLs, package/version/confidence properties, dependency paths when known,
  and an unsuccessful invocation when any package could not be checked. The
  exit code is unchanged. `--json` remains, and conflicts with `--format`.
- **Dependency paths on npm findings.** A `package-lock.json` audit now fills
  `dependency_paths` on each package (up to three root-to-package chains,
  shortest first) and the human report shows the shortest transitive chain as
  `via express@5.1.0 > body-parser@2.2.0`. Paths come from the lockfile, never
  from resolution, and are omitted when no root reaches the package.
- **MCP input is bounded before allocation.** The stdio loop reads at most the
  line limit plus two bytes, drains oversized lines without storing them, and
  recovers for the next request. A multi-megabyte newline-free request can no
  longer exhaust memory.
- **Release workflow hardening.** Every third-party action is pinned to a
  verified commit SHA with a version comment, the workflow defaults to
  `contents: read`, and only the `host` job that creates the release gets
  `contents: write`.
- **Archive downloads retry transient failures.** Tarballs now use the same
  backoff, `Retry-After`, and jitter policy as metadata requests, reject a
  declared `Content-Length` over the cap before reading, and never cache a
  failed or unverified download.

## 0.12.1 — 2026-11-22

- **Windows hook fix.** The guard child now receives the command on stdin
  instead of one argv element, because Windows caps a process command line at
  about 32,767 characters; a long command failed to spawn and was allowed as
  "could not check".
- **CI:** the 60-case parser table test counts rows per line, so a CRLF checkout
  no longer reports 44 cases.
## 0.12.0 — 2026-11-22

- **MCP server.** `dep-vet mcp` speaks newline-delimited JSON-RPC over stdio
  with three tools: `vet_package`, `vet_command`, and `vet_lockfile_change`.
  stdout stays pure, paths are confined to the working directory, and
  `--print-config` prints a ready `.mcp.json` snippet.
- **Agent install guard.** `dep-vet guard --check -- <command>` parses npm,
  PyPI, crates.io, Go, RubyGems, NuGet, Composer, and ephemeral runner installs,
  audits the named packages, and names anything it could not check. The parser
  is pure, bounded at 64 KiB on a UTF-8 boundary, follows one level of
  `sh -c`/`bash -lc`, and never executes anything.
- **Claude Code hook.** `dep-vet hook claude` maps HIGH to deny, WARN to ask
  (`--strict` denies), and unavailable audits to allow (`--strict` denies), always
  exiting 0 with the documented `hookSpecificOutput`. It spawns the guard with a
  fixed 8-second deadline, drains the report while the child runs, and strips
  agent-settable registry/OSV overrides. `hook install claude` merges an
  idempotent handler into project or user settings, prints a diff, and writes
  only with `--write`.
- **Trust-protocol banner.** One text source (`assets/banner.txt`) for `--help`
  and interactive reports; the README uses `assets/banner.png`.

- **Comment stripping recognises regex literals and shell `$#`.** `/[//]/` and
  `/\/*/` no longer blank the rest of the line, and shell `#` is a comment only
  at line start or after whitespace, so `$#` and `${#v}` stay code and are
  scanned.
- **Install commands match by basename.** `powershell.exe`, `curl.exe`,
  `/usr/bin/curl`, and Windows paths are risky; `certutil`, `bitsadmin`,
  `mshta`, `iwr`, and `irm` joined the list.
- **Zip archives share the decompression bound.** Every entry charges
  `Extracted.decompressed_bytes`, so a zip bomb is rejected and reported as
  `archive-decompression-bomb` before it fills the total budget.
- **Advisory detail staleness is folded in.** Batch and detail responses report
  their source, and `advisories-stale` states the oldest age used.

- **Decompression is time- and size-bounded.** A gzip stream that expands past
  `max_decompressed` (200 MB by default, `[inspect] max_decompressed_mb`) is
  stopped while reading, reported as HIGH `archive-decompression-bomb`, and
  excluded from the "clean" claim.
- **Install-command classification is token-based.** The risky-command check
  matches whole words instead of substrings, so `node scripts/evaluate.js` is no
  longer treated as `eval`, while `python3 -c`, `perl -e`, `pwsh -c`,
  `node --eval`, `nc`, `iex`, and `bash/sh -c` with a URL now are.
- **Windows and macOS.** The cache honours `%LOCALAPPDATA%` on Windows, nested
  lockfiles are read with forward-slash git paths and `--end-of-options`, refs
  that look like flags are refused, and CI now runs the test suite on ubuntu,
  macOS, and Windows. Shell- and inotify-dependent tests are gated.
- **Release hygiene.** Linux musl targets and SLSA attestations in releases, a
  `rust-version`, SHA-pinned actions in hand-written workflows, a pinned
  cargo-audit, Dependabot for cargo and actions, `SECURITY.md`, and a refresh
  guard that fails when the typosquat seed loses an anchor or changes more than
  200 lines.
- **The Action survives read-only tokens.** Inputs flow through quoted `env:`
  values, the report is written to the step summary before commenting, a
  read-only token (Dependabot/fork PRs) emits a warning instead of failing, and
  dep-vet's exit code is preserved (warnings pass). A `vX.Y.Z` ref now installs
  with `--tag` instead of `--branch`.
- **Stale advisory data is bounded and disclosed.** OSV answers served from
  cache after a failed refresh are refused beyond 24 hours, and anything served
  within that window adds an INFO `advisories-stale` finding with its age. The
  five-minute advisory TTL now follows `DEPVET_OSV_BASE`, so self-hosted
  mirrors and tests get the same policy.
- **Rule evasions closed.** Comment detection is now a per-language stripper
  that keeps code after `*/` and does not mistake `https://` for a comment;
  patterns run over whole files so calls split across lines match; and source
  files with NUL or invalid UTF-8 bytes are lossily decoded and scanned instead
  of being silently treated as binary.
- **Partial scans are disclosed.** Archive limits used to skip oversize files
  and entries past the cap silently. They now record why, and `inspect`/`diff`
  report `archive-partially-scanned` (WARN when skipped paths look like source,
  INFO otherwise), naming up to 50 skipped files.
- **Offline Sigstore verification.** `inspect npm` now verifies provenanced
  releases against the embedded Sigstore trust root: DSSE signature, Fulcio
  chain, SCT, Rekor inclusion, and artifact binding. Reports show the signer
  identity and issuer, or why verification was not possible. No network beyond
  the registry.
- **NuGet signature presence.** `inspect nuget` reports a `.signature.p7s` entry
  as present-and-unverified; absence stays silent.
- **Attestations are checked against the artifact.** For npm, dep-vet reads the
  published attestation and compares its subject digest with the tarball
  checksum; a mismatch is HIGH. It also reports the SLSA predicate's claimed
  builder, workflow, source repository, and commit, flagging a source
  repository that differs from package metadata. Signatures are still not
  verified, and every claim is labelled as such.
- **Richer release diffs.** npm install hooks are compared as commands (WARN,
  HIGH when the new one fetches or decodes code), and newly shipped binary
  files are listed as INFO.
- **Publisher intelligence.** Release bursts (INFO), source-repository changes
  (INFO), and provenance disappearing between releases (WARN).

## 0.10.0 — 2026-11-21

- **Provenance presence.** Reports say whether a release publishes provenance:
  npm attestations and PyPI via the Integrity API. `present` is explicitly not
  a verification, `missing` is not suspicious, and other ecosystems report
  `unavailable`.
- **Archive inspection.** `dep-vet inspect <ecosystem> <pkg>[@version]`
  downloads the release, verifies its checksum when published, extracts it in
  memory under hard caps, and scans source text for suspicious behavior (JS,
  Python, shell, Rust `build.rs`, Go, PHP). Path traversal, absolute paths,
  symlinks, hardlinks, oversized archives, and decompression bombs are rejected
  or bounded. Checksum mismatch is HIGH. Nothing is executed.
- **Release diff.** `dep-vet diff <ecosystem> <pkg@old> <pkg@new>` compares two
  archives by content: added, removed, and modified files, new and resolved rule
  findings, and a warning for newly added executable scripts.
- **Verified archives are cached.** A downloaded release with a trusted
  checksum is kept for 30 days and re-verified before reuse; unverified
  archives are never cached, and `--no-cache` re-downloads.
- **Inspection is configurable.** `.depvet.toml` gains an `[inspect]` section
  for archive caps and disabled rule ids. Unknown or zero values fail with
  exit 3 instead of changing nothing.
- **Rules cover more ground.** JavaScript credential paths, Python and PHP
  encoded payloads, Python dynamic imports, and Go network plus environment
  access. Every finding now carries a description and reference links.
- **Rule findings** carry rule id, severity, confidence, file, and line, and are
  deterministic across runs.
- **Retries with backoff.** Network errors, 429, and 5xx now retry up to three
  times with exponential backoff, and `Retry-After` is honoured up to five
  seconds. Statuses are read as data, so a rate-limit hint is not lost.
- **Advisories stay fresh.** OSV responses are cached for five minutes while
  registry metadata keeps the 24-hour TTL.
- **Confidence in JSON.** Every finding carries `confidence` next to
  `severity`, so a weak signal is not read as a certainty. Existing fields are
  unchanged.
- **Release-transition signals.** dep-vet now flags the shape of a compromised
  release: a version published after a year of dormancy (INFO, all ecosystems),
  changed install scripts in npm (HIGH when they fetch or decode code),
  dependencies added by the new version (npm, Composer, NuGet, PyPI, crates.io),
  and a different publisher from the previous release. History is only fetched
  for versions published in the last 30 days, so older audits cost nothing
  extra.
- **Typosquats judged by registry facts.** npm compares the package's weekly
  downloads with the downloads of the name it resembles, and weak
  (two-or-more-edit) lookalikes are dismissed after five years of history. The generated seed
  now only supplies candidate names, so a gap in it can no longer recommend
  replacing a framework with an unrelated package.

- **No typosquat warnings for established packages.** A package with at least
  1,000,000 weekly downloads is no longer reported as a lookalike, and no
  longer suggests replacing it. `next` was matched to `jest` at two edits
  because the generated seed was missing it; the refresh script now anchors
  recent frameworks so the seed stops losing them.

- **Batched audit lookups.** A tree audit sends one OSV `querybatch` per 500
  packages (across ecosystems) and one npm downloads request per 128 names,
  instead of one of each per package. A shared advisory is hydrated once, and
  each package still gets its own fixed-version filtering. On a 122-package npm
  tree this is 20.2 s → 4.9 s cold and 3.2–4.2 s → 0.07 s cached. A failed
  batch marks only its own packages "advisory check unavailable", never clean.
  npm's bulk downloads endpoint rejects scoped packages, so those stay one at a
  time, and a failed download chunk loses up to 128 figures. Gemfile.lock
  platform suffixes are stripped before the OSV lookup, so a native gem gets
  the same advisories as its registry version.

- **Progress bar.** The stderr progress line for `audit`/`lock` now fills a
  20-cell bar as packages finish, next to the count.

## 0.9.0 — 2026-11-21

- **Progress while auditing.** `audit` and `lock` print `auditing N/M packages…`
  on stderr when it is a terminal, then clear the line before the report.
  Pipes and CI logs are unchanged, and `--json` stdout is untouched.

## 0.8.0 — 2026-11-21

- **Upgrade advice.** Reports end with what to do: the version OSV says fixes the
  advisory (or `no fixed version published` / `fix unknown`), the newest
  published version as a labelled hint, and the real package behind a lookalike
  name. `audit` and `lock` close with one worst-first block. Advice never changes
  a verdict or an exit code.
- **Google Maven.** AndroidX, AGP, Firebase, and Play artifacts are read from
  `dl.google.com/dl/android/maven2`, so `gradle.lockfile` audits work for
  Android projects instead of failing on every AndroidX dependency. Google
  publishes no timestamps, so those reports list freshness as not checked and
  note that OSV only indexes Maven Central.
- **Maven fixes.** Versions beyond the search API's 200-row page are no longer
  reported as missing, "first seen" is the real oldest release, and "latest"
  skips milestones, RCs, and snapshots. Central's burst rate limit is reported
  as rate limiting, not a missing package, and Maven tree audits run one
  package at a time.
- **Parser fixes.** Composer without publish times picks the first listed
  release; `packages.config` no longer reads `developmentDependency` as `id`.

## 0.7.1 — 2026-11-21

Maven version-window fixes, Composer latest ordering, and the `packages.config`
attribute boundary.

## 0.7.0 — 2026-11-21

- **Legacy NuGet:** `packages.config` audits its `<package id version />`
  elements through the NuGet auditor. Elements missing a version are reported
  as unchecked.
- **Pipenv:** `Pipfile.lock` audits the `default` and `develop` pins through
  PyPI. Path, git, and URL references and `*` versions are reported as
  unchecked rather than ignored.

## 0.6.0 — 2026-11-21

- **One retry for flaky networks.** A timeout or dropped connection is retried
  once before dep-vet falls back to stale cache or reports "could not check".
  404 and 429 are never retried. Previously a single slow response failed the
  whole audit.
- **Gradle:** `gradle.lockfile`, `buildscript-gradle.lockfile`, and
  `settings-gradle.lockfile` are audited through the Maven ecosystem. Projects
  that do not enable dependency locking have no file, so there is nothing to
  check and nothing is guessed.

## 0.5.0 — 2026-11-21

- **Composer:** `dep-vet composer vendor/package[@version]` and `composer.lock`
  auditing for both `packages` and `packages-dev`. Packagist supplies versions,
  publish times, maintainers, a source repository, and the abandoned flag.
  There is no install-time file list and its download figure is monthly, so
  those stay `not checked`.

## 0.4.0 — 2026-11-21

- **Maven:** `dep-vet maven group:artifact[@version]` reads Maven Central for
  versions and publish times, plus OSV advisories. Maven has no standard
  lockfile and no owners, downloads, repository, or deprecation metadata, so
  those are `not checked` and only the single coordinate is vetted.

## 0.3.0 — 2026-11-21

Three more ecosystems and their lockfiles.

- **JSR:** `dep-vet jsr @scope/name`, plus JSR entries inside `deno.lock`.
  Versions, publish times, repository, archived-as-deprecated. OSV has no JSR
  coverage, so JSR reports say "advisory coverage unavailable" instead of
  implying a clean result.
- **RubyGems:** `dep-vet gem rack@3.2.9` and `Gemfile.lock` auditing. Platform
  suffixes resolve to registry versions; yanked versions vanish from the API.
- **NuGet:** `dep-vet nuget Newtonsoft.Json` and `packages.lock.json`. Flat
  container versions, registration times/deprecation, case-insensitive IDs,
  1900-01-01 sentinel dates ignored.
- `.depvet.toml` rejects unknown keys; Yarn Berry `__metadata` no longer makes
  audits exit 3; pnpm parsing dropped the unmaintained `unsafe-libyaml`.

## 0.2.1 — 2026-11-21

Fixes found by auditing dep-vet's own repositories.

- crates.io publisher mismatches are INFO: owner lists omit GitHub org members,
  so `regex` and `pkg-config` looked like handoffs.
- Legitimate neighbour crates (`inotify`, `rustix`, `shlex`) are in the ranked
  seed, so they are no longer typosquats of `notify`, `rustls`, `sqlx`.
- pnpm lockfiles are parsed without a YAML dependency, removing unmaintained
  `unsafe-libyaml` (RUSTSEC-2024-0449) from dep-vet's own tree.
- CI now audits dep-vet's own `Cargo.lock` on every push.
- Yarn Berry's `__metadata` block is no longer reported as an unreadable
  package, which made every Berry audit exit 3.
- `.depvet.toml` rejects unknown keys instead of silently ignoring typos.

## 0.2.0 — 2026-11-21

First release with more than npm.

- **Ecosystems:** PyPI (`dep-vet pypi`), crates.io (`dep-vet crates`), and Go
  modules (`dep-vet go`), alongside npm. Per-ecosystem `Profile` flags report
  signals a registry cannot provide as `not checked`.
- **Lockfiles:** `package-lock.json`, `bun.lock`, `pnpm-lock.yaml`, `yarn.lock`,
  `deno.lock`, `requirements*.txt`, `Cargo.lock`, `go.mod`, `poetry.lock`,
  `uv.lock`, for both `lock` and `audit`.
- **Whole-tree audit:** `dep-vet audit <lockfile>` vets every installed package,
  four at a time, with warm-cache reruns around 20 ms.
- **Allowlists:** `.depvet.toml` entries need a reason; allowed findings stay
  visible as `[ALLOWED]` and stop affecting the exit code.
- **Watch mode:** `dep-vet watch <lockfile>` re-audits on every saved change,
  debounced.
- **Typosquats:** compared against your own lockfile as well as a
  download-ranked npm list that CI refreshes weekly.
- **Advisories:** OSV records that share an alias (PYSEC/GHSA/CVE) are merged
  into one finding.
- **Hooks:** a tracked pre-commit hook vets staged lockfiles before commit.

## 0.1.0 — 2026-11-21

- npm vetting: install scripts, typosquats, freshness, publisher, deprecation,
  repository, OSV advisories.
- SQLite cache with stale fallback, `dep-vet lock`, JSON output, GitHub Action.

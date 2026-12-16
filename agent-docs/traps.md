# dep-vet traps

Every trap below is a rule that a plausible-looking change would break. They
were the `## Traps` section of `AGENTS.md`; the working agreements, commands,
layout, and release rules stay there. Search this file for the path or rule you
touch before editing it.

- **Exit code 3** means the check could not run. Never fold it into 0/1/2;
  CI depends on the difference (`main.rs`, README).
- **Never call `Cli::parse()`.** clap exits `2` on usage errors, which means
  "high risk" here. `main.rs` uses `try_parse()` and remaps to 3, keeping
  `--help`/`--version` at 0.
- **Tests must not touch the network or the real cache.** `tests/cli.rs` starts
  a `TcpListener` and overrides `DEPVET_REGISTRY_BASE`, `DEPVET_DOWNLOADS_BASE`,
  and `DEPVET_OSV_BASE`, with `DEPVET_NO_CACHE=1` except in cache tests. A test
  that reaches npmjs.org, osv.dev, or `~/.cache/dep-vet` is a bug.
- **Findings carry rule-level confidence.** `Finding::confidence()` maps the
  finding id to high/medium/low and is serialized next to `severity` by
  `report::serialize_findings`. Advisories and install scripts are high;
  typosquats, publisher changes, added dependencies, dormancy, stale advisory
  data, and missing checks are medium. Adding a finding id means adding it to this mapping and to
  `KNOWN_FINDINGS`; the allowlist completeness test covers the latter.
- **The cache policy is deliberate.** Fresh entry skips the network; stale
  entries are used for network errors, 5xx, and 429; a 404 never falls back, or
  deleted packages would look alive. See `HttpError::is_transient`.
- **Progress is stderr and TTY only.** `src/progress.rs` draws one
  `auditing [████░░░░] N/M` bar for `audit`/`lock`; it must never touch stdout,
  never appear in pipes or CI (including CI runners with a pseudo-TTY, hence the
  `CI`/`TERM=dumb` gate), and must be cleared by `Drop` before the report, even
  on a panic. An empty list draws nothing. A mixed Deno tree restarts the count
  at the JSR pass; that is two lists, not a retry.
- **Transient failures retry with bounded backoff.** Network errors, 429, and
  5xx get up to `MAX_ATTEMPTS` (3) tries with exponential backoff (150ms, 300ms)
  and a server `Retry-After` capped at 5s. 404 never retries. Statuses are
  handled as data (`http_status_as_error(false)`) so `Retry-After` is readable.
  Tests for failed requests therefore take a few hundred milliseconds; do not
  remove the sleeps to make them fast.
- **Advisories use a five-minute TTL.** `http.rs` picks `ADVISORY_TTL_SECONDS`
  when the key contains the configured OSV base (`DEPVET_OSV_BASE`, default
  `https://api.osv.dev`), not a literal host; everything else uses
  `DEPVET_CACHE_TTL_SECONDS` (24h default). `cached` returns
  `(body, Source)` so callers can tell `Fresh` from `Network` from
  `Stale { age_seconds }`. Advisory stale fallback stops at
  `ADVISORY_MAX_STALE_SECONDS` (24h); past it the error is returned so the
  existing "advisory check unavailable" INFO fires. Advisory details use
  `get_with_source`; `oldest_stale` folds batch and detail ages so
  `advisories-stale` reports the oldest data it relied on.
- **Cache lifecycle:** the cache opens in WAL mode with a five-second
  `busy_timeout`, so a second process (an agent hook, a watch loop) waits
  instead of failing with "database is locked"; both are best effort on a
  filesystem that cannot do WAL. Entries older than `RETENTION_SECONDS`
  (30 days) are deleted on open, and `PRAGMA user_version` drops the table
  when the schema changes. Never add a column without bumping
  `SCHEMA_VERSION`.
- **`querybatch` returns advisory IDs only.** Summary, aliases, and severity
  come from `GET /v1/vulns/{id}`. Treating the batch as full records shows
  "advisory without a summary" for every real advisory.
- **Advisory failure is an INFO finding**, not silence and not exit 3. "We
  could not check" must never read as "nothing found".
- **Exploit data enriches advisories; it never sets the verdict.** Only
  advisories with a CVE trigger the lookups. A KEV listing is its own WARN
  `known-exploited` finding with high confidence; EPSS is an evidence line and
  never changes a severity or creates a finding. A failed lookup becomes one
  INFO `threat-data-unavailable`, attached only to lists that actually had a
  CVE, so clean packages in the same batch do not inherit the noise. Both feeds
  cache for 24h; `DEPVET_EPSS_BASE`/`DEPVET_KEV_BASE` obey
  `DEPVET_ALLOW_INSECURE_BASES`, and the `guard` hook strips them like every
  other override. `tests/cli.rs` answers empty EPSS/KEV documents by default;
  override the exact path to test a failure.
- **Scorecard is repository context, never a verdict.** `main` looks it up after
  metadata is fetched, only for GitHub, GitLab, and Bitbucket repositories;
  a miss, 404, malformed answer, or network failure is `not checked`, never a
  clean score. `low-scorecard` is INFO and fires only below 5.0 **and** when a
  publisher finding exists in the same report. `-1` is Scorecard's "not
  applicable" and must render `n/a`, never 0. Parsing keeps only the five
  displayed checks. The 7-day TTL matches deps.dev's rebuild cadence.
  `DEPVET_SCORECARD_BASE` obeys `DEPVET_ALLOW_INSECURE_BASES`, and the hook test
  seam points it at the mock so a child never reaches the real API. `guard`
  skips the lookup on purpose: its 8-second budget belongs to the install
  decision, and repository reputation is context.
- **Policy findings are configuration, evaluated before the allowlist.**
  `[policy]` is parsed in `allowlist.rs`; `signals::report_with_policy`
  evaluates it, and plain `report` passes an empty policy so existing tests are
  unaffected. Unpublished age, downloads, provenance, or license are skipped
  and surface as `not_checked` (`license` only when a license list is set).
  `denied_licenses` is always HIGH and wins over `allowed_licenses`; overlap
  after normalisation, zero thresholds, unknown keys, and bad severities are
  exit 3. Licenses come from registry metadata only (`license.rs`); audits
  never download an archive to look for one, so Maven, Go, and JSR normally
  report `not checked`. Compound expressions compare member by member:
  `all_listed` for an allowlist, `any_listed` for a denylist. npm, crates.io,
  and Composer report a per-version license; PyPI and RubyGems only expose a
  project-level one, which is still better than guessing.
- **The workflow scan is text, not YAML.** `src/workflows.rs` follows `on:`,
  `jobs:`, and `run:` indentation, strips comments with a quote-aware scanner,
  and never executes or evaluates anything. Only a 40-character hex commit pins
  an action; a Docker reference needs `@sha256:` plus 64 hex. PR-target findings
  are per job and require an untrusted ref (`github.event.pull_request.head`,
  `github.head_ref`, or `refs/pull/`); `github-script`'s `script:` blocks are
  scanned like `run:`. Injection fields are a fixed list: event fields are HIGH,
  `inputs.*` is INFO, and `github.event_name`/`github.repository` never match.
  The other WARN rules are `checkout-persist-credentials` (privileged triggers),
  `workflow-run-artifact-download`, `self-hosted-pr`, `secrets-inherit`, and
  `env-file-injection`. A missing path, unreadable file, or file over 5 MB exits
  `3`. Findings are file-scoped and not allowlistable. This is a first pass, not
  a YAML engine: no anchors, expression evaluation, or reusable-workflow
  semantics, and it cannot prove fork origin for self-hosted runners. Document
  that and point at zizmor/actionlint instead of implying completeness. Running
  it on this repository reports its own cargo-dist and rustup `curl | sh` lines
  as HIGH: that is the rule working, not a regression.
- **The MCP scan never starts a server.** `src/mcp_config.rs` parses JSON with
  `serde_json`, accepts JSONC via `lockfile::strip_jsonc` only after strict JSON
  fails, and supports both `mcpServers` and `servers`. Servers are hand-parsed:
  scalars are accepted wherever a string is expected, and a shape that cannot be
  read becomes WARN `mcp-server-unreadable` while still counting toward the
  server total. Literal secret values are redacted from the detail and must not
  be printed by tests; `${…}`, `op://`, `file://`, `env:`, and placeholder
  values do not count. Secret-looking arguments (`--token`, `--api-key`,
  `Authorization: Bearer`) and secret query parameters are HIGH, with the value
  redacted. Only a version after `@`/`==` that starts with a digit pins an
  npm/PyPI package, and only `@sha256:` pins a Docker image. Loopback `http` is
  allowed because local MCP servers use it; every other `http` URL is HIGH.
  `safe_evidence` drops URL userinfo/query/fragment and escapes control and
  invisible characters. `--user` adds the per-user Claude/Cursor/Windsurf/VS
  Code/Cline files, with the path list kept pure for per-platform tests. The
  report never prints the resolved command line: arguments can carry tokens.
  Malformed JSON and unreadable paths exit `3`; an empty search is clean.
- **Ecosystem drives seeds and honesty.** npm uses `typosquat::POPULAR`, PyPI
  uses `POPULAR_PYPI`, and `Profile::PYPI` disables maintainers and downloads so
  they show as `not checked`. The `PackageSource` trait is still deferred: two
  sources share only `PackageMeta` and the auditor, which is not yet enough
  duplication to justify it.
- **`packages.config` is parsed line-wise, not with an XML crate.** Each
  `<package id="..." version="..." />` start tag is read by a tiny attribute
  scanner; a missing id or version is reported, never invented. Like pnpm,
  this avoids adding a parser dependency for one flat file.
- **Pipfile.lock is JSON, not TOML.** `default` and `develop` entries hold
  `version: "==1.2.3"`. A missing/`*` version or a path/git/URL entry is
  reported as an error (an incomplete tree exits 3), matching `poetry.lock`;
  do not silently drop them.
- **`plan maven` resolves POMs; `audit maven-tree.txt` does not.** The resolver
  in `maven_plan.rs` fetches `.pom` files only from `repo.maven.apache.org`
  (`DEPVET_MAVEN_REPO_BASE` is gated like every other override), builds the
  effective model (parent chain, child-wins properties, `dependencyManagement`,
  imported BOMs), and walks `compile`/`runtime` dependencies. `test`,
  `provided`, `system`, `optional`, and `import` dependencies are skipped.
  Nearest definition wins per `group:artifact`; later different versions become
  conflicts, not extra nodes. Profiles are evaluated from `-P`, `-D`, and the
  OS family; JDK activation is reported `not checked`, never applied. Ranges
  and `LATEST`/`RELEASE` are unresolved, and a repository declared inside a POM
  is ignored. The node/depth caps are the npm planner's (`MAX_NODES`,
  `MAX_DEPTH`), and any required unresolved edge or truncation exits `3`.
  `quick-xml` is the only XML dependency; do not hand-parse POMs with string
  splitting. `plan_pom` reads a local `pom.xml` through the same model, and
  builds a reactor: a parent whose `relativePath` (default `../pom.xml`) exists
  on disk is read locally before falling back to Central, `<modules>` are
  walked into effective models, and an internal dependency resolves to the
  reactor version, not a Central fetch.
- **Maven trees come from Maven, not from a resolver.** `maven-tree.txt`,
  `dependency-tree.txt`, and `mvn-dependency-tree.txt` are parsed line-wise from
  `mvn dependency:tree -DoutputFile=...` (or the copied log). Only `+-`/`\-`
  dependency lines become packages; the first coordinate without a marker is the
  project and is skipped; `[INFO]`/`[WARNING]` prefixes and build chatter are
  ignored; trailing `(version managed from ...)`/`(optional)` annotations are
  stripped. A five-part coordinate is classified by whether the fourth field
  looks like a version, so `type:classifier:version` (e.g. netty-tcnative) is
  not read as a scope. A malformed dependency line or an empty tree exits `3`
  via `skipped`, never a silent drop. There is no POM resolver: profiles,
  properties, `dependencyManagement`, and BOM imports are Maven's job, and
  dep-vet must not guess them.
- **Gradle locking is Maven.** `gradle.lockfile` lines are
  `group:artifact:version=configurations`; the `empty=` line and `#` comments
  are skipped, and `buildscript-gradle.lockfile` / `settings-gradle.lockfile`
  map to the same parser. The ecosystem is Maven, so audits reuse `audit_maven`.
  A project without dependency locking has no file: never infer versions from
  build scripts.
- **Composer has two endpoints.** `repo.packagist.org/p2/{vendor}/{name}.json`
  lists versions and times (minified entries may omit fields); the package
  endpoint at `packagist.org/packages/...` adds maintainers and the abandoned
  flag. Maintainer failures must set `maintainers_known = false` (INFO "list
  unavailable"), never look like agreement. Composer names are lowercase and
  `parse_composer` lowercases them for OSV. Downloads are monthly-only on
  Packagist, so the weekly download signal stays `not checked`.
- **Google Maven is a second source, not an ecosystem.** AndroidX, AGP,
  Firebase, and Play groups (`androidx.`, `com.android.`, `com.google.android.`,
  `com.google.firebase`, `com.google.mlkit`, `com.google.ar.`) are looked up in
  `dl.google.com/dl/android/maven2` first; everything else goes to Central and
  falls back to Google on not-found. Google's `maven-metadata.xml` has versions
  but no timestamps, so those reports add `freshness` to `not_checked` and carry
  a `review_url` pointing at maven.google.com instead of search.maven.org.
  `PackageMeta.review_url` is the one override the renderer honors; every other
  ecosystem leaves it `None` and uses `Ecosystem::package_url`. OSV's Maven
  index only covers Central, so a Google-sourced report carries an INFO
  "advisory coverage may be incomplete" note even when OSV returned no hits.
- **Maven Central 403 is a rate limit, not a missing package.** Sonatype's WAF
  answers 403 when a client bursts the search API; `MavenError::Throttled` says
  so instead of "not found". Tree audits therefore run Maven one package at a
  time (`MAVEN_CONCURRENCY`), and those 403s are never cached as empty results.
  Do not lower the 200-row page by asking for more rows: it is capped.
- **Maven search returns at most 200 rows.** `spring-core` has 300+ versions, so
  an exact version is filtered in the query (`AND v:"3.2.0.RELEASE"`), and a
  truncated page triggers one extra request for the last row so "first seen" is
  the real oldest release. `rows=1000` is silently capped to 20: do not raise
  the number, paginate or filter. "Latest" skips milestones, RCs, and
  snapshots; Maven has no stable flag.
- **Maven has no lockfile.** `dep-vet maven group:artifact[@version]` audits a
  single coordinate via the Central search API (timestamps are milliseconds).
  No owners, downloads, repository, or deprecation exist; `Profile::MAVEN`
  disables all four. There is no tree to audit until a Maven lockfile format
  ships, so do not claim one.
- **NuGet basics.** IDs are case-insensitive, so URLs lowercase them but the
  canonical name keeps the caller's casing for OSV. Registration pages may be
  inline or linked (`@id`); both are handled and best-effort. `1900-01-01` is
  NuGet's "unknown" date and must be filtered out of freshness. `packages.lock.json`
  resolves per target framework; `type: Project` entries are skipped.
- **RubyGems hides yanked versions.** `/api/v1/versions/{gem}.json` omits them,
  so an exact yanked version reports VersionNotFound, not "deprecated". Gemfile
  versions may carry a platform suffix (`1.16.0-x86_64-linux`); `Release::matches`
  resolves it to the registry number. Only the `GEM` section is auditable;
  `PATH`/`GIT` are local sources.
- **JSR has no advisory source.** `Profile::JSR` sets `advisories: false`; the
  report emits an INFO "advisory coverage unavailable" instead of querying OSV.
  No owners, downloads, or execution either. `deno.lock` keeps npm and JSR
  entries in separate lists (`LockContents.packages` vs `.jsr`) because a Deno
  lockfile mixes registries; both are audited.
- **Go can check almost nothing structural.** No install hooks, owner list,
  downloads, or repository in the module index: `Profile::GO` disables all four
  and the report says `not checked`. Go advisories still work through OSV.
- **deps.dev wants the module path case-preserved and slash-encoded** as one
  segment (`github.com%2FBurntSushi%2Ftoml`). The proxy's `!`-escaping is for
  proxy.golang.org only; do not use it here.
- **crates.io execution is not checkable.** The API has no file list, so
  `build.rs` cannot be detected; `Profile::CRATES` disables execution and the
  report says `not checked`. Do not infer build scripts from metadata.
- **crates.io publisher mismatches are INFO, not WARN.** Owner lists contain
  users, not GitHub org members, so crates published by org teams look
  mismatched. Keep this severity per ecosystem; do not "fix" it back to WARN.
- **crates.io owners can fail.** A missing or unreadable owner list sets
  `maintainers_known = false`, which becomes an INFO "maintainer list
  unavailable" finding. Never treat it as agreement.
- **PyPI "build from source" is WARN, not an install hook.** An sdist-only
  version runs a PEP 517 backend at build time; it must never inherit npm's
  HIGH escalation (install script + another signal).
- **`Profile` drives honesty, not exit codes.** Disabled signals produce no
  finding and appear in `PackageReport.not_checked` (human line "not checked",
  JSON field, omitted when empty). Never turn a missing signal into a clean one.
- **Typosquat distance is Damerau–Levenshtein.** Adjacent transpositions count
  as one edit, so they reach the HIGH `distance <= 1` branch and are not
  age-suppressed as weak matches. `normalize` folds ASCII digits, `rn`, common
  Cyrillic/Greek confusables, and fullwidth ASCII; unknown scripts are left
  alone. `tests/fixtures/typosquat-cases.tsv` is the regression set: `known`
  rows must all be caught with their exact target, `legit` rows must stay
  unflagged, and `synthetic` rows measure one-edit behavior without claiming a
  package exists. Do not lower the test floors or remove legitimate neighbours
  to make a change pass; add a case with its reason instead.
- **Typosquat candidates = seed ∪ local lockfile names.** `closest()` takes the
  caller's local list. `lock` passes base lockfile names; `npm` finds the nearest
  `package-lock.json` by walking up (`lockfile::nearest`) unless `--no-local`.
  An unreadable lockfile degrades to the seed silently; do not fail the check
  because of an unrelated file. A name that is itself in the seed is never
  flagged for resembling a local one (`preact` vs `react`) — keep that guard
  and its test. Depth: a package with at least `ESTABLISHED_WEEKLY_DOWNLOADS`
  (1,000,000) weekly downloads is never reported as a typosquat, and gets no
  replacement advice. The generated seed always has holes (`next` was missing
  and matched `jest` at distance 2, advising a test runner in place of a
  framework), so this is the safety net; `ANCHORS` in the refresh script is the
  source fix.
- **Human review links come from `Ecosystem::package_url`.** Never hardcode
  npmjs.com in a renderer; a PyPI report shipped with an npm link once. Clean
  reports include the link too.
- **`audit` is the whole tree, `lock` is the diff.** `audit` passes an empty
  local typosquat list on purpose (every package in a tree resembles another),
  and its cold cost is one audit per package. It shares `audit_packages` with
  `lock`, so concurrency and error collection stay identical.
- **`--jobs` bounds the burst, never the order.** `jobs::resolve` takes
  `--jobs`, then `DEPVET_JOBS`, then the machine's cores capped at 8, and
  rejects `0` or anything over 32 with exit 3. `pool::run` hands out indices
  from an atomic, so no worker waits behind a slow package; results land by
  index, so output still follows the sorted diff and per-package failures
  (including a panicking worker) stay in `errors`. Maven trees stay at
  `MAVEN_CONCURRENCY` (1) because Central answers bursts with 403. The MCP
  lockfile diff and `guard` use the same pool.
- **The npm candidate list is generated, not hand-edited.** `ANCHORS` are part
  of the written seed (`set(seed) | set(ANCHORS)`), and the refresh workflow
  fails if any anchor is missing from `data/popular-npm.txt` or if the diff
  exceeds 200 lines.
  `data/popular-npm.txt` comes from `scripts/refresh-popular-npm.py` (downloads
  ranking, unioned with the previous seed). `popular_npm()` loads it once via
  `include_str!` + `OnceLock`. Tests require `cross-env`, `preact`, and `moment`
  to stay present, so refresh with the script, never by deleting lines. Go,
  JSR, RubyGems, Maven, and Composer lists are still curated constants.
- **crates, NuGet, and PyPI seeds are generated too.**
  `scripts/refresh-popular-seeds.py` writes
  `data/popular-{crates,nuget,pypi}.txt` from keyless rankings (crates.io
  all-time downloads, NuGet `totalDownloads`, hugovk's 30-day PyPI packages).
  RubyGems, Composer, Maven, Go, and JSR stay curated: RubyGems removed
  `downloads/top`, Packagist publishes totals only, and the rest have no
  ranking that matches a dependency name. Previous names are unioned back, so
  a curated entry never silently disappears, and the workflow checks each
  file's anchors and 200-line diff cap. Do not hand-edit these files.

- **Refresh is automated.** `.github/workflows/refresh-popular.yml` runs weekly
  (Monday 04:00 UTC) or by dispatch: validates the data with `cargo test`,
  pushes `bot/refresh-popular`, opens or updates a PR, enables auto-merge,
  then approves the bot PR's parked `pull_request` run. `ci.yml` skips that job
  for bot-authored PRs, and GitHub counts a SKIPPED check as satisfied.
  Do not replace approval with `gh workflow run`: a dispatched check does not
  attach to the PR's rollup and auto-merge waits forever.
  Repo settings required: Actions may create pull requests
  (`can_approve_pull_request_reviews=true`), auto-merge enabled,
  `delete_branch_on_merge=true` (auto-merge does not honor `--delete-branch`
  from the workflow), and the job has `actions: write`. If auto-merge is off,
  the PR waits for a human.
  Do not commit generated data by hand outside the script.
- **Archive inspection is download-only.** `src/archive` extracts in memory with
  `Limits` (25 MB compressed, 100 MB total, 10k entries, 5 MB/file); nothing is
  written to disk and nothing is executed. Absolute paths, `..`, symlinks,
  hardlinks, and non-file entries are skipped and counted. `src/inspect` resolves
  per-ecosystem archive URLs and trusted checksums; a mismatch is a HIGH finding
  (`ARCHIVE-CHECKSUM-001`). JSR has no documented tarball URL; Maven without a
  sources jar and NuGet compiled packages report source analysis as not checked.
  Every `GzDecoder` is wrapped in `CountingReader`, and zip entries are charged
  through `Extracted.decompressed_bytes` (declared size for oversize entries,
  bytes read otherwise), all against `Limits.max_decompressed` (200 MB,
  `[inspect] max_decompressed_mb`). Crossing it aborts with
  `ArchiveError::DecompressedTooLarge`, which `inspect`/`diff` turn into HIGH
  `archive-decompression-bomb` plus a not-checked line instead of exit 3.
  `Extracted.truncated` must never be read as a boolean without its reasons:
  `oversize_files` (paths capped at 50), `entries_over_cap`, and
  `total_over_cap` feed `rules::partially_scanned`, which emits
  `archive-partially-scanned` (WARN when a skipped path is scannable or entries
  were never read, INFO otherwise) in both `inspect` and `diff`. A cap stop is
  a disclosed gap, never a clean result.
  Rules in `src/rules.rs`: a lone API match is WARN with medium confidence;
  network plus credential access, or an encoded payload passed to `eval`, is
  HIGH. Every rule carries a description and at least one reference URL, and a
  test fails when either is missing. Dynamic imports are intentionally WARN:
  frameworks use them legitimately. Comments are
  skipped with `rules::strip_comments` (C-style for JS/TS/Go/Rust/PHP, `#`
  anywhere for Python/Ruby, `#` only at line start/after whitespace for
  sh/bash/zsh). It tracks string literals so URLs are not comments, keeps code
  after `*/`, and skips regex literals after `(,=:[!&|?{};`, start, `return`,
  or `typeof` so `/[//]/` cannot open a comment. When unsure, do not blank: a
  false positive beats a missed call. Patterns run over the whole stripped file, so a call
  split across lines matches; line numbers come from the stripped text and
  evidence from the original line. `Extracted` keeps any file with a scannable
  extension and decodes it lossily, so a trailing `0xFF` or NUL cannot hide
  code; only non-source files with NUL/invalid UTF-8 become binary. Findings
  sort by (file, line, rule) for reproducible output.
  Two text rules run over **every** extracted text file, not only code:
  `TEXT-INVISIBLE-001` (zero-width and bidi controls, with the code point) and
  `TEXT-INJECTION-001` (phrases aimed at a model). Both are WARN with medium
  confidence, capped at five hits per archive, and appear in `TEXT_RULES` so
  `disabled_rules` accepts them. Keep the phrase list narrow: a false positive
  reads as an accusation. Do not raise either to HIGH; they are heuristics.
  `diff` compares two extracted releases by content: added/removed/modified
  paths, findings matched by (rule, file) because line numbers shift, and a
  `DIFF-NEW-SCRIPT-001` WARN for added shell/shebang files, and
  `DIFF-INSTALL-SCRIPTS-001` compares parsed npm install hooks (WARN, HIGH when
  `signals::risky_install_command` matches). Added binaries become
  `DIFF-NEW-BINARY-001` INFO from `Extracted.binaries` (capped at 200); they are
  never scanned as text. Both specs must name the same package with exact
  versions. A NuGet `.signature.p7s` entry sets `Extracted.signature_file`,
  which renders as `signature: file present (not verified)` and JSON
  `package_signature`; absence is not reported, and the signature itself is
  never checked. The same `.depvet.toml` carries `[inspect]` limits and
  `disabled_rules`; unknown rule ids and zero caps are configuration errors
  (exit 3), and `disabled_rules` is applied to both `inspect` and `diff`.
  Verified archives are cached under
  `~/.cache/dep-vet/archives/` keyed by their checksum, re-verified on every
  load, swept after 30 days; unverified archives are never cached, and
  `--no-cache` bypasses the lookup. Never cache a file whose checksum did not
  verify.
- **Provenance is presence, never verification.** npm sets `Present` when
  `dist.attestations` carries `provenance` or a URL (`provenance` holds only
  `predicateType`; the URL sits on `attestations`); PyPI HEADs
  `/integrity/{project}/{version}/{filename}/provenance` for the sdist-first
  file. Everything else stays `Unavailable`. `Missing` is not a finding, and
  no report may claim a signature, builder, or source commit was verified.
  npm's `attestation_subject_matches` compares the in-toto subject's sha512
  hex with the `dist.integrity` tarball digest: a mismatch is HIGH
  (`attestation-subject-mismatch`), unreadable stays `None`. The SLSA v1
  predicate supplies claimed builder/source/commit/workflow (`AttestationClaims`),
  rendered with `(claimed)`; a claimed source repository differing from the
  package repository is INFO `attestation-source-mismatch`. Audits never claim
  cryptographic verification.
- **Sigstore verification is offline and inspect-only.** `src/provenance.rs`
  verifies npm bundles with `sigstore-verify` against the embedded PublicGood
  root (`TrustedRoot::from_embedded`); no TUF, no network beyond the registry's
  attestation response, no tokio. Keep `sigstore-trust-root` on
  `default-features = false`, or the TUF feature pulls tokio back in. Status is
  exactly `verified` or `unverified`; managed-key bundles have no Fulcio
  certificate and must stay unverified with a reason. Tests use a real signed
  fixture (`tests/fixtures/semver-7.8.6.*`), because verification cannot be
  faked; one test flips a tarball byte and expects a rejection. A failed
  verification is never a finding, since format or root changes are not the
  package's fault.
- **Release-transition signals are history-based and gated.** `HISTORY_WINDOW_DAYS`
  (30) bounds them: PyPI and crates.io fetch two extra documents only for a
  version inside it. `previous_release` picks by timestamp, never list order.
  `release-after-dormancy` is INFO on its own (routine maintenance produces
  year-long gaps; it failed dep-vet's own dogfood as WARN) and never escalates.
  `install-scripts-changed` compares hook commands with the previous release and
  escalates to HIGH only for known execution patterns; unchanged scripts stay
  under the ordinary install-script finding. `risky_install_command` tokenises
  on shell punctuation and matches whole words, so `node scripts/evaluate.js`
  is not `eval`; tokens are reduced to their basename with `.exe/.cmd/.bat`
  dropped. It catches curl/wget/nc/base64/iex/iwr/irm/eval, powershell/pwsh,
  certutil/bitsadmin/mshta, python -c, perl/ruby -e, php -r,
  node -e/-p/--eval, and bash/sh -c with a URL. `dependency-added` is INFO unless
  an added name resembles a seed name. `publisher-changed` is INFO and only for
  accounts already on the maintainer list; a new account remains the existing
  WARN, enriched with the previous publisher. Composer platform packages
  (`php`, `ext-*`, `lib-*`, `composer-*`) and crates `dev` dependencies never
  count. Typosquat suppression compares the package's downloads with the
  looked-alike name's and falls back to 1,000,000. Age suppresses only a weak
  resemblance (distance 2 or more, not a homoglyph): a nine-year-old one-edit
  lookalike such as `crossenv` must stay flagged.
- **Tree audits batch, single packages do not.** `advisories_for` sends one
  `querybatch` per 500 packages (JSR excluded); `downloads_for` sends one npm
  request per 128 unscoped names, with scoped names fetched singly because the
  bulk endpoint rejects them. Names are validated before either becomes a URL.
  Failure is per chunk: only that chunk's packages become `None` (unavailable,
  never clean), and a short server answer rejects the chunk rather than filling
  it with empty lists. Gemfile.lock platform suffixes are stripped with
  `rubygems::osv_version` before the OSV query, or native gems lose advisories.
  Keep the per-package `Pre` path so `dep-vet npm foo` stays unchanged.
- **Upgrade advice is evidence-shaped.** `Upgrade.fixed` comes only from OSV's
  `affected[].ranges[].events[].fixed`, filtered to the audited package's name;
  `newest` is a hint and never a fix. Never derive a fix from `latest_version`,
  never say "no fixed version published" when the advisory could not be hydrated
  (`fix_unknown`), and produce no line for packages whose findings are only
  install scripts, deprecation, or freshness. Advice never changes a verdict or
  an exit code. The version helper only labels majors; it never orders versions.
- **Advisories are deduplicated by alias.** OSV lists one issue as PYSEC, GHSA,
  and CVE records. `dedupe` unions records whose id/alias sets overlap, keeps the
  highest severity, prefers a real summary over the placeholder, and preserves
  first-occurrence order. Do not remove it: finding counts double otherwise.
- **Advisory details are fetched 8 at a time.** `MAX_CONCURRENT_FETCHES` caps
  in-flight OSV requests; 25 at once invited 429s, and a 429 mid-list turns
  every remaining advisory into "details unavailable".
- **The 25-advisory cap must be disclosed.** `OsvClient::query` returns an
  `AdvisoryList { advisories, hidden }`; `hidden > 0` becomes an INFO finding.
  Never truncate without saying so.
- **`lock` exits 3 when any added package could not be checked**, even if the
  rest is clean. An incomplete audit is not a pass. Per-package failures are
  collected in `LockReport.errors`.
- **Outbound URLs are policy-checked.** `src/netpolicy.rs` validates archive and
  provenance URLs: https, no userinfo, default ports, ASCII/punycode hosts, an
  ecosystem allowlist, and public-only IP literals. Composer allows Packagist's
  known dist code hosts. `HttpClient` uses a custom `PublicOnlyResolver` that
  filters DNS answers before connect; archive requests use a separate agent with
  `max_redirects(0)` and manual validation of at most three hops (relative
  locations resolved, downgrade refused). `DEPVET_*_BASE` requires
  `DEPVET_ALLOW_INSECURE_BASES=1` or `--dev-registry`, is limited to the exact
  host:port, warns once, and marks JSON/SARIF/human reports `unofficial_registry`.
  Policy failures are exit 3 with the host named. Tests use the mock servers'
  gate; never weaken the gate in a release path.
- **`diff` now compares trust, not only bytes.** `Prepared.publisher` comes from
  npm's `_npmUser`; provenance comparison uses the already-verified npm bundle
  and never claims PyPI/other identities. Declared dependencies come from
  `package.json`, not a lockfile, so they are not transitive. OSV is queried for
  both exact versions; `DiffReport.new_advisories` contributes to the verdict,
  and if either lookup fails the delta is `not_checked`, never "no new
  advisories". A checksum mismatch stays HIGH; losing a previously verified
  checksum is WARN. Publisher changes are INFO because one version's publisher
  is not a maintainer history.
- **SBOM is inventory, not resolution or a verdict.** `src/sbom.rs` reads only
  `LockContents` plus, for npm, the graph, project name/version, and `integrity`
  checksums, all from the lockfile. It never fetches or invents licenses,
  downloads, or provenance; SPDX uses `NOASSERTION`. PURLs follow each
  ecosystem's type, and JSR gets an internal `bom-ref` because there is no
  standard type to guess. Edges exist for npm only. Skipped entries are
  disclosed in CycloneDX `metadata.properties` and SPDX annotations. `sbom` is
  offline, defaults to the nearest `package-lock.json`, and does not change the
  audit exit-code contract. Validate regenerated samples against the official
  CycloneDX 1.5 and SPDX 2.3 schemas before shipping changes.
- **Publisher trust is policy, not verification.** `[provenance]` and
  `[trusted_publishers]` are opt-in and empty by default; `inspect` applies them
  only to npm, because offline verification exists only there. A verified Fulcio
  signer is matched by GitHub org/repo/workflow (any list, org/repo
  case-insensitive) and must carry the GitHub Actions issuer. Violations are
  WARN `PROVENANCE-TRUST-001` (no attestation), `-002` (did not verify), or
  `-003` (signer outside the lists). A valid signature is never described as
  trust. Non-npm inspections add a not-checked line instead of claiming
  absence. These are inspect findings, not `signals.rs` findings, so they are
  not in `KNOWN_FINDINGS` and cannot be allowlisted; change the policy.
- **SARIF is a view of the existing findings.** `src/sarif.rs` maps High to
  `error`, Warn to `warning`, and Info to `note`; rule ids and evidence URLs
  come from `Finding`, and allowed findings stay as notes. The artifact
  location is the lockfile, not a line, because findings name packages rather
  than offsets. `partialFingerprints` is `rule:name@version`. `--format` is
  audit-only and conflicts with `--json`; `-o` writes the file but never
  changes the exit code. The output was validated against the official SARIF
  2.1.0 schema; keep it that way when adding fields.
- **Dependency paths come from the graph.** `graph::attach_dependency_paths`
  matches reports by `(name, version)`, walks parents back to a root with BFS,
  keeps at most three shortest chains and a depth of 20, and leaves the field
  empty when no root reaches the node. `audit` and `lock` attach paths only for
  npm; a graph failure never fails the audit. The human report prints the
  shortest chain as `via`, and only when it is transitive.
- **`plan` resolves ranges but never installs or audits.** It reads packuments
  only (no tarballs), follows dependencies/optional/peer edges, and allows
  multiple versions of one name. Bounds are `MAX_NODES` (2,000) and
  `MAX_DEPTH` (50). A required unresolved edge or truncation exits `3`;
  optional/peer misses do not. Non-semver (`git+`, `file:`, URL), `||`
  alternatives, and npm hoisting are handled as documented: alternatives are
  tried; the rest is listed as unresolved, never approximated. Packuments are
  not retained in a resolver-wide map because one can be tens of megabytes;
  reuse comes from the on-disk HTTP cache. `plan` is npm only and never changes
  the audit verdict path.
- **`tree` graphs, it does not resolve.** Only `package-lock.json` v2/v3 is
  accepted; v1 is refused with upgrade advice instead of approximated. Edges
  come from each entry's `dependencies`/`devDependencies`/
  `optionalDependencies`/`peerDependencies`, and a name resolves to the nearest
  `node_modules` then walks up to the root (`graph::resolve`). Root dependencies
  are marked direct. A name the lockfile lists but does not contain goes to
  `unresolved`, never silently dropped. Cycles are cut with a visited stack,
  and rendering is capped at 2,000 lines and 20 levels.
- **`lock` diffs `name@version` pairs**, so a version bump is "new" and gets
  audited. The parser is chosen by file name (`package-lock.json`,
  `requirements*.txt`, `Cargo.lock`, `go.mod`, `poetry.lock`, `uv.lock`,
  `bun.lock`, `pnpm-lock.yaml`, `yarn.lock`, `deno.lock`); npm v1 is rejected instead of
  approximated. Unpinned pip lines, git crates, and
  unreadable go.mod lines become `errors`, so an incomplete tree exits 3.
- **`watch` watches the file, not the folder.** `is_target` ignores sibling
  files and same-named files elsewhere; events are debounced 300 ms. The
  watcher is registered before `on_start` runs, so an edit during the first
  report is not lost. The end-to-end test spawns the binary, edits the lockfile,
  and waits for a second report, so it touches inotify - keep timeouts generous.
  Any lockfile format works; the default is the nearest `package-lock.json`.
- **Allowlists downgrade, never delete.** `Allowlist::apply` runs after a
  report exists, sets `allowed`, forces `Severity::Info`, prefixes the reason,
  and re-sorts (severity changed). Tree views must show allowed entries or the
  reason disappears. Missing reasons and unknown finding ids are config errors
  (exit 3). `KNOWN_FINDINGS` must stay in step with `signals.rs`.
- **Deno: npm audited, JSR noted.** `deno.lock` npm entries go through the npm
  auditor; JSR entries become `LockContents.notes` and never fail the run. Notes
  are a third channel beside findings and errors — use them for deliberate,
  safe omissions only.
- **pnpm is parsed line-wise, with no YAML dependency.** Only direct children
  (two-space indent) of the top-level `packages:` section are entries; nested
  resolution keys and `snapshots:` are ignored. This removed
  `serde_yaml_ng`, which pulled the unmaintained `unsafe-libyaml` advisory into
  dep-vet's own tree. Do not reintroduce a YAML crate for pnpm.
- **JS lockfile quirks that bite.** `bun.lock` is JSONC (comments and trailing
  commas) and `strip_jsonc` must keep `//` inside strings (URLs). pnpm keys are
  `name@ver` (v9), `/name@ver` (v6), or `/name/ver` (v5), with `(peer@x)` suffixes
  to strip. Yarn Berry workspace entries use `0.0.0-use.local` and are skipped;
  its `__metadata` block is not a package and must stay out of `skipped`, or
  every Berry audit exits 3.
- **`.depvet.toml` denies unknown keys.** A typo like `[[allows]]` must fail the
  run, not silently allow nothing.
- **NuGet and Maven names keep the caller's casing.** URLs lowercase NuGet ids;
  OSV matches the published casing (or `group:artifact`), so lowercasing the
  stored name broke advisory lookups once.
- **Aliases resolve to the real package.** For `"x": "npm:real-pkg@1"`, npm
  keys the path `node_modules/x` but stores `"name": "real-pkg"` in the entry.
  Use `Entry::name` first and fall back to the path segment; auditing the alias
  name 404s and hides the real advisories.
- **`docs/` is local-only.** It is in `.gitignore` on purpose; do not track it,
  link to it from user-facing docs, or delete it from disk.
- **CI uses `--locked`.** Keep it on clippy and test commands, or CI can pass on
  crate versions that are not in `Cargo.lock`.
- **The action's `ref` input is the real pin.** `uses: ...@v1` pins the workflow
  file, not the binary; the install step builds `ref` (tag or branch). The job
  also replaces `.depvet.toml` with the base revision's copy (or removes it)
  before `dep-vet lock`, so a PR cannot allowlist or loosen its own findings.
- **PR comments are capped at 60,000 bytes** because GitHub rejects bodies over
  65,536 characters. The full report is printed to the job log as well.
- **Workflow YAML is not covered by `cargo test`.** Validate it with
  `ruby -ryaml -e 'YAML.load_file(...)'`, and exercise the embedded shell with a
  stubbed `gh` and `dep-vet` before pushing. Inputs reach the script only through
  quoted `env:` values (`LOCKFILE`, `BASE_INPUT`, `PR_BASE`, `PR_NUMBER`,
  `REPOSITORY`); never interpolate `inputs.*` into shell text. The report is
  written to `$GITHUB_STEP_SUMMARY` before any comment attempt, a read-only
  token prints `::warning::` and continues, and the job exits only on status >=
  2 so warnings still pass. A `vX.Y.Z` ref installs with `--tag`, other refs
  with `--branch`. Third-party actions are avoided on purpose: this repo should
  not add supply-chain surface to a supply-chain tool.
- **Claude's exit 2 is not dep-vet's exit 2.** In Claude Code, exit 2 from a
  PreToolUse hook means BLOCK; in dep-vet it means HIGH risk. `hook claude` owns
  the mapping: it always exits 0 and prints exactly one
  `hookSpecificOutput` object (`permissionDecision` deny/ask) or nothing.
  Never let `guard`'s 0/1/2/3 leak, and never use exit 2 as the deny path.
- **The hook budget is enforced by a child process.** `hook claude` spawns
  `guard --check --json` and kills it at `HOOK_BUDGET_SECONDS` (8). Threads
  cannot be cancelled and the HTTP agent waits 20 seconds, so in-process
  deadlines would be fiction. Generated settings use `timeout: 30` so the child
  loses first.
- **The hook strips `DEPVET_*` overrides.** `DEPVET_REGISTRY_BASE`,
  `DEPVET_OSV_BASE`, `DEPVET_DOWNLOADS_BASE`, `DEPVET_NO_CACHE`, and the rest
  are removed from the child; only `DEPVET_CACHE_DIR` and `DEPVET_DEBUG` pass.
  There is no `DEPVET_HOOK_TIMEOUT`: the hook budget is the constant
  `HOOK_BUDGET_SECONDS`, and `guard` has no deadline of its own. `DEPVET_HOOK_TEST_BASE` is a
  `cfg!(debug_assertions)` seam for `tests/cli.rs` only and is absent from
  release builds; do not make it unconditional.
- **`hook install` merges, never rewrites.** It preserves unknown keys and other
  matcher groups, is idempotent byte-for-byte, removes only its own handler, and
  refuses malformed JSON with exit 3 and no write. Writes are atomic
  (sibling temp file then rename). The settings `command` is a shell string; the
  binary path must be absolute and quoted when it has spaces.
- **Every publishing job declares an environment.** `ghcr`, `linux-packages`,
  `mcp-registry`, `npm-publish` and `crates-io` are the environments behind the
  Deployments page; they also give each channel its own protection rules. Adding
  a publish job means adding an environment, or the channel is invisible there.
- **Docker images come from the Release workflow, not the release event.**
  `cargo-dist` creates the release with `GITHUB_TOKEN`, and GitHub never starts
  workflows from token-created releases, so `.github/workflows/docker.yml`
  triggers on `workflow_run` of `Release` and reads the tag from
  `workflow_run.head_branch`. `workflow_dispatch` takes a tag for backfills; the
  tag must start with `v<digit>`. Both musl assets are checksum-verified and
  buildx pushes one index with `linux/amd64` and `linux/arm64` plus `latest`.
  The base is `gcr.io/distroless/static-debian12:nonroot@sha256:...`, pinned by
  digest and refreshed by Dependabot's `docker` ecosystem. Distroless is chosen
  because it has no `RUN` step, so buildx needs no QEMU; it also means the
  container has no shell. The build carries `--sbom=true` and
  `--provenance=mode=max`, then signs the pushed digest keyless with a
  checksum-pinned cosign and verifies that signature. `latest` only moves for
  `vX.Y.Z` tags; a prerelease tag produces an image with no `latest` move. The
  dispatch tag must match `^v[0-9]+\.[0-9]+\.[0-9]+(-...)?$` before it reaches
  `GITHUB_OUTPUT`. The job smoke tests the published image (`--version`, and
  exit 2 for a HIGH finding), so a broken image fails the workflow instead of
  the user.
- **Linux packages come from the attested musl archives.** `.github/workflows/packaging.yml`
  triggers on `workflow_run` of `Release` and rebuilds `.deb`, `.rpm`, `.apk`, and
  pacman packages with a checksum-pinned nfpm, then uploads them with
  `gh release upload --clobber`. Only stable `vX.Y.Z` tags are packaged. The
  packages install `/usr/bin/dep-vet` and documentation, and carry **no**
  maintainer scripts: an installer for a supply-chain tool must not run code of
  its own. `packaging/nfpm.yaml` reads `DEPVET_VERSION`/`DEPVET_ARCH`, so keep it
  free of absolute paths and run it from a staging directory. The packages are
  attested by `actions/attest-build-provenance`, but the claim names
  `refs/heads/main`: GitHub's OIDC token describes the dispatch ref, not the tag
  the job checks out, so verification uses `--source-ref refs/heads/main`. AUR
  (`packaging/aur/PKGBUILD`, `dep-vet-bin`) is published by hand with the
  release checksums; `.SRCINFO` is generated, never edited. The smoke test
  compares `dep-vet --version` with the tag's version output, never a literal:
  a hardcoded `0.13` failed the 0.14.0 run after the packages themselves built.
- **`update` is guidance, never a verdict or an installer.** `src/update.rs`
  reads one GitHub document, compares `semver`, and prints the channel command.
  Exit codes are `0` current, `1` newer with `--check`, `3` check failed; it must
  never return `2`. Channel detection is a pure function over the executable
  path, `/.dockerenv`, and distro marker files, so it stays testable; do not
  spawn `dpkg`/`rpm`/`pacman` to ask. `DEPVET_UPDATE_BASE` is a test seam and is
  only honoured with `DEPVET_ALLOW_INSECURE_BASES=1`, like every other override.
  It never self-updates: a supply-chain tool that replaces its own binary needs
  attestation checks this command does not perform. The passive hint is gated by
  `update::should_hint` (human report, both TTYs, exit `0`/`1`, no `CI`, no
  `TERM=dumb`, no opt-out) and writes one line to stderr; it never touches stdout
  and never changes the exit code.
- **The MCP Registry listing is `io.github.nassih-yassine/dep-vet`.** The
  registry verifies npm ownership through `mcpName` in the published
  `package.json`, so a new version must be on npm before publishing, and
  `server.json` must name that same version. `.github/workflows/mcp-registry.yml`
  runs on the Release workflow and skips with a notice when npm does not have
  the version yet; dispatch it after `npm publish`. It pins
  `mcp-publisher` to a version plus sha256 (no third-party action), validates
  `server.json`, logs in with GitHub OIDC, and publishes. `server.json` passes
  `mcp-publisher validate`.
- **The Homebrew tap updates itself.** `nassih-yassine/homebrew-tap` runs
  `scripts/update_formula.py` daily (and on dispatch) to rewrite
  `Formula/dep-vet.rb` from the public release API, then validates it with
  `ruby -c` and commits only when the version moved. The tap pulls, so it needs
  no token with write access to this repo. The script picks the four platform
  tarballs, reads each `.sha256` asset, rejects a non-`vX.Y.Z` tag, and is
  idempotent. Do not hand-edit the formula; change the template in that script.
  Homebrew strips the single top-level directory in each archive, so `install`
  is `bin.install "dep-vet"`.
- **The crate is published from CI too.** `.github/workflows/cargo-publish.yml`
  runs on the Release workflow, checks out the tag, skips with a notice when
  crates.io already serves the version (a plain 404-free `curl` probe), and
  publishes `cargo publish --locked` inside the protected `crates-io`
  environment. The token there is scoped to `publish-update` for this crate; do
  not widen it. crates.io has no OIDC trusted publishing for cargo, so this is a
  bearer token, never described as provenance.
- **npm is published from CI with provenance.** `.github/workflows/npm-publish.yml`
  runs after the Release workflow (or by dispatch with a tag), validates the
  tag against `Cargo.toml`, rebuilds and attests the package from the release
  assets, publishes with `--provenance`, then dogfoods the published version and
  checks the registry provenance attestation. Publishing is trusted publishing
  (OIDC) only: there is no `NPM_TOKEN`/`NODE_AUTH_TOKEN` fallback, and the job
  fails closed when the id-token endpoint is unavailable. Never publish by
  hand: a workstation upload carries no provenance. If account-level 2FA blocks
  trusted publishing, fix the npm account configuration rather than adding a
  token; record any deliberate exception in CHANGELOG.
- **Release assets are verified by attestation, not only checksum.**
  `scripts/build-npm-packages.py` and the Docker workflow both run
  `gh attestation verify` with `--signer-workflow <repo>/.github/workflows/release.yml`
  and `--source-ref refs/tags/vX.Y.Z`. The full-URI `@refs/tags/...` form of
  `--signer-workflow` is rejected by gh; use the `owner/repo/path` form and pin
  the ref with `--source-ref`. `github-attestations = true` in
  `dist-workspace.toml` is what produces them, so do not drop that line.
- **npm packaging has no install script.** `npm/dep-vet` bundles all five
  platform binaries and selects one at runtime; it never downloads at install
  time and has no platform-package dependencies. `scripts/build-npm-packages.py`
  verifies each release archive's `.sha256`, extracts the binaries, and packs
  the scoped `@nassihyas/dep-vet` package. `dist-npm/` is gitignored. The
  unscoped name `dep-vet` is rejected (too similar to `depvet`) and the
  platform package names were flagged as spam and deprecated, so do not
  revive the per-platform layout.
- **MCP lockfile diffs share the CLI implementation.** `diff_lockfile` is the one
  differential audit for `lock` and `vet_lockfile_change`; it covers npm and
  JSR, attaches dependency paths, includes skipped entries as errors, and keeps
  parser notes. MCP passes `allow_progress = false`, maps `exit_code == 3` to
  `isError`, and never silently drops a partial result.
- **Archive caps are parsed safely.** `MAX_DOWNLOAD_MB` (1024),
  `MAX_TOTAL_MB` (1024), `MAX_FILE_MB` (512), `MAX_DECOMPRESSED_MB` (2048), and
  `MAX_ENTRIES` (1,000,000) bound `.depvet.toml`. Values above them are
  `LimitTooLarge`; `limits()` uses `checked_mul` and saturates only for
  manually constructed configs that bypassed parsing.
- **MCP validates JSON-RPC before dispatch.** `handle` requires
  `"jsonrpc": "2.0"`, a string method, and a string/number/null id (or no id for
  a notification). Invalid notifications get no response; invalid requests get
  `-32600`; batch arrays are rejected. Tools are not called before validation.
- **MCP stdio is newline-delimited JSON, not LSP framing.** `src/mcp.rs` reads
  with `read_line_bounded`, which never allocates past `MAX_LINE_BYTES` plus a
  two-byte lookahead, drains an oversized line to its newline, and recovers for
  the next request. A final unterminated line at EOF is processed; a partial
  JSON line becomes `-32700`. Lines over 1 MiB get `-32600`. It writes only JSON-RPC
  objects to stdout; logs and panics go to stderr. Notifications get no
  response, unknown methods `-32601`, bad arguments `-32602`, tool failures an
  `isError` result. `serve` takes a `call_tool` closure; tool logic in `main.rs`
  reuses `audit_intent`/`audit_specs`, validates every ecosystem and spec, caps
  the command at `intent::MAX_COMMAND_BYTES` and summaries at 20k chars, and
  canonicalizes lockfiles so they stay under the server's cwd. Never draw the
  progress bar from this path.
- **The intent parser is best-effort, not a shell.** It splits on `&& || ; |`
  and newlines outside quotes, follows one `sh -c`, and records a note for every
  install-like command it cannot parse, every URL/VCS/path spec, and every
  invalid package name. A bare install becomes a lockfile intent (exit 3 from
  `guard`), never a silent pass.
- **`lockfile::at_ref` must run git in the lockfile's directory.** A bare
  filename has `parent() == Some("")`, which git rejects; the empty-parent case
  falls back to `.` and has a regression test. Object paths are rebuilt with
  `/` separators (`git_path`) so a nested lockfile works on Windows, the ref is
  rejected when empty or starting with `-`, and `git show` gets
  `--end-of-options`. A nested-lockfile test runs on every OS.
- **Ambient `GIT_DIR` breaks git discovery in child processes.** Git hooks
  export `GIT_DIR` (and friends), which overrides `current_dir` discovery:
  the nested-lockfile test's temp repo and `at_ref` itself then operate on
  the hook's repository. Both clear `GIT_ENV_TO_CLEAR` (`GIT_DIR`,
  `GIT_WORK_TREE`, `GIT_INDEX_FILE`, and related repo-pointer variables) so
  the directory decides. Reproduced by running the nested test with
  `GIT_DIR` set to another repository's git dir. The shared git helpers in
  `tests/cli.rs` clear the same variables, and `.githooks/pre-push` unsets
  them before running the suite — under the hook their absence once let
  temp-repo commits land on the real HEAD and contend on its index lock.
- **Platform differences are part of CI.** The `test` job matrixes ubuntu,
  macos, and windows; fmt, clippy, and cargo-audit run only on Linux. Tests that
  spawn `sh`, set Unix permissions, or rely on inotify are `#[cfg(unix)]` or
  `#[cfg(target_os = "linux")]`. `cache_directory` is a pure function of an env
  lookup plus a `windows` flag: `DEPVET_CACHE_DIR`, `XDG_CACHE_HOME`,
  `LOCALAPPDATA` (Windows), then `HOME`/`USERPROFILE` + `.cache/dep-vet`, and the
  Windows branch is unit-tested on every OS.
- **ureq caps bodies at 10 MB.** `registry.rs` raises the limit to 64 MB; the
  `aws-sdk` packument proves why. Removing it silently truncates large packages.
- **Automation publishers** (`GitHub Actions`, `[bot]` accounts) are not
  maintainer handoffs. They must not raise `publisher-not-maintainer`.
- **Publisher is not a maintainer history.** `_npmUser` is one version's
  publisher; the maintainer list is current. The signal is a proxy, so word it
  as one and never claim ownership changed.
- **Typosquat list is a seed**, not a download ranking. Never source candidates
  from npm's search endpoint. Names under 4 chars are intentionally skipped.
- **`signals.rs` stays pure.** Time enters as `now: i64` (Unix seconds) so
  freshness rules are deterministic in tests.
- **Branding lives in `assets/banner.txt`.** `src/branding.rs` pulls it in with
  `include_str!`; `LOGO_BLOCKS` and `HELP_HEADER` are the same constant. Edit the
  text file once. The banner prints only on a terminal, never in JSON or pipes.
  The README uses `assets/banner.png`, not the text.

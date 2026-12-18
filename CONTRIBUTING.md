# Contributing to dep-vet

Bug reports, false-positive reports, and missing ecosystems are the most useful
contributions. A finding you believe is wrong is worth an issue on its own.

## Before you start

- **Security issue?** Report it privately, per [SECURITY.md](SECURITY.md). Never
  open a public issue for one.
- **Bug?** Include the output of `dep-vet --version`, the exact command, what
  you expected, what happened, and the exit code.
- **New ecosystem, new signal, or a behaviour change?** Open an issue first. It
  changes scope, and a rule that cannot cite evidence does not ship.

## Set up

Rust 1.88 or newer (`rust-version` in `Cargo.toml`). Then:

```sh
git config core.hooksPath .githooks   # once per clone
cargo build
```

The hooks vet staged lockfiles on commit, and run fmt, clippy, tests, plus the
workflow and MCP self-scans on push. Do not use `--no-verify`; fix the failure.

## Checks

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
```

Clippy warnings are errors. CI runs the tests on Linux, macOS, and Windows, so
anything that spawns `sh`, sets Unix permissions, or relies on inotify needs
`#[cfg(unix)]` or `#[cfg(target_os = "linux")]`.

## Tests

Every change ships with tests. For a bug, write the failing test first and
watch it fail.

Tests must not touch the network or the real cache. `tests/cli.rs` starts a
local fake registry and points `DEPVET_REGISTRY_BASE`, `DEPVET_DOWNLOADS_BASE`,
and `DEPVET_OSV_BASE` at it, with `DEPVET_NO_CACHE=1` except in cache tests. A
test that reaches npmjs.org, osv.dev, or `~/.cache/dep-vet` is a bug.

Actively try to break it: malformed registry JSON, future timestamps, path
traversal in specs, huge packuments, closed pipes, missing fields.

## Rules that shape the code

These are not style preferences. A change that breaks one of them will be
declined.

- **Exit codes are a contract.** `0` clean, `1` warnings, `2` high risk, and
  `3` means the check could not run. Never fold `3` into a verdict. Never call
  `Cli::parse()`, which exits `2` on usage errors.
- **Every finding cites a URL.** A rule that cannot link its evidence does not
  ship.
- **No score, and no LLM in a verdict.** Evidence and severity, nothing to hide
  behind.
- **A missing signal is `not checked`, never clean.** Coverage differs per
  registry, and the report has to say so.
- **A failed advisory check is a WARN finding** and exits `1` at the default threshold, never a clean `0`.

## Style

- Keep `src/signals/` pure: `PackageMeta` plus `now` in, findings out.
- Small modules with one job, matching the existing layout.
- No new dependency without a stated reason in the PR, and ledger entries in
  `Cargo.lock` are reviewed like code.
- Update `README.md`, `SECURITY.md`, and `CHANGELOG.md` in the same change that
  moves a limit. A feature is not done while the docs still state an old one.

## Commits and pull requests

- Conventional commit subjects: `feat:`, `fix:`, `docs:`, `test:`, `chore:`,
  `refactor:`, `perf:`, `ci:`.
- One logical change per pull request, with its tests and a `CHANGELOG.md` entry
  under `Unreleased` when behaviour is user-facing.
- Fill in the pull request template: what changed, why, and the commands you ran
  with their result.

By contributing you agree that your contribution is licensed under the
project's MIT license, and that you will follow the
[Code of Conduct](CODE_OF_CONDUCT.md).

## Development

The commands live in [Set up](#set-up) and [Checks](#checks); this section
covers the rest of the tooling.

The standalone `fuzz/` crate is a separate Cargo workspace (not built by normal
`cargo test`) and uses a narrow optional `fuzz-api` feature. With a nightly
toolchain and `cargo-fuzz`, run a target from that directory:

```sh
cd fuzz
cargo fuzz run lockfile_parse -- -max_total_time=600 -max_len=65536
```

See `fuzz/README.md` for all nine targets and the committed seed corpus. The
weekly `fuzz` workflow is non-required and uploads crash artifacts on failure.

The tracked hooks in `.githooks/` are enabled once per clone (see
[Set up](#set-up)): `pre-commit` vets staged lockfiles (`lock --base HEAD`; full
`audit` for a newly added file; blocks on exit 2/3). `pre-push` runs fmt, clippy,
the full test suite, then the workflow and MCP self-scans.

The CI `dogfood` job runs `dep-vet audit Cargo.lock`, scans every hand-written
workflow, and scans the MCP configs on every push. The generated `release.yml`
is printed to the step summary instead of failing the job.

### File layout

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

## Roadmap

Maven version ranges and `LATEST`/`RELEASE` resolution, and JDK-based profile
activation (a JVM is not present). Those are the only unbuilt features; the
limits tables describe what registries publish, not missing work.

What is built and what is next lives in the
[wiki roadmap](https://github.com/nassih-yassine/Dep-Vet/wiki/Roadmap). Bugs and
feature requests go to the
[issue tracker](https://github.com/nassih-yassine/Dep-Vet/issues).

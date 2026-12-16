# Standalone fuzz crate

This directory is a separate Cargo workspace (`[workspace]` in `Cargo.toml`)
so the normal `dep-vet` build and `Cargo.lock` do not compile or resolve fuzz
dependencies. The path dependency enables only the `fuzz-api` feature, whose
entry points perform no I/O and stay bounded.

## Run

Requires a nightly toolchain and `cargo-fuzz` (CI pins
`nightly-2026-12-01` and `cargo-fuzz 0.13.2`; update both intentionally):

```sh
cargo install cargo-fuzz --version 0.13.2 --locked
cd fuzz
cargo fuzz run lockfile_parse -- -max_total_time=600 -max_len=65536
```

Each target accepts a bounded input:

| Target | What it exercises |
|---|---|
| `lockfile_parse` | Every supported lockfile parser, selected by the first byte |
| `archive_extract` | Bounded tar.gz, zip, and gem extraction |
| `manifest_and_plan` | npm manifest parsing, spec splitting, and range matching |
| `registry_json` | npm, PyPI, crates.io, and OSV JSON decoders |
| `cache_bundle_import` | Gzip cache-bundle decode with 64 KiB compressed/decompressed caps |
| `date_and_version` | RFC 3339 parsing/formatting and version comparison |
| `intent_parse` | Shell install-intent parsing and command cap |
| `workflows_scan` | GitHub Actions text scanner |
| `mcp_config_scan` | MCP JSON and TOML config text scanners |

`corpus/` contains small committed seeds derived from `tests/fixtures/` plus
minimal hand-written inputs. Build output, artifacts, and coverage are ignored.

The weekly `.github/workflows/fuzz.yml` workflow is non-required and uploads
crashes if a run finds one. A crash is a bug: add a failing regression test
first, fix it, then keep the minimized artifact out of git.

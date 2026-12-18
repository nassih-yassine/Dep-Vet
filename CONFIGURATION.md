# Configuration

This page holds the configuration details from [README.md](README.md).

[← Back to README](README.md)

## Adopting on a repository that already has findings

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

## Private registries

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

[← Back to README](README.md)

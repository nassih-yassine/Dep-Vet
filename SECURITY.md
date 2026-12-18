# Security policy

## Reporting a vulnerability

Report suspected vulnerabilities privately through GitHub's
[security advisory form](https://github.com/nassih-yassine/Dep-Vet/security/advisories/new).
Do not open a public issue for a vulnerability in dep-vet itself.

Include the version (`dep-vet --version`), the platform, the command, and the
smallest input that reproduces it. If the issue is a missed detection, include
the package, version, and the behaviour that should have been reported. Please
do not attach malware; a hash, a URL, and a description are enough.

Expect an acknowledgement within a few days. Once a fix ships, the advisory
credits you unless you ask otherwise.

## Local-first, zero telemetry

Dep-Vet runs as one local binary. It makes these outbound requests:

- Registries and package hosts named in the outbound URL policy
  (`registry.npmjs.org` and `api.npmjs.org` for downloads counts,
  `pypi.org`/`files.pythonhosted.org`, `crates.io`/`static.crates.io`,
  `proxy.golang.org`, `jsr.io`, `rubygems.org`,
  `api.nuget.org`/`globalcdn.nuget.org`,
  `search.maven.org`/`repo.maven.apache.org`/`dl.google.com`,
  `repo.packagist.org`/`dist.packagist.org`/`packagist.org`, `pub.dev`) with
  the package names and versions being checked.
- Advisory and repository services: `api.osv.dev`, `api.first.org` (EPSS),
  `www.cisa.gov` (KEV), and `api.deps.dev` (OpenSSF Scorecard).
- The passive update check: one unauthenticated `GET` to
  `api.github.com/repos/nassih-yassine/Dep-Vet/releases/latest` (exact host
  `api.github.com`) with `User-Agent: dep-vet/<version>`. It reveals the client
  IP and version to GitHub, sends no package data, and runs only on an
  interactive terminal outside CI. It is skipped for `hook`, `mcp`, `guard`,
  `watch`, `--json`, SARIF and file output, and after a HIGH or failed check.
  Opt out with `DEPVET_NO_UPDATE_CHECK=1` or `NO_UPDATE_NOTIFIER=1`.
- Archive, npm attestation, and NuGet registration-page URLs the registry
  declares, after the outbound URL policy validates them. A failed or
  over-limit page degrades to the flat-container version list, never to a
  clean result.
- Private registries you configure with `[[registries]]`: only the exact host
  and port you named, and only for packages whose scope or prefix matches. The
  bearer token is read from the environment variable that the per-user file
  names (`~/.config/dep-vet/registries.toml`); a repository file may route but
  never carry a credential. The token is not written to the cache or a report
  and is not sent to any other host (ureq drops `Authorization` on redirects).
  A routed package's name is never sent to the public download API. Unless the
  entry sets `probe_public = false`, dep-vet makes one unauthenticated public
  lookup of the name, which is the dependency-confusion check itself; the
  answer becomes a HIGH, WARN, or INFO finding. The probe asks the public
  registry directly, never a configured mirror, and is never cached. PyPI's
  probe has the same rule: public PyPI, not `DEPVET_PYPI_BASE` or pip's index.
- Route trust follows the source: a repository's `.depvet.toml` or `.npmrc`
  may route names to public hosts, but only user-level configuration
  (`~/.config/dep-vet/registries.toml`, `~/.npmrc`, pip's own config) may
  resolve to a private address or disable the probe. A project `.npmrc` never
  expands `${VAR}` and its `registry=` is ignored, and the reusable CI workflow
  sets `DEPVET_NO_NPMRC=1` because only `.depvet.toml` is substituted from the
  base revision.

That is the whole list. There is no account, no API key, no analytics, no crash
reporting, and no upload of lockfile paths, source, reports, or findings.
Registry responses are cached in a local SQLite file under `~/.cache/dep-vet`
(or the platform equivalent); `--no-cache` bypasses it.

The update check is also cached for 24 hours, and a failed check is remembered
for 6 hours so an offline machine does not retry it on every run. The same rule
applies to agent features: the Claude Code hook runs `guard` as a child process,
and `mcp` speaks JSON-RPC over stdio to the local process.

## Cache bundles and offline mode

`dep-vet cache export` writes a versioned gzip bundle containing raw cached
registry and OSV response bodies and prints the compressed bundle's SHA-256.
A bundle is not signed or authenticated: imported entries are **not independently verified registry evidence**, and `cache import` is an explicit decision to trust the bundle's producer (it prints a producer-trusted offline-only warning on success).
Import only bundles you control or trust, protect exports like the cache
itself (the export is written with `0600` permissions on Unix where supported),
and optionally pass `--sha256 <hex>` to verify transfer integrity before
decompressing; that checksum is optional, does not authenticate the producer,
and is not embedded in the bundle format. Verify a sidecar with `sha256sum`
or the digest printed by `cache export`; bundles without a checksum remain
importable.

Imported rows are stored in a separate `imported_cache` table. Only strict
`--offline` mode reads them; online checks never see them. The advisory age cap
is applied to each bundle entry's `fetched_at` timestamp, and future timestamps
are clamped to import time. Offline missing or over-age advisory data and
unrun dependency-confusion probes are reported as incomplete (exit `3`), never
clean.

The origin `http_cache` table and schema version stay at v1, so an older
binary sharing the cache ignores `imported_cache` and keeps using origin
responses. Running `mcp` or `watch` processes keep their existing connections
and see only `http_cache`; imported rows are not visible to them. Rolling back
to an older release likewise drops no origin rows, but that release may not
support offline mode or cache bundles, and `cache clear` removes the database
and both WAL/SHM sidecars including imported rows. Keep a `cache export` backup
before upgrading or rolling back if offline evidence matters.

## Scope

In scope: the CLI and its parsing of untrusted input (registry responses,
lockfiles, archives, config), archive extraction, the reusable GitHub Action,
and the release artifacts. The invisible-character and prompt-injection rules
are heuristics over package text: a hit means "look at this", not "malicious",
and a clean report does not prove the text is benign.

Out of scope: a verdict you disagree with when the evidence is accurate (open a
regular issue), vulnerabilities in the packages being audited, and findings that
require executing untrusted package code, which dep-vet deliberately never does.

## What dep-vet will not do

- It does not execute package code during `audit`, `lock`, `guard`, `inspect`,
  or `diff`.
- Agent hooks are advisory against a hostile agent. Absolute paths, `python -c`,
  nested subprocesses, and unparsed installs can bypass the command parser, and
  transitive dependencies are not checked. The hook fails open unless
  `--strict`.
- It does not extract archives to disk.
- It does not verify Sigstore signatures during an audit; `inspect npm` verifies
  them offline, and its report says exactly what was checked.

## TLS trust roots

Certificate verification follows the machine, not a frozen bundle. Roots are
picked in this order:

1. `DEPVET_CA_BUNDLE`: a PEM bundle to trust instead. Highest priority, so one
   tool can be pointed at a private CA without touching the machine.
2. `SSL_CERT_FILE`: the OpenSSL-compatible location, honoured when the explicit
   bundle is unset or empty.
3. The OS trust store, via `rustls-platform-verifier`, which is where a
   corporate TLS-inspecting proxy installs its CA.

A specific bundle replaces the store rather than adding to it: the bundle must
also carry the public roots the machine needs, or public registry handshakes
fail.

Verification is never disabled: there is no flag, variable, or build feature
that accepts an invalid certificate. A bundle that cannot be read, or that
holds no `CERTIFICATE` section, fails the check and leaves the client trusting
nothing; it never falls back to the bundled roots. `audit`, `lock`, and the
single-package commands exit `3`, `mcp` returns a tool error, `watch` keeps
running, and the agent hook fails open unless `--strict` is set.

## Outbound URL policy

Registry JSON is untrusted input. Before dep-vet fetches an archive or a
provenance document, the URL must pass `src/netpolicy.rs`:

- `https` only. Userinfo, non-default ports, and non-ASCII hosts are rejected.
- The host must be on the ecosystem allowlist below, matched exactly or as a
  subdomain suffix:

  | Ecosystem | Allowed hosts |
  |---|---|
  | npm | `registry.npmjs.org` |
  | PyPI | `files.pythonhosted.org`, `pypi.org` |
  | crates.io | `static.crates.io`, `crates.io` |
  | Go | `proxy.golang.org` |
  | RubyGems | `rubygems.org` |
  | NuGet | `api.nuget.org`, `globalcdn.nuget.org` |
  | Maven | `repo.maven.apache.org`, `dl.google.com` |
  | Composer | `repo.packagist.org`, `dist.packagist.org`, plus `github.com`/`api.github.com`/`codeload.github.com`, `gitlab.com`, or `bitbucket.org` only when `source.url` names the same provider; every provider's dist path must name the same owner/repo (GitLab subgroups included) |
  | Pub | `pub.dev` |
  | JSR | no archive URL is supported |

- Environment proxy variables are ignored. ureq would otherwise let
  `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY` resolve the target instead of the
  public-only resolver, which is the one place the private-address filter can be
  bypassed.
- Composer code hosts are source-bound. The origin is read only from
  `source.url`; the dist URL never declares itself. Outside the two Packagist
  hosts, the dist host must be exactly `github.com`, `api.github.com`,
  `codeload.github.com`, `gitlab.com`, or `bitbucket.org` (no subdomains), and
  the source host must be the same provider (`github.com` for the GitHub
  family). GitHub archive paths must contain the source owner/repo,
  case-insensitively, with a trailing `.git` stripped. The source claim is not
  independently verified: the downloaded archive must contain a `composer.json`
  whose `name` matches the requested package, or inspection exits `3`.
- IP-literal hosts must be globally routable. Loopback, RFC 1918, link-local
  (`169.254.0.0/16`, `fe80::/10`), CGNAT (`100.64.0.0/10`), ULA (`fc00::/7`),
  unspecified, multicast, broadcast, documentation (`2001:db8::/32`,
  `3fff::/20`), reserved, Teredo (`2001::/32`), discard-only (`100::/64`),
  local-use NAT64 (`64:ff9b:1::/48`), benchmarking (`2001:2::/48`), ORCHID
  (`2001:10::/28`, `2001:20::/28`), Drone (`2001:30::/28`), SRv6 (`5f00::/8`),
  the deprecated 6to4 relay (`192.88.99.0/24`), and IPv4-mapped IPv6 forms of
  all of these are refused. NAT64 (`64:ff9b::/96`), IPv4-compatible, and 6to4
  (`2002::/16`) addresses are judged by their embedded IPv4 address. This blocks the cloud metadata address
  (`169.254.169.254`) and local services.
- Archive fetches do not follow redirects automatically. dep-vet follows at
  most three, resolves relative `Location` values, revalidates every hop, and
  refuses an `https` to `http` downgrade. It never attaches an `Authorization`
  header.
- DNS is resolved once through a custom ureq resolver. Every non-public answer
  is discarded before the connection is made, and a hostname with no public
  answer fails with a clear error instead of falling back. This closes the
  resolve-then-rebind window.
- Threat feeds are not registry input. EPSS (`api.first.org`) and the CISA KEV
  catalog (`www.cisa.gov`) are fixed `https` hosts in `src/exploit.rs`; only a
  gated `DEPVET_EPSS_BASE`/`DEPVET_KEV_BASE` dev override can change them. The
  same resolver and public-IP filtering apply.
- The Scorecard lookup is fixed too: `api.deps.dev` in `src/scorecard.rs`. The
  repository is reduced to `host/owner/repo` for one of the three supported code
  hosts before it becomes a path segment, so a registry cannot redirect the
  request; the dev override is gated like every other one.

### Development overrides

`DEPVET_REGISTRY_BASE`, `DEPVET_OSV_BASE`, and the other `DEPVET_*_BASE`
variables are for local mirrors and tests. They are rejected unless
`DEPVET_ALLOW_INSECURE_BASES=1` or `--dev-registry` is passed. The gate allows
`http` and the exact configured host and port only; it does not add that host to
the production allowlist. A value with embedded userinfo is rejected, and every
error and `RegistryError` display redacts credentials rather than echoing them.
An active override prints one stderr warning and adds
`unofficial_registry: true` to JSON reports.

Any refusal is a tool error (exit `3`) with the offending host named; it is
never a clean result. The reusable GitHub Action does not set or forward these
variables.

### Pull-request policy

The reusable action runs on `pull_request`, where `actions/checkout` gives it
the pull request's merge commit. Before `dep-vet lock`, it replaces
`.depvet.toml` with the version from the base revision (or removes the file when
the base has none). A pull request therefore cannot add allow entries, disable
signals, or loosen `[policy]` to pass its own check. The step logs which policy
it used; a `git show` failure stops the job rather than falling back to the PR
copy. Local runs still read the working tree, because a local reviewer owns it.

## Verifying what you download

No channel asks you to trust a download blindly. Each one exposes a check you
can run yourself, and each proves something narrower than "this is safe".

| Channel | Integrity | Authenticity |
|---|---|---|
| GitHub release archives | `.sha256` sidecar and aggregate `sha256.sum` | SLSA provenance attestation from `release.yml` |
| npm | registry tarball digest | SLSA provenance from `npm-publish.yml` (npm trusted publishing) for 1.0.1 and later; 1.0.0 predates it |
| Docker | image digest | cosign keyless signature, plus SBOM and provenance attestations |
| crates.io | `.crate` checksum from the registry index | none: crates.io does not sign artifacts |
| `.deb`, `.rpm`, `.apk`, pacman | package contents, built in CI from the attested musl archives | SLSA attestation from `packaging.yml` (no GPG signature) |
| SBOM (`dep-vet.cdx.json`) | generated from the tagged tree | attestation from `sbom.yml` |

GitHub release archives:

```sh
sha256sum -c dep-vet-x86_64-unknown-linux-musl.tar.xz.sha256
gh attestation verify dep-vet-x86_64-unknown-linux-musl.tar.xz \
  --repo nassih-yassine/Dep-Vet \
  --signer-workflow nassih-yassine/Dep-Vet/.github/workflows/release.yml \
  --source-ref refs/tags/v1.10.0
```

npm: **1.0.0 carries no provenance** — it was uploaded manually before trusted
publishing was configured. 1.0.1 and later are published by CI with
`--provenance`, so the registry carries a SLSA attestation for them. Verify it
offline against the embedded Sigstore root:

```sh
dep-vet inspect npm @nassihyas/dep-vet@1.10.0
```

Trusted publishing is configured: `npm-publish.yml` validates the tag against
`Cargo.toml`, rebuilds from attested release assets, publishes with
`--provenance` using OIDC only (no `NPM_TOKEN` fallback), and fails closed if
GitHub's id-token endpoint is unavailable; `dep-vet inspect` verifies the
attestation offline. The attestation proves which workflow and commit built the
tarball; it does not prove the maintainer account was not compromised.

Docker, by digest rather than tag:

```sh
cosign verify "ghcr.io/nassih-yassine/dep-vet@sha256:310801fa0f59956ece101ae947253ef7265c829741abb0836082fd840fe5ac0d" \
  --certificate-identity-regexp '^https://github\.com/nassih-yassine/Dep-Vet/\.github/workflows/docker\.yml@' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

Build provenance and SBOM attestations are attached to the same digest
(`docker buildx imagetools inspect` lists them).

### Reproducible builds

Bit-for-bit reproducible builds are **not currently claimed**. Releases are
built with cargo-dist on GitHub-hosted runner images using the runner's
available Rust and C toolchains (the repository has no pinned
`rust-toolchain.toml` or fixed build container), and native dependencies such
as `ring` and bundled SQLite are compiled during the build; no
`--remap-path-prefix` or fixed `SOURCE_DATE_EPOCH` remapping is configured.
Small environment, toolchain, path, or archive-ordering differences can
therefore change artifact bytes.

Instead, every release archive carries a `.sha256` sidecar and aggregate
`sha256.sum`, plus a SLSA provenance attestation binding the artifact to the
release workflow, commit, and tag; Docker images are digest-pinned and
cosign-signed with build provenance and SBOM attestations. If reproducible
builds become a requirement, pin the toolchain and build image, remap paths,
and add a rebuild-and-compare CI check.

Linux packages are built by `packaging.yml` from the same two attestation-verified
musl archives, and they contain no maintainer scripts, so installing one runs no
code before the binary starts. Their provenance names the workflow and the branch
run, because GitHub's OIDC token describes the dispatch ref rather than the tag
that was checked out:

```sh
gh attestation verify dep-vet_1.10.0-1_amd64.deb \
  --repo nassih-yassine/Dep-Vet \
  --signer-workflow nassih-yassine/Dep-Vet/.github/workflows/packaging.yml \
  --source-ref refs/heads/main
```

They carry no GPG signature; if you need a signed channel, use the release
archives with the tag-pinned command above, or AUR, which checks the published
checksums.

SBOM (built by `sbom.yml` from the default branch checkout of the tag, so its
attested source ref is `refs/heads/main`):

```sh
gh attestation verify dep-vet.cdx.json \
  --repo nassih-yassine/Dep-Vet \
  --signer-workflow nassih-yassine/Dep-Vet/.github/workflows/sbom.yml
```

An attestation says which workflow and commit produced the artifact. It does not
say the code is free of bugs, and a valid signature is never described as trust.

## Supported versions

The latest release receives fixes. Older releases are not patched; upgrade
instead.

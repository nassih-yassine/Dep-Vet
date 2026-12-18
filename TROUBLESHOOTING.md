[← Back to README](README.md)

# Troubleshooting and exit codes

The [README](README.md#exit-codes-are-part-of-the-interface) carries the four-code
table: `0` no findings at WARN or above, `1` warnings, `2` high risk, `3` the
check could not run or could not finish. This page is what to do when a check
cannot run.

## When a check cannot run

If only the advisory service is unreachable, the report lists
`advisories (source unavailable)` under `not checked` (the reason also lands in
the JSON `notes`) and the default `--fail-on warn` exits `1`; `--fail-on high`
lets that outage pass instead. `not checked` never reads as clean, and a
report whose packages could not be checked says `INCOMPLETE` on its verdict
line rather than `INFO`. `3` exists so CI can tell "this package is risky" from
"the scanner broke or was called wrong". clap's own usage-error exit is `2`, which would read as "high
risk", so parse failures are remapped to `3`; `--help` and `--version` still
exit `0`.

## `--fail-on` and the effective exit status

`--fail-on` moves the threshold that fails the run. The default, `warn`, is the
table above. `--fail-on high` reports warnings but exits `0` unless a HIGH
finding exists; `--fail-on info` fails on any finding, including an
informational one (that exits `1`, never `2`). JSON and SARIF carry the same
effective exit status under their own field names (`exit_code` and `exitCode`),
so a script reading either cannot disagree with the process. The flag applies to `audit`, `lock`, and the single-package checks (`npm`,
`pypi`, `crates`, `go`, `jsr`, `gem`, `nuget`, `maven`, `composer`, `pub`).

## Commands that own their exit code

Commands that own their exit code (`guard`, `hook`, `update`, `plan`, `tree`, `sbom`,
`watch`, `inspect`, `diff`, `workflows`, `mcp-config`, `instructions`, `outdated`,
`mcp`, `fix`, `cache`, `completions`, `man`) refuse it with exit `3` rather than
ignoring it, including an explicit `--fail-on warn`; `guard` in particular keeps
the hook contract. `outdated --check` exits `1` when something is behind and `3`
when a package cannot be checked. `3` is never folded into `0`, `1`, or `2`.

## A worked example

A reproducible run on a real project, with captured output and why one audit
honestly exits `3`, lives in
[`examples/nodegoat`](examples/nodegoat).

## Common failures

### Offline mode and missing cache entries

`--offline` (or `DEPVET_OFFLINE=1`) makes strict offline mode: no request ever
leaves the machine. Cached fresh and stale entries are served; a missing
response, a missing or over-age advisory answer, an uncached archive, or an
incomplete dependency-confusion probe is reported as not checked and exits `3`,
never as clean. `--offline` conflicts with `--no-cache`, and it works for
`audit`, `lock`, `npm`/other ecosystem checks, `plan`, `inspect`, `diff`,
`guard`, `mcp`, and `update` when the needed entries are in the cache. `fix`
can still print an offline plan, but `fix --apply` is refused in offline mode
because it runs the package manager, which can use the network.

Check what is cached with `dep-vet cache info`; the cache is never required
online, so a missing or corrupt database only means every request goes to the
network and `cache clear` is always safe.

### `404` never falls back to stale data

Responses are cached in `~/.cache/dep-vet` (platform equivalent elsewhere):
registry metadata for 24 hours, advisories for five minutes, verified archives
for 30 days. A fresh entry skips the network; a stale entry is used after a
network error, `5xx`, or `429`, and a `404` never falls back. `--no-cache`
bypasses it for one run.

### A TLS bundle that cannot be read

TLS verification follows the machine instead of a frozen root list: the OS trust
store by default, so a corporate TLS-inspecting proxy works without flags.
`DEPVET_CA_BUNDLE` names a PEM bundle to trust instead, and `SSL_CERT_FILE` is
honoured when it is unset. A specific bundle **replaces** the store rather than
extending it, so include the public roots the machine needs. A bundle that
cannot be read or holds no certificate fails the check (exit `3`) and never
falls back to the bundled roots; `mcp` reports it as a tool error, `watch` keeps
running, and the agent hook fails open unless `--strict`. Verification cannot
be disabled.

### The 64 MB HTTP body cap

The HTTP response body cap is 64 MB; a larger packument is a tool error (exit
3), not a truncated parse.

### An unreachable private registry

Each routed request is still exit `3` when the host cannot be read: an
unreachable private registry is not a clean package. A routed name never falls
back to the public registry, and a failed dependency-confusion probe is INFO,
never silence.

### `INCOMPLETE` versus `INFO`

`not checked` never reads as clean, and a report whose packages could not be
checked says `INCOMPLETE` on its verdict line rather than `INFO`. A signal the
registry does not expose is listed under `not checked`, not silently treated as
a pass.

[← Back to README](README.md)

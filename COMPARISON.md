# How Dep-Vet compares

Dep-Vet answers one question: **what is this package, before I trust it?**
Most tools in this space answer a different one: **what is already in my
dependency graph, and is it known-bad?** Both questions matter. They run at
different moments.

| Tool | Question it answers | When it runs | Coverage | What backs a finding |
|---|---|---|---|---|
| **Dep-Vet** | Is this exact package/version safe to add? What did this lockfile change introduce? | Before install, or on a pull request | npm, PyPI, crates.io, Go, JSR, RubyGems, NuGet, Maven/AndroidX, Composer, pub.dev | Registry fields, OSV advisories, EPSS/KEV, Scorecard, workflow and MCP-config lines; a URL for every finding |
| [`cargo-vet`](https://github.com/mozilla/cargo-vet) | Have trusted auditors reviewed this crate version under our policy? | After a `Cargo.lock` change, in CI | Rust crates | Human audit entries and imported audit sets |
| [`cargo-deny`](https://github.com/EmbarkStudios/cargo-deny) | Does our crate graph pass license, ban, advisory, and source policy? | On `Cargo.lock`, in CI | Rust crates | Advisory databases plus your policy file |
| [`cargo-audit`](https://github.com/rustsec/rustsec) | Does `Cargo.lock` contain crates with RustSec advisories? | After resolution | Rust crates | RustSec advisory IDs |
| [`npm audit`](https://docs.npmjs.com/cli/commands/npm-audit) | Does `package-lock.json` contain packages with npm advisories? | After resolution or install | npm | npm advisory database IDs |
| [Socket.dev](https://socket.dev) | Is this package risky or malicious according to Socket's analysis or firewall? | Before install with Firewall; repository scans in CI | Many ecosystems | Socket's proprietary signals and scores |
| [`vetdeps`](https://www.npmjs.com/package/vetdeps) | Is this npm name the package I think it is? | Before `npm install`; preinstall and agent hooks | npm | npm registry reputation and OSV/malware IDs |

## Dep-Vet is not cargo-vet

`cargo-vet` is Mozilla's tool for recording and enforcing **human audits** of
Rust crates. It answers: *has a trusted entity audited this exact crate version
for the criteria our project requires?* It runs after Cargo has resolved the
graph, and it does not scan npm, PyPI, install scripts, or agent configuration.

Dep-Vet runs **before** a package is added, across ten ecosystems, and returns
automated findings with evidence links. If you maintain a Rust project with an
audit policy, use both: `cargo-vet` for the policy, Dep-Vet for the pre-install
check on a crate you are about to add.

## Dep-Vet and vetdeps overlap most

`vetdeps` is the closest neighbour: it checks an npm package name before
install, catches typosquats and known malware, and can gate installs and AI
agents. If your whole dependency surface is npm and you want a preinstall gate,
it is a reasonable choice.

Dep-Vet differs in scope and output: ten ecosystems; lockfile audit and diff;
archive inspection; SBOM and SARIF output; workflow, MCP-config, and agent
instruction scanning; an MCP server; and an evidence URL for every finding,
plus exit code `3` when a check could not run. Dep-Vet does not add a
`preinstall` script to your `package.json`.

## Dep-Vet and Socket

Socket is a hosted platform. Its Firewall can block malicious packages before
install, and its SCA product scans repositories and pull requests. Full
analysis needs an account or API token, and its risk signals are proprietary.

Dep-Vet is a local binary with no account, no telemetry, and no score. Every
finding links to a public source: an OSV record, a registry field, an EPSS/KEV
entry, a Scorecard result, or a line in your workflow or MCP config. Use Socket
when you want a managed firewall and dashboard; use Dep-Vet when you want a
local check in a terminal, an agent hook, or a CI job.

## When to use both

| If you… | Use |
|---|---|
| Maintain a Rust audit policy | `cargo-vet` for the policy, Dep-Vet before adding a crate |
| Want an npm-only preinstall gate | `vetdeps` or Dep-Vet |
| Need a hosted firewall and dashboard | Socket, with Dep-Vet for local pre-install checks |
| Gate pull requests across ecosystems | `dep-vet lock` or `dep-vet audit` in CI |
| Review a release without installing it | `dep-vet inspect` |

## Name and affiliation

Dep-Vet is **not affiliated** with Mozilla, the RustSec project, npm, Socket,
or the `vetdeps` maintainers. The names are close because they describe the
same verb. The jobs differ; the table above is the whole claim.

Back to the [README](README.md).

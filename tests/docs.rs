//! Docs that quote a release pin must follow the reusable workflow's default.
//!
//! `.github/workflows/dep-vet.yml` carries `on.workflow_call.inputs.ref.default`.
//! The README and the example workflow copy that tag in three places, and a
//! release bumps the default. Nothing used to notice when a copy was left
//! behind, so users cloned a snippet that installed an old binary.

use std::path::{Path, PathBuf};

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn read(relative: &str) -> String {
    let path = repo_root().join(relative);
    // Windows checkouts use CRLF; markdown assertions compare whole lines.
    std::fs::read_to_string(&path)
        .unwrap_or_else(|error| {
            panic!("cannot read {}: {error}", path.display());
        })
        .replace("\r\n", "\n")
}

/// The `default:` value of the workflow's `ref` input.
fn workflow_default_ref() -> String {
    let body = read(".github/workflows/dep-vet.yml");
    let mut in_ref_input = false;
    for line in body.lines() {
        let trimmed = line.trim();
        if trimmed == "ref:" {
            in_ref_input = true;
            continue;
        }
        if in_ref_input {
            if let Some(value) = trimmed.strip_prefix("default:") {
                let value = value.trim().trim_matches('"').trim_matches('\'');
                assert!(
                    value.starts_with('v'),
                    "workflow ref default is not a tag: {value}"
                );
                return value.to_string();
            }
            // Another key at the same or lower indentation ends the input.
            if !trimmed.is_empty() && !line.starts_with("        ") {
                break;
            }
        }
    }
    panic!("no default under `on.workflow_call.inputs.ref` in dep-vet.yml");
}

/// Tags quoted after `dep-vet.yml@`, in `ref:` values, and in `refs/tags/`
/// attestation examples. Quotes around a YAML value and commented-out
/// examples are handled so a reshaped pin cannot be skipped silently.
fn quoted_tags(body: &str) -> Vec<String> {
    let mut tags = Vec::new();
    for line in body.lines() {
        let line = line.split('#').next().unwrap_or("");
        for marker in ["dep-vet.yml@", "refs/tags/"] {
            let mut rest = line;
            while let Some(index) = rest.find(marker) {
                let after = &rest[index + marker.len()..];
                if let Some(tag) = take_tag(after) {
                    tags.push(tag);
                }
                rest = after;
            }
        }
        if let Some(index) = line.find("ref:") {
            let tag = take_tag(&line[index + "ref:".len()..]);
            tags.extend(tag);
        }
    }
    tags
}

fn take_tag(after: &str) -> Option<String> {
    let after = after.trim_start().trim_start_matches(['"', '\'']);
    let tag: String = after
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        .collect();
    (tag.starts_with('v') && tag.len() > 2).then_some(tag)
}

fn assert_pins_follow_the_default(relative: &str) {
    let default = workflow_default_ref();
    let body = read(relative);
    let tags = quoted_tags(&body);
    assert!(
        tags.iter()
            .any(|tag| tag.as_bytes().get(1).is_some_and(u8::is_ascii_digit)),
        "{relative} no longer quotes a release tag; the pin test cannot guard it"
    );
    let stale: Vec<&String> = tags.iter().filter(|tag| **tag != default).collect();
    assert!(
        stale.is_empty(),
        "{relative} quotes {stale:?} but the reusable workflow defaults to {default}"
    );
}

#[test]
fn quoted_pins_are_parsed_not_skipped() {
    // YAML allows `ref: "v1.2.3"`; a parser that takes raw characters after
    // the marker would drop it and let a stale quoted pin ship.
    let body = "      ref: \"v1.2.3\"\n      uses: x/dep-vet.yml@'v1.2.3'\n";
    let tags = quoted_tags(body);
    assert_eq!(tags, vec!["v1.2.3".to_string(), "v1.2.3".to_string()]);
}

#[test]
fn every_pin_shape_is_present_in_the_docs() {
    // Counts are minimums so a deleted or reshaped pin fails loudly instead of
    // silently reducing coverage. Bump them when the docs add an example.
    let readme = quoted_tags(&read("README.md"));
    assert!(
        readme.len() >= 3,
        "README should quote 3 pins (uses, ref, refs/tags), found {readme:?}"
    );
    let example = quoted_tags(&read("examples/github-action.yml"));
    assert!(
        example.len() >= 2,
        "example should quote 2 pins (uses, ref), found {example:?}"
    );
}

#[test]
fn readme_pins_match_the_workflow_default() {
    assert_pins_follow_the_default("README.md");
}

#[test]
fn example_workflow_pins_match_the_workflow_default() {
    assert_pins_follow_the_default("examples/github-action.yml");
}

/// Version pins in the npm tarball README: the inspect example
/// (`dep-vet@<version>`) and the Docker image tag (`dep-vet:v<version>`).
/// These shapes carry no `ref:`/`refs/tags/` marker, so `quoted_tags` cannot
/// see them; take them explicitly so a lagging copy fails loudly.
fn npm_readme_versions(body: &str) -> Vec<String> {
    let mut versions = Vec::new();
    for (marker, prefix) in [("dep-vet@", ""), ("dep-vet:", "")] {
        let mut rest = body;
        while let Some(index) = rest.find(marker) {
            let after = &rest[index + marker.len()..];
            let version: String = after
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
                .collect();
            if version.contains('.') {
                versions.push(format!("{prefix}{version}"));
            }
            rest = after;
        }
    }
    versions
}

#[test]
fn security_md_pins_match_the_workflow_default() {
    assert_pins_follow_the_default("SECURITY.md");
}

#[test]
fn npm_readme_pins_match_the_workflow_default() {
    let default = workflow_default_ref();
    let versions = npm_readme_versions(&read("npm/dep-vet/README.md"));
    assert!(
        !versions.is_empty(),
        "npm README no longer quotes a version pin; the pin test cannot guard it"
    );
    let stale: Vec<&String> = versions
        .iter()
        .filter(|version| **version != default && **version != default.trim_start_matches('v'))
        .collect();
    assert!(
        stale.is_empty(),
        "npm README quotes {stale:?} but the reusable workflow defaults to {default}"
    );
}

/// The MCP Registry workflow refuses to publish when `server.json` names a
/// different version than `Cargo.toml`; a release that updates one and not the
/// other fails only after the tag is pushed.
#[test]
fn server_json_matches_the_crate_version() {
    let cargo = read("Cargo.toml");
    let version = cargo
        .lines()
        .find_map(|line| line.strip_prefix("version = "))
        .map(|value| value.trim().trim_matches('"'))
        .expect("Cargo.toml package version");
    let server: serde_json::Value =
        serde_json::from_str(&read("server.json")).expect("server.json is valid JSON");
    assert_eq!(server["version"], version, "server.json version drifted");
    assert_eq!(
        server["packages"][0]["version"], version,
        "server.json package version drifted"
    );
}

#[test]
fn workflow_default_is_a_release_tag() {
    let default = workflow_default_ref();
    let rest = default.trim_start_matches('v');
    // A prerelease suffix is allowed; only the numeric core is checked.
    let core = rest.split(['-', '+']).next().unwrap_or(rest);
    let parts: Vec<&str> = core.split('.').collect();
    assert_eq!(
        parts.len(),
        3,
        "default {default} is not vMAJOR.MINOR.PATCH"
    );
    assert!(
        parts.iter().all(|part| part.parse::<u64>().is_ok()),
        "default {default} is not a numeric release tag"
    );
}

#[test]
fn readme_and_example_agree() {
    let readme = read("README.md");
    let example = read("examples/github-action.yml");
    for tag in quoted_tags(&example) {
        assert!(
            readme.contains(&tag),
            "example pins {tag} but README never mentions it"
        );
    }
}

#[test]
fn path_helper_is_stable() {
    // Guards against a test that silently reads from a different root.
    assert!(Path::new(&repo_root()).join("Cargo.toml").is_file());
}

#[test]
fn ci_stops_remaining_jobs_after_a_failure() {
    let ci = read(".github/workflows/ci.yml");
    assert!(
        ci.contains("fail-fast: true"),
        "the test matrix must cancel other OS jobs when one fails"
    );
    assert!(
        ci.contains("needs: [dogfood]"),
        "the test matrix must wait for dogfood so a failure stops the rest"
    );
    assert!(
        !ci.contains("check_coderabbit"),
        "CI must not interpret a review gate using PR-controlled code"
    );
    assert!(
        !ci.contains("coderabbit:"),
        "the PR-controlled CodeRabbit job should be removed, not re-added as a merge gate"
    );
}

#[test]
fn ci_cancels_superseded_pull_request_runs() {
    let ci = read(".github/workflows/ci.yml");
    assert!(
        ci.contains("concurrency:"),
        "ci.yml needs a concurrency rule"
    );
    assert!(
        ci.contains("github.event.pull_request.number || github.run_id"),
        "the concurrency group must isolate PRs while leaving pushes uncancelled"
    );
    assert!(
        ci.contains("cancel-in-progress: ${{ github.event_name == 'pull_request' }}"),
        "only pull_request runs may be cancelled in progress"
    );
}

#[test]
fn ci_keeps_platform_independent_checks_out_of_the_test_matrix() {
    let ci = read(".github/workflows/ci.yml");
    let jobs = jobs_of(&ci);
    let test = jobs
        .iter()
        .find(|(name, _)| name == "test")
        .map(|(_, block)| block.as_str())
        .expect("ci.yml test job");
    for needle in ["cargo fmt", "cargo clippy", "cargo audit", "cargo deny"] {
        assert!(
            !test.contains(needle),
            "the OS test matrix must not repeat Linux-only check {needle:?}"
        );
    }
    let checks = jobs
        .iter()
        .find(|(name, _)| name == "checks")
        .map(|(_, block)| block.as_str())
        .expect("ci.yml checks job");
    for needle in [
        "needs: [dogfood]",
        "cargo fmt --all -- --check",
        "cargo clippy --locked --all-targets -- -D warnings",
        "path: ~/.cargo-tools",
        "cargo-audit --version 0.23.0",
        "cargo-deny --version 0.22.1",
    ] {
        assert!(checks.contains(needle), "checks job missing {needle:?}");
    }
    for (name, block) in &jobs {
        assert!(
            block.contains("timeout-minutes:"),
            "job {name} has no timeout-minutes"
        );
    }
}

#[test]
fn os_test_matrices_run_on_all_three_flavors_for_pull_requests() {
    // The npm helper scripts previously only ran on main, so a Windows-only
    // failure (signal.SIGKILL) merged unnoticed. Keep PR coverage across all
    // supported OS flavours for both the Rust suite and the Python helpers.
    for os in ["ubuntu-latest", "macos-15-intel", "windows-latest"] {
        assert!(
            read(".github/workflows/ci.yml").contains(os),
            "ci.yml test matrix missing {os}"
        );
        assert!(
            read(".github/workflows/npm-package.yml").contains(os),
            "npm-package.yml matrix missing {os}"
        );
    }
    let package = read(".github/workflows/npm-package.yml");
    let triggers = package
        .split("\npermissions:")
        .next()
        .expect("npm-package.yml on block");
    assert!(
        triggers.contains("pull_request:"),
        "npm-package.yml must run on pull requests so Windows helper regressions fail before merge"
    );
    assert!(
        package.contains("python3 -m unittest discover -s scripts -p 'test_*.py'"),
        "npm-package.yml must unit-test the packaging helpers"
    );
    let ci = read(".github/workflows/ci.yml");
    assert!(
        ci.contains("python3 -m unittest discover -s scripts -p 'test_*.py'"),
        "ci.yml must run the Python helper tests on every OS in the matrix"
    );
}

#[test]
fn release_follow_up_workflows_only_publish_version_tags() {
    for path in [
        ".github/workflows/docker.yml",
        ".github/workflows/packaging.yml",
        ".github/workflows/npm-publish.yml",
        ".github/workflows/cargo-publish.yml",
        ".github/workflows/sbom.yml",
        ".github/workflows/mcp-registry.yml",
    ] {
        let workflow = read(path);
        assert!(
            workflow.contains("startsWith(github.event.workflow_run.head_branch, 'v')"),
            "{path} must only act on a Release run for a version tag"
        );
        assert!(
            workflow.contains("timeout-minutes:"),
            "{path} must bound its publish job"
        );
    }
}

#[test]
fn release_workflow_does_not_run_for_pull_requests() {
    let release = read(".github/workflows/release.yml");
    assert!(
        !release.lines().any(|line| line.trim() == "pull_request:"),
        "Release must only run for version tags; PR runs wake workflow_run publishers"
    );
    assert!(
        read("dist-workspace.toml").contains("pr-run-mode = \"skip\""),
        "dist-workspace.toml must keep PR release-plan runs disabled"
    );
}

#[test]
fn build_requirements_match_the_manifest_and_lockfile() {
    let cargo = read("Cargo.toml");
    let rust_version = cargo
        .lines()
        .find_map(|line| line.strip_prefix("rust-version = "))
        .map(|value| value.trim().trim_matches('"'))
        .expect("Cargo.toml rust-version");
    let readme = read("README.md");
    assert!(
        readme.contains("Build requirements"),
        "README must document the build requirements"
    );
    let normalized = readme.split_whitespace().collect::<Vec<_>>().join(" ");
    for needle in [
        rust_version,
        "edition 2024",
        "C toolchain",
        "libsqlite3-sys",
        "ring",
        "cc",
        "OpenSSL is never linked",
    ] {
        assert!(
            normalized.contains(needle),
            "README build requirements must mention {needle:?}"
        );
    }
    let lock = read("Cargo.lock");
    for crate_name in ["libsqlite3-sys", "ring"] {
        let marker = format!("name = \"{crate_name}\"");
        assert!(
            lock.lines().any(|line| line == marker),
            "Cargo.lock missing {crate_name}"
        );
        let block = lock
            .lines()
            .skip_while(|line| *line != marker)
            .take(12)
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            block.contains("\"cc\""),
            "{crate_name} no longer depends on cc; update README build requirements"
        );
    }
    let changelog = read("CHANGELOG.md");
    assert!(
        !changelog.to_ascii_lowercase().contains("no c toolchain"),
        "CHANGELOG must not claim source builds need no C toolchain"
    );
}

fn assert_npm_publish_is_oidc_only_and_keeps_its_checks() {
    let workflow = read(".github/workflows/npm-publish.yml");
    for needle in [
        "id-token: write",
        "ACTIONS_ID_TOKEN_REQUEST_URL",
        "id-token is not available",
        "--provenance",
        "Validate the tag against Cargo.toml",
        "gh release download",
        "scripts/build-npm-packages.py",
        "provenance attestation present",
        "npx -y",
    ] {
        assert!(
            workflow.contains(needle),
            "npm-publish.yml must keep {needle:?}"
        );
    }
    let active = workflow
        .lines()
        .filter(|line| !line.trim_start().starts_with('#'))
        .collect::<Vec<_>>()
        .join("\n");
    for forbidden in [
        "NPM_TOKEN",
        "NODE_AUTH_TOKEN",
        "secrets.NPM_TOKEN",
        "secrets.",
    ] {
        assert!(
            !active.contains(forbidden),
            "npm-publish.yml must not read token fallbacks ({forbidden})"
        );
    }
    let docs = read("npm/README.md");
    assert!(
        docs.contains("OIDC") && docs.contains("fails closed"),
        "npm README must document OIDC-only trusted publishing"
    );
    assert!(
        !docs.contains("fallback is an automation token"),
        "npm README must not document a removed token fallback"
    );
}

#[test]
fn npm_publish_is_oidc_only_and_keeps_its_checks() {
    assert_npm_publish_is_oidc_only_and_keeps_its_checks();
}

#[test]
fn cache_bundle_trust_and_rollback_are_documented() {
    let readme = read("README.md");
    for needle in [
        "not independently verified registry evidence",
        "cache export",
        "cache import",
        "imported_cache",
        "rolling back",
    ] {
        assert!(
            readme.contains(needle),
            "README cache section must mention {needle:?}"
        );
    }
    let security = read("SECURITY.md");
    for needle in [
        "Cache bundles and offline mode",
        "not signed",
        "not independently verified registry evidence",
        "imported_cache",
        "offline",
        "Rolling back",
    ] {
        assert!(
            security.contains(needle),
            "SECURITY.md must document cache-bundle trust ({needle:?})"
        );
    }
}

#[test]
fn distribution_surfaces_pin_the_release_and_validate() {
    let default = workflow_default_ref();
    let version = default.trim_start_matches('v');
    let pin = format!("@nassihyas/dep-vet@{version}");
    let llms = read("llms.txt");
    assert!(llms.contains(&pin), "llms.txt must pin {pin}");
    assert!(
        llms.contains("`0`") && llms.contains("`1`") && llms.contains("`2") && llms.contains("`3`")
    );
    assert!(
        llms.lines().count() <= 150,
        "llms.txt must stay under 150 lines"
    );
    assert!(
        !llms.contains("docs/"),
        "llms.txt must not link local-only docs/"
    );
    for tool in [
        "vet_package",
        "vet_command",
        "vet_fix",
        "vet_lockfile_change",
        "vet_lockfile",
        "vet_manifest",
        "scan_workflows",
        "scan_mcp_config",
    ] {
        assert!(llms.contains(tool), "llms.txt must name {tool}");
    }

    let skill = read("skills/dep-vet/SKILL.md");
    let rest = skill
        .strip_prefix("---\n")
        .expect("SKILL.md must start with YAML frontmatter");
    let frontmatter = rest
        .split_once("\n---\n")
        .map(|(head, _)| head)
        .expect("SKILL.md frontmatter must close");
    assert!(frontmatter.contains("name: dep-vet"));
    assert!(frontmatter.contains("license: MIT"));
    assert!(frontmatter.contains(&format!("version: \"{version}\"")));
    assert!(frontmatter.contains("allowed-tools: \"Bash(dep-vet:*) Bash(npx:*)\""));
    let description = frontmatter
        .lines()
        .find_map(|line| line.strip_prefix("description: "))
        .expect("SKILL.md description");
    assert!(description.len() > 40 && description.len() < 1024);
    for word in ["install", "dependency", "typosquat"] {
        assert!(
            description.contains(word),
            "SKILL.md description needs {word}"
        );
    }
    assert!(
        skill.lines().count() <= 200,
        "SKILL.md must stay under 200 lines"
    );
    for code in ["`0`", "`1`", "`2`", "`3`"] {
        assert!(skill.contains(code), "SKILL.md must explain exit {code}");
    }

    let plugin: serde_json::Value =
        serde_json::from_str(&read(".claude-plugin/plugin.json")).expect("valid plugin.json");
    assert_eq!(plugin["name"], "dep-vet");
    assert_eq!(plugin["version"], version);
    assert!(
        plugin["description"]
            .as_str()
            .is_some_and(|value| !value.is_empty())
    );
    assert!(plugin["author"]["name"].is_string());
    assert_eq!(plugin["license"], "MIT");
    let args = plugin["mcpServers"]["dep-vet"]["args"].as_array().unwrap();
    assert_eq!(args[0], "-y");
    assert_eq!(args[1], pin);
    assert_eq!(args[2], "mcp");

    let marketplace: serde_json::Value =
        serde_json::from_str(&read(".claude-plugin/marketplace.json"))
            .expect("valid marketplace.json");
    let entries = marketplace["plugins"].as_array().unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["name"], "dep-vet");
    assert_eq!(entries[0]["source"], "./");
    assert_eq!(entries[0]["version"], version);

    let example: serde_json::Value =
        serde_json::from_str(&read("examples/mcp.json")).expect("valid examples/mcp.json");
    let args = example["mcpServers"]["dep-vet"]["args"].as_array().unwrap();
    assert_eq!(args[1], pin);
    assert_eq!(args[2], "mcp");

    let action = read("action.yml");
    for needle in [
        "name:",
        "description:",
        "runs:",
        "using: composite",
        "branding:",
        "icon: shield",
        "color: blue",
        "lock|audit|outdated",
        "mcp-config|instructions",
        "if [ \"$status\" -ge 2 ]",
        &format!("default: {default}"),
        "gh release download",
        "gh attestation verify",
        "nassih-yassine/Dep-Vet/.github/workflows/release.yml",
        "sha256",
        "fetch-depth: 0",
        "PR_BASE_SHA",
        "PUSH_BEFORE",
        "base is required for lock",
        "is not available in this checkout",
        "^v[0-9]+\\.[0-9]+\\.[0-9]+(-[0-9A-Za-z][0-9A-Za-z.-]*)?$",
    ] {
        assert!(action.contains(needle), "action.yml missing {needle:?}");
    }
    assert!(
        !action.contains("dep-vet-installer"),
        "action.yml must not execute an unverified downloaded installer"
    );
    let top_description = action
        .lines()
        .find_map(|line| line.strip_prefix("description: "))
        .expect("action.yml description");
    assert!(
        top_description.len() < 125,
        "Marketplace description too long: {top_description}"
    );

    let agents = read("examples/agents/AGENTS.md");
    for needle in [
        "vet_package",
        "vet_command",
        "vet_fix",
        "vet_lockfile_change",
        "vet_lockfile",
        "vet_manifest",
        "scan_workflows",
        "scan_mcp_config",
        "hook install",
        "`0`",
        "`1`",
        "`2`",
        "`3`",
    ] {
        assert!(
            agents.contains(needle),
            "examples/agents/AGENTS.md missing {needle:?}"
        );
    }

    let readme = read("README.md");
    for needle in [
        "Install for agents",
        "plugin marketplace add nassih-yassine/Dep-Vet",
        "gh skill install nassih-yassine/Dep-Vet",
        "codex mcp add dep-vet -- npx -y",
        "opencode mcp add dep-vet -- npx -y",
        "examples/mcp.json",
        "examples/agents/AGENTS.md",
        "llms.txt",
        "readOnlyHint",
        ".opencode/plugins/dep-vet.ts",
        "action.yml",
        "gh attestation verify",
        "fetch-depth: 0",
        "base: origin/${{ github.base_ref }}",
        "docker.io/nassihyas/dep-vet",
        "dist` profile",
    ] {
        assert!(readme.contains(needle), "README missing {needle:?}");
    }

    let comparison = read("COMPARISON.md");
    for needle in [
        "cargo-vet",
        "cargo-deny",
        "cargo-audit",
        "npm audit",
        "Socket.dev",
        "vetdeps",
    ] {
        assert!(
            comparison.contains(needle),
            "COMPARISON.md missing {needle}"
        );
    }
    assert!(comparison.contains("not affiliated") || comparison.contains("not Mozilla"));
}

#[test]
fn docker_and_catalog_copies_match_the_source_build() {
    let dockerfile = read("Dockerfile");
    for needle in [
        "FROM rust:1.100-bookworm",
        "cargo fetch --locked",
        "COPY src ./src",
        "COPY data ./data",
        "COPY assets/banner.txt ./assets/banner.txt",
        "cargo build --locked --profile dist",
        "--mount=type=cache",
        "FROM gcr.io/distroless/cc-debian12:nonroot@sha256:",
        "ENTRYPOINT [\"dep-vet\"]",
    ] {
        assert!(dockerfile.contains(needle), "Dockerfile missing {needle:?}");
    }
    let runtime = dockerfile
        .lines()
        .find_map(|line| line.strip_prefix("FROM gcr.io/distroless/cc-debian12:nonroot@sha256:"))
        .expect("runtime image must be pinned by digest");
    assert_eq!(runtime.len(), 64, "runtime digest must be 64 hex chars");
    assert!(runtime.chars().all(|ch| ch.is_ascii_hexdigit()));
    assert!(
        !dockerfile.contains("COPY bin/"),
        "Dockerfile must not expect prebuilt binaries"
    );
    assert!(
        dockerfile.find("COPY src ./src") < dockerfile.find("cargo fetch --locked"),
        "Dockerfile must copy src before cargo fetch so the manifest has a target"
    );
    assert_eq!(
        dockerfile.matches("COPY src ./src").count(),
        1,
        "Dockerfile should copy src once before cargo fetch"
    );
    let ignore = read(".dockerignore");
    for needle in ["target/", "target*/", "docs", ".git", "!assets/banner.txt"] {
        assert!(ignore.contains(needle), ".dockerignore missing {needle:?}");
    }
    let gitignore = read(".gitignore");
    for needle in ["/target*/", ".claude/"] {
        assert!(gitignore.contains(needle), ".gitignore missing {needle:?}");
    }
    let docker = read(".github/workflows/docker.yml");
    assert!(
        !docker.contains("dep-vet-*-unknown-linux-musl"),
        "docker.yml still expects release binaries"
    );
    for needle in [
        "--platform linux/amd64,linux/arm64",
        "--sbom=true",
        "--provenance=mode=max",
        "--cache-from type=gha",
        "--cache-to type=gha,mode=max",
        "docker/setup-qemu-action@",
        "docker/setup-buildx-action@",
        "docker.io/nassihyas/dep-vet",
        "ghcr.io",
    ] {
        assert!(docker.contains(needle), "docker.yml missing {needle:?}");
    }
    for line in docker.lines() {
        let trimmed = line.trim();
        if !trimmed.contains("uses:") {
            continue;
        }
        let reference = trimmed
            .split("uses:")
            .nth(1)
            .unwrap_or("")
            .split_whitespace()
            .next()
            .unwrap_or("");
        let sha = reference.rsplit_once('@').map(|(_, sha)| sha).unwrap_or("");
        assert!(
            sha.len() == 40 && sha.chars().all(|ch| ch.is_ascii_hexdigit()),
            "docker.yml action is not pinned by sha: {trimmed}"
        );
    }

    let copied: serde_json::Value =
        serde_json::from_str(&read("packaging/docker-mcp/tools.json")).expect("valid tools.json");
    let live = dep_vet::mcp::tools();
    let live_tools = live["tools"].as_array().unwrap();
    let copied_tools = copied["tools"].as_array().unwrap();
    assert_eq!(copied_tools.len(), live_tools.len());
    for live_tool in live_tools {
        let name = live_tool["name"].as_str().unwrap();
        let copied_tool = copied_tools
            .iter()
            .find(|tool| tool["name"] == name)
            .unwrap_or_else(|| panic!("tools.json missing {name}"));
        assert_eq!(
            copied_tool["description"], live_tool["description"],
            "{name} description drifted from src/mcp.rs"
        );
        assert_eq!(
            copied_tool["arguments"]["required"], live_tool["inputSchema"]["required"],
            "{name} required fields drifted"
        );
        assert_eq!(
            copied_tool["arguments"]["additionalProperties"],
            live_tool["inputSchema"]["additionalProperties"],
            "{name} additionalProperties drifted"
        );
        let live_props = live_tool["inputSchema"]["properties"].as_object().unwrap();
        let copied_props = copied_tool["arguments"]["properties"].as_object().unwrap();
        assert_eq!(
            copied_props.len(),
            live_props.len(),
            "{name} properties drifted"
        );
        for (property, schema) in live_props {
            let copied_schema = copied_props
                .get(property)
                .unwrap_or_else(|| panic!("tools.json missing {name}.{property}"));
            assert_eq!(
                copied_schema["type"], schema["type"],
                "{name}.{property} type drifted"
            );
            assert_eq!(
                copied_schema["enum"], schema["enum"],
                "{name}.{property} enum drifted"
            );
        }
    }
    let server = read("packaging/docker-mcp/server.yaml");
    assert!(server.contains("name: dep-vet"));
    assert!(server.contains("type: server"));
    assert!(server.contains("category: security"));
    let commit = server
        .lines()
        .find_map(|line| line.trim().strip_prefix("commit: "))
        .unwrap_or("");
    assert_eq!(commit.len(), 40);
    assert!(commit.chars().all(|ch| ch.is_ascii_hexdigit()));
    let catalog_readme = read("packaging/docker-mcp/readme.md");
    assert!(catalog_readme.contains("MIT"));
    assert!(catalog_readme.contains("mcp"));
    assert!(catalog_readme.contains("MCP file paths are restricted"));
    assert!(catalog_readme.contains("outbound network"));
    assert!(!catalog_readme.contains("Container runs are limited"));
}

#[test]
fn install_docs_pin_immutable_references_and_verification() {
    let readme = read("README.md");
    let default = workflow_default_ref();
    let version = default.trim_start_matches('v');
    for needle in [
        format!("releases/download/{default}/dep-vet-installer.sh"),
        format!("releases/download/{default}/dep-vet-installer.ps1"),
        format!("@nassihyas/dep-vet@{version}"),
        "dep-vet --version".to_string(),
        format!("dep-vet {version}"),
        "SLSA".to_string(),
        "SECURITY.md#verifying-what-you-download".to_string(),
    ] {
        assert!(
            readme.contains(&needle),
            "README install docs missing {needle:?}"
        );
    }
    let (primary, moving) = readme
        .split_once("<summary>Moving latest tags")
        .expect("README must label moving latest tags separately");
    assert!(
        !primary.contains("releases/latest/download"),
        "primary README install must not use moving latest release URLs"
    );
    assert!(
        !primary.contains(":latest"),
        "primary README Docker example must not use :latest"
    );
    let digest_marker = "ghcr.io/nassih-yassine/dep-vet@sha256:";
    let start = primary
        .find(digest_marker)
        .expect("digest-pinned Docker example")
        + digest_marker.len();
    let digest: String = primary[start..].chars().take(64).collect();
    assert_eq!(digest.len(), 64, "Docker digest must be 64 hex characters");
    assert!(digest.chars().all(|ch| ch.is_ascii_hexdigit()));
    assert!(
        moving.contains(":latest") && moving.contains("not immutable"),
        "moving latest variant must be clearly labelled"
    );
    assert!(
        !readme.contains("img.shields.io"),
        "README must not depend on remote shields.io badges"
    );
    assert!(readme.contains("src=\".github/badges/license.svg\""));
    let security = read("SECURITY.md");
    assert!(security.contains(&format!("ghcr.io/nassih-yassine/dep-vet@sha256:{digest}")));
}

#[test]
fn cache_checksum_trust_ux_and_reproducible_builds_are_documented() {
    let readme = read("README.md");
    for needle in [
        "--sha256",
        "producer-trusted",
        "offline evidence",
        "SHA-256",
    ] {
        assert!(
            readme.contains(needle),
            "README cache docs missing {needle:?}"
        );
    }
    let security = read("SECURITY.md");
    for needle in [
        "--sha256",
        "producer-trusted",
        "not independently verified registry evidence",
        "Reproducible builds",
        "not currently claimed",
        "rust-toolchain.toml",
        "SOURCE_DATE_EPOCH",
        "SLSA provenance attestation",
    ] {
        assert!(security.contains(needle), "SECURITY.md missing {needle:?}");
    }
}

#[test]
fn deny_targets_cover_distribution_targets() {
    let deny: toml::Value = toml::from_str(&read("deny.toml")).expect("valid deny.toml");
    let dist: toml::Value =
        toml::from_str(&read("dist-workspace.toml")).expect("valid dist-workspace.toml");
    let deny_targets: Vec<&str> = deny["graph"]["targets"]
        .as_array()
        .expect("deny graph targets")
        .iter()
        .map(|value| value.as_str().expect("target string"))
        .collect();
    let dist_targets: Vec<&str> = dist["dist"]["targets"]
        .as_array()
        .expect("dist targets")
        .iter()
        .map(|value| value.as_str().expect("target string"))
        .collect();
    for target in dist_targets {
        assert!(
            deny_targets.contains(&target),
            "deny.toml graph targets missing release target {target}"
        );
    }
}

#[test]
fn reusable_workflow_verifies_attestations_and_npm_stays_oidc_only() {
    let workflow = read(".github/workflows/dep-vet.yml");
    for needle in ["gh attestation verify", "--signer-workflow", "--source-ref"] {
        assert!(workflow.contains(needle), "dep-vet.yml missing {needle:?}");
    }
    assert!(
        !workflow.contains("releases/latest/download/dep-vet-installer"),
        "reusable workflow must not execute the unverified installer"
    );
    assert_npm_publish_is_oidc_only_and_keeps_its_checks();
}

#[test]
fn ci_dogfood_uses_the_base_revision_policy_on_pull_requests() {
    let ci = read(".github/workflows/ci.yml");
    assert!(
        ci.contains("origin/$BASE_REF:.depvet.toml"),
        "the dogfood job must evaluate the base revision's .depvet.toml, not the PR's"
    );
    assert!(
        ci.contains("rm -f .depvet.toml"),
        "removing the path first stops a committed symlink from redirecting the write"
    );
}

/// Paths in a layout table are instructions: a reader who follows `src/x.rs`
/// to a file that is not there has been told something false. `docs/` is
/// local-only and never scanned.
/// Paths a fresh clone does not have: gitignored, or installed by another tool.
const LOCAL_ONLY_PREFIXES: &[&str] = &[".agents/", "docs/", "dist-npm/", "test-projects/"];

#[test]
fn path_tokens_in_layout_tables_exist() {
    for document in ["README.md", "AGENTS.md"] {
        let body = read(document);
        let mut checked = 0;
        for line in body.lines() {
            let trimmed = line.trim_start();
            if !trimmed.starts_with('|') {
                continue;
            }
            for token in backticked_tokens(trimmed) {
                let path = token.trim_end_matches('/');
                let looks_like_path = path.contains('/')
                    && !path.starts_with("http")
                    && !path.starts_with('~')
                    && !path.contains(" *")
                    && !path.chars().any(char::is_whitespace);
                if !looks_like_path
                    || LOCAL_ONLY_PREFIXES
                        .iter()
                        .any(|prefix| path.starts_with(prefix))
                {
                    continue;
                }
                let relative = path.trim_start_matches("./");
                assert!(
                    repo_root().join(relative).exists(),
                    "{document} layout table names {relative}, which does not exist"
                );
                checked += 1;
            }
        }
        assert!(checked > 0, "{document} has no layout table to check");
    }
}

/// Every `` `...` `` span in one line of markdown.
fn backticked_tokens(line: &str) -> Vec<&str> {
    let mut tokens = Vec::new();
    let mut rest = line;
    while let Some(start) = rest.find('`') {
        let after = &rest[start + 1..];
        let Some(end) = after.find('`') else { break };
        tokens.push(&after[..end]);
        rest = &after[end + 1..];
    }
    tokens
}

/// `release.yml` is generated, then hand-edited for least-privilege job
/// permissions. Those edits are the security boundary, so they are checked
/// rather than trusted: a regenerate that drops them must fail here.
#[test]
fn release_workflow_keeps_its_least_privilege_edits() {
    let body = read(".github/workflows/release.yml");
    assert!(
        !body.contains("write-all"),
        "release.yml must not grant write-all"
    );
    let workflow_permissions: Vec<&str> = body
        .lines()
        .skip_while(|line| *line != "permissions:")
        .skip(1)
        .take_while(|line| line.starts_with(' ') && !line.trim().is_empty())
        .collect();
    assert_eq!(
        workflow_permissions,
        ["  \"contents\": \"read\""],
        "the workflow-level block must be read-only, so an inherited job cannot write"
    );

    let jobs = jobs_of(&body);
    assert_eq!(
        jobs.len(),
        5,
        "expected five jobs, found {:?}",
        jobs.iter().map(|(name, _)| name).collect::<Vec<_>>()
    );

    for (name, block) in &jobs {
        for line in block.lines() {
            let trimmed = line.trim();
            let Some(reference) = trimmed
                .strip_prefix("- uses: ")
                .or_else(|| trimmed.strip_prefix("uses: "))
            else {
                continue;
            };
            let reference = reference.split_whitespace().next().unwrap_or_default();
            let sha = reference
                .rsplit_once('@')
                .map(|(_, sha)| sha)
                .unwrap_or_default();
            assert!(
                sha.len() == 40 && sha.chars().all(|c| c.is_ascii_hexdigit()),
                "{name} uses {reference}, which is not pinned to a commit sha"
            );
        }
    }

    let writers: Vec<&str> = jobs
        .iter()
        .filter(|(_, block)| block.contains("\"contents\": \"write\""))
        .map(|(name, _)| name.as_str())
        .collect();
    assert_eq!(
        writers,
        ["host"],
        "only the publishing job may write contents, got {writers:?}"
    );
}

/// SARIF upload needs `security-events: write`. A called workflow can only
/// downgrade the caller's token, so the upload must run in its own job that
/// requests exactly that permission, never in the job that holds the comment
/// token or the diff's exit code.
#[test]
fn sarif_upload_runs_in_a_least_privilege_job() {
    let body = read(".github/workflows/dep-vet.yml");
    let jobs = jobs_of(&body);
    let uploaders: Vec<&(String, String)> = jobs
        .iter()
        .filter(|(_, block)| block.contains("upload-sarif"))
        .collect();
    assert_eq!(
        uploaders.len(),
        1,
        "expected one SARIF upload job, found {:?}",
        uploaders.iter().map(|(name, _)| name).collect::<Vec<_>>()
    );
    let (uploader, upload_block) = uploaders[0];
    assert!(
        upload_block.contains("security-events: write"),
        "{uploader} uploads SARIF without security-events: write"
    );
    assert!(
        !upload_block.contains("pull-requests: write"),
        "{uploader} must not also hold the PR comment permission"
    );
    for (name, block) in &jobs {
        if name != uploader {
            assert!(
                !block.contains("security-events: write"),
                "{name} must not request security-events: write"
            );
        }
    }
}

#[test]
fn reusable_workflow_caches_the_dep_vet_http_cache() {
    let body = read(".github/workflows/dep-vet.yml");
    let line = body
        .lines()
        .find(|line| line.contains("uses: actions/cache@"))
        .expect("the vet job should use actions/cache");
    let reference = line
        .split("uses:")
        .nth(1)
        .unwrap_or_default()
        .split_whitespace()
        .next()
        .unwrap_or_default();
    let sha = reference.rsplit_once('@').map(|(_, sha)| sha).unwrap_or("");
    assert!(
        sha.len() == 40 && sha.chars().all(|c| c.is_ascii_hexdigit()),
        "actions/cache must be pinned to a commit sha: {line}"
    );
    for needle in ["~/.cache/dep-vet", "hashFiles(inputs.lockfile)"] {
        assert!(
            body.contains(needle),
            "cache step must name {needle}:\n{body}"
        );
    }
}

/// The top-level `jobs:` block, split into `(name, body)` pairs.
fn jobs_of(workflow: &str) -> Vec<(String, String)> {
    let mut jobs: Vec<(String, String)> = Vec::new();
    let mut in_jobs = false;
    for line in workflow.lines() {
        if line == "jobs:" {
            in_jobs = true;
            continue;
        }
        if !in_jobs {
            continue;
        }
        if !line.starts_with(' ') && !line.is_empty() {
            break;
        }
        let is_job_name = line
            .strip_prefix("  ")
            .and_then(|rest| rest.strip_suffix(':'))
            .is_some_and(|name| !name.is_empty() && !name.contains(' ') && !name.starts_with(' '));
        if is_job_name {
            jobs.push((line.trim().trim_end_matches(':').to_string(), String::new()));
            continue;
        }
        if let Some((_, body)) = jobs.last_mut() {
            body.push_str(line);
            body.push('\n');
        }
    }
    jobs
}

/// `init` generates a workflow that pins a release. That copy drifts silently
/// unless something compares it with the workflow's own default.
#[test]
fn init_generates_the_workflow_default_ref() {
    let source = read("src/commands/init.rs");
    let marker = "pub const WORKFLOW_REF: &str = \"";
    let start = source
        .find(marker)
        .unwrap_or_else(|| panic!("no WORKFLOW_REF"))
        + marker.len();
    let end = start + source[start..].find('"').expect("unterminated literal");
    assert_eq!(&source[start..end], workflow_default_ref());
}

/// Hosts dep-vet contacts by default: `allowed_hosts` in
/// `src/netpolicy.rs` plus every metadata base constant in `src/`.
/// Keep in step with both or SECURITY.md's "whole list" claim is false.
const DEFAULT_HOSTS: &[&str] = &[
    "api.deps.dev",
    "api.first.org",
    "api.github.com",
    "api.npmjs.org",
    "api.nuget.org",
    "api.osv.dev",
    "bitbucket.org",
    "codeload.github.com",
    "crates.io",
    "dist.packagist.org",
    "dl.google.com",
    "files.pythonhosted.org",
    "github.com",
    "gitlab.com",
    "globalcdn.nuget.org",
    "jsr.io",
    "packagist.org",
    "proxy.golang.org",
    "pub.dev",
    "pypi.org",
    "registry.npmjs.org",
    "repo.maven.apache.org",
    "repo.packagist.org",
    "rubygems.org",
    "search.maven.org",
    "static.crates.io",
    "www.cisa.gov",
];

#[test]
fn security_md_names_every_default_host() {
    let security = read("SECURITY.md");
    for host in DEFAULT_HOSTS {
        assert!(security.contains(host), "SECURITY.md never names {host}");
    }
}

#[test]
fn readme_headline_names_the_moment() {
    let readme = read("README.md");
    assert!(
        readme.contains("Check a dependency before it enters your lockfile."),
        "headline must name the action and the moment"
    );
}

/// GitHub's heading slug: lowercase, drop punctuation except `-` and `_`,
/// spaces to hyphens. Enough for the plain headings the README uses.
fn github_slug(heading: &str) -> String {
    let mut slug = String::new();
    for ch in heading.trim().to_lowercase().chars() {
        match ch {
            ' ' => slug.push('-'),
            '-' | '_' => slug.push(ch),
            c if c.is_alphanumeric() => slug.push(c),
            _ => {}
        }
    }
    slug
}

/// The first screen has to route every audience without making them scroll:
/// a first-time trier, an installer, an agent user, a CI owner, and someone
/// auditing an existing tree. The comparison link handles the name collision.
#[test]
fn readme_first_screen_routes_every_audience() {
    let readme = read("README.md");
    let first_screen: String = readme.lines().take(120).collect::<Vec<_>>().join("\n");
    for needle in [
        "Try it without installing",
        "Install it",
        "Use it from an agent",
        "Add it to CI",
        "Audit a whole lockfile",
        "COMPARISON.md",
    ] {
        assert!(
            first_screen.contains(needle),
            "README first screen is missing {needle:?}:\n{first_screen}"
        );
    }
    assert!(
        first_screen.contains("](COMPARISON.md)"),
        "the name disambiguation must be a real link, not plain text"
    );

    // A link that points at a renamed heading scrolls nowhere. Resolve every
    // in-page anchor against the README's actual H2 slugs.
    let headings: Vec<String> = readme
        .lines()
        .filter(|line| line.starts_with('#'))
        .map(|line| github_slug(line.trim_start_matches('#').trim()))
        .collect();
    let mut rest = first_screen.as_str();
    let mut anchors = 0;
    while let Some(start) = rest.find("](#") {
        let after = &rest[start + 3..];
        let end = after
            .find(')')
            .unwrap_or_else(|| panic!("unterminated in-page anchor: {after}"));
        let anchor = &after[..end];
        assert!(
            headings.iter().any(|slug| slug == anchor),
            "README first screen links #{anchor}, but no heading slug matches"
        );
        anchors += 1;
        rest = &after[end + 1..];
    }
    assert!(
        anchors >= 3,
        "first screen should route with anchors, found {anchors}"
    );
}

/// The name is close to cargo-vet and vetdeps. The standalone page must name
/// the neighbours, link a primary source for each, and say plainly that there
/// is no affiliation. A future edit that drops a row or a link fails here.
#[test]
fn comparison_page_names_the_close_neighbours_with_sources() {
    let body = read("COMPARISON.md");
    for (tool, source) in [
        ("cargo-vet", "https://github.com/mozilla/cargo-vet"),
        ("cargo-deny", "https://github.com/EmbarkStudios/cargo-deny"),
        ("cargo-audit", "https://github.com/rustsec/rustsec"),
        ("npm audit", "https://docs.npmjs.com/cli/commands/npm-audit"),
        ("Socket", "https://socket.dev"),
        ("vetdeps", "https://www.npmjs.com/package/vetdeps"),
    ] {
        let row = body
            .lines()
            .find(|line| line.contains(source))
            .unwrap_or_else(|| panic!("COMPARISON.md does not link {source} for {tool}"));
        assert!(
            row.contains(tool),
            "the {tool} source link must sit in its own table row, not a footnote: {row}"
        );
    }
    assert!(
        body.to_lowercase().contains("not affiliated"),
        "COMPARISON.md must state that Dep-Vet is unaffiliated"
    );
    assert!(
        !body.contains("](docs/"),
        "COMPARISON.md must not link the gitignored docs/ tree"
    );
}

/// Every local image in the README is part of the first impression. A renamed
/// or deleted asset leaves a broken frame on GitHub, so assert the file exists.
#[test]
fn readme_image_paths_exist() {
    let readme = read("README.md");
    let mut checked = 0;
    for line in readme.lines() {
        let mut rest = line;
        while let Some(start) = rest.find("src=\"") {
            let after = &rest[start + 5..];
            let end = after
                .find('"')
                .unwrap_or_else(|| panic!("unterminated HTML img src: {line}"));
            let path = &after[..end];
            rest = &after[end + 1..];
            if path.starts_with("http") || path.starts_with("data:") {
                continue;
            }
            assert!(
                repo_root().join(path).is_file(),
                "README image {path} does not exist"
            );
            checked += 1;
        }
    }

    // Markdown images bypass the HTML scan; a renamed asset there would still
    // render as a broken frame.
    for line in readme.lines() {
        let mut rest = line;
        while let Some(start) = rest.find("![") {
            let after = &rest[start + 2..];
            let Some(open) = after.find("](") else {
                rest = after;
                continue;
            };
            let target = &after[open + 2..];
            let end = target
                .find(')')
                .unwrap_or_else(|| panic!("unterminated markdown image: {line}"));
            let path = target[..end].split_whitespace().next().unwrap_or("");
            rest = &target[end + 1..];
            if path.starts_with("http") {
                continue;
            }
            let lower = path.to_lowercase();
            assert!(
                [".png", ".gif", ".svg", ".jpg", ".jpeg"]
                    .iter()
                    .any(|ext| lower.ends_with(ext)),
                "markdown image target is not a local asset: {path}"
            );
            assert!(
                repo_root().join(path).is_file(),
                "README markdown image {path} does not exist"
            );
            checked += 1;
        }
    }

    assert!(
        checked >= 4,
        "README should embed the demo assets, found {checked}"
    );
}

/// The MCP server is the agent surface. Both READMEs list its tools by name;
/// a tool added to the server but not the docs, or a renamed tool left behind,
/// is invisible to an agent that reads the README.
#[test]
fn mcp_tool_list_matches_both_readmes() {
    let tools = dep_vet::mcp::tools();
    let names: Vec<String> = tools["tools"]
        .as_array()
        .expect("tools() must return a tools array")
        .iter()
        .filter_map(|tool| tool["name"].as_str().map(str::to_string))
        .collect();
    assert_eq!(names.len(), 8, "unexpected MCP tool list: {names:?}");
    for readme in ["README.md", "npm/dep-vet/README.md"] {
        let body = read(readme);
        for name in &names {
            assert!(
                body.contains(&format!("`{name}`")),
                "{readme} does not document MCP tool {name}"
            );
        }
    }
}

/// Prompts and resources are part of the MCP surface too. If a prompt or its
/// URI is renamed, both READMEs must follow.
#[test]
fn mcp_prompts_and_resources_match_both_readmes() {
    let prompts = dep_vet::mcp::prompts();
    let prompt_names: Vec<String> = prompts["prompts"]
        .as_array()
        .expect("prompts() must return a prompts array")
        .iter()
        .filter_map(|prompt| prompt["name"].as_str().map(str::to_string))
        .collect();
    assert_eq!(
        prompt_names.len(),
        2,
        "unexpected MCP prompt list: {prompt_names:?}"
    );

    let resources = dep_vet::mcp::resources();
    let resource_uris: Vec<String> = resources["resources"]
        .as_array()
        .expect("resources() must return a resources array")
        .iter()
        .filter_map(|resource| resource["uri"].as_str().map(str::to_string))
        .collect();
    assert_eq!(
        resource_uris.len(),
        2,
        "unexpected MCP resource list: {resource_uris:?}"
    );

    for readme in ["README.md", "npm/dep-vet/README.md"] {
        let body = read(readme);
        for name in &prompt_names {
            assert!(
                body.contains(&format!("`{name}`")),
                "{readme} does not document MCP prompt {name}"
            );
        }
        for uri in &resource_uris {
            assert!(
                body.contains(&format!("`{uri}`")),
                "{readme} does not document MCP resource {uri}"
            );
        }
    }
}

/// The metrics script shells out to gh and curl; its contract test is the only
/// thing keeping a failed lookup from becoming a blank table cell. A test that
/// never runs is not a guard.
#[test]
fn ci_runs_the_metrics_contract_test() {
    let ci = read(".github/workflows/ci.yml");
    assert!(
        ci.contains("sh scripts/test_metrics.sh"),
        "CI must run scripts/test_metrics.sh"
    );
    assert!(
        repo_root().join("scripts/test_metrics.sh").is_file(),
        "the metrics contract test does not exist"
    );
}

#[test]
fn readme_puts_install_and_exit_codes_up_front() {
    let readme = read("README.md");
    assert_eq!(
        readme.matches("\n## Install").count(),
        1,
        "exactly one Install H2"
    );
    let install = readme.find("## Install").expect("no Install H2");
    let why = readme.find("## Why vet").expect("no Why H2");
    let exit = readme
        .find("\n## Exit codes are part of the interface")
        .expect("exit codes not an H2");
    assert!(install < why, "Install must come before Why");
    assert!(
        exit < readme.find("## Configure").expect("no Configure H2"),
        "exit codes must precede Configure"
    );
}

#[test]
fn readme_pins_the_http_body_cap() {
    let http = read("src/http.rs");
    let line = http
        .lines()
        .find(|line| line.contains("const MAX_BODY_BYTES"))
        .expect("MAX_BODY_BYTES const not found in src/http.rs");
    let expr = line.split('=').nth(1).expect("MAX_BODY_BYTES has no value");
    // The value is a product (`64 * 1024 * 1024`); multiply its digit runs.
    let bytes: u64 = expr
        .split(|c: char| !c.is_ascii_digit())
        .filter(|s| !s.is_empty())
        .map(|s| {
            s.parse::<u64>()
                .expect("non-numeric factor in MAX_BODY_BYTES")
        })
        .product();
    let readme = read("README.md");
    assert!(
        readme.contains(&format!("{} MB", bytes / 1024 / 1024)),
        "README must state the {} MB body cap",
        bytes / 1024 / 1024
    );
}

#[test]
fn security_md_maven_row_matches_the_archive_allowlist() {
    // The outbound table is the archive allowlist in prose; it must not
    // name a host `allowed_hosts` in src/netpolicy.rs would reject.
    let security = read("SECURITY.md");
    let row = security
        .lines()
        .find(|line| line.trim_start().starts_with("| Maven |"))
        .expect("no Maven row in SECURITY.md outbound table");
    assert!(
        row.contains("`repo.maven.apache.org`") && row.contains("`dl.google.com`"),
        "Maven row must name the allowlist hosts: {row}"
    );
    assert!(
        !row.contains("repo1.maven.org"),
        "Maven row names repo1.maven.org, which the allowlist rejects: {row}"
    );
}

#[test]
fn readme_keeps_the_example_output_anchor() {
    let readme = read("README.md");
    assert!(
        readme.contains("<a id=\"example-output\"></a>\n\n## Quick start"),
        "the retired Example output heading needs an anchor alias above Quick start"
    );
}

//! `dep-vet init`: the one command that adopts the tool in a repository.
//!
//! Printing is the default and writing is opt-in, because an adoption command
//! that edits files on its first run is a command nobody runs. The agent
//! snippet is printed, never appended: `AGENTS.md` and `CLAUDE.md` belong to
//! the repository, and a tool that rewrites them cannot be trusted to get the
//! surrounding prose right.

use std::io;
use std::path::Path;

/// The release the generated workflow calls. Bumping a release means bumping
/// this constant; `tests/docs.rs` fails when it drifts from the workflow's
/// default ref.
pub const WORKFLOW_REF: &str = "v1.10.0";

pub const CONFIG_PATH: &str = ".depvet.toml";
pub const WORKFLOW_PATH: &str = ".github/workflows/dep-vet.yml";

/// A starter allowlist: every key is commented out, so writing it changes
/// nothing until someone decides it should.
pub const CONFIG: &str = r#"# dep-vet configuration. Every key below is optional and off by default.
#
# [[allow]]
# package = "crossenv"
# finding = "typosquat"      # omit to accept every finding for this package
# reason = "internal fork, reviewed 2026-11"
#
# [policy]
# min_age_days = 30
# min_release_age_days = 3
# min_weekly_downloads = 1000
# require_provenance = true
# max_advisory_severity = "high"
# allowed_licenses = ["MIT", "Apache-2.0", "BSD-3-Clause"]
# denied_licenses = ["GPL-3.0-only"]
# severity = "warn"          # info, warn, or high
"#;

/// The starter config, with the release-age policy uncommented when a
/// cooldown was requested.
fn config_template(days: Option<u32>) -> String {
    match days {
        None => CONFIG.to_string(),
        Some(days) => CONFIG.replace(
            "# [policy]\n# min_age_days = 30\n# min_release_age_days = 3",
            &format!("[policy]\n# min_age_days = 30\nmin_release_age_days = {days}"),
        ),
    }
}

/// The reusable workflow, pinned to a tag: `uses:` pins the file, `ref` pins
/// the binary that runs.
pub fn workflow() -> String {
    format!(
        r#"name: dependency review
on: pull_request

permissions:
  contents: read
  pull-requests: write

jobs:
  dep-vet:
    uses: nassih-yassine/Dep-Vet/.github/workflows/dep-vet.yml@{WORKFLOW_REF}
    with:
      lockfile: package-lock.json
      ref: {WORKFLOW_REF}
"#
    )
}

/// What to paste into `AGENTS.md`, `CLAUDE.md`, or
/// `.github/copilot-instructions.md`. Short on purpose: agents follow rules
/// they can quote.
pub fn agent_instructions() -> String {
    r#"## Dependency safety

Before adding a dependency, vet it. Run the install under the guard so a HIGH
finding stops the command:

    dep-vet guard --check -- npm i <package>

If `dep-vet` is not installed, `npx @nassihyas/dep-vet guard --check -- npm i <package>`.
If the guard cannot parse the command, vet the package directly:
`dep-vet npm <name>@<version>` (or `pypi`, `crates`, `go`, `gem`, `nuget`,
`maven`, `composer`, `pub`, `jsr`).

Exit codes: `0` clean, `1` review first, `2` high risk, `3` could not check.
`2`: stop, report the finding with its evidence URL, and offer the fix
(`dep-vet fix` or the MCP `vet_fix` tool). `3` is never clean: say the check
could not run.

If your client supports hooks, run `dep-vet hook install <client> --write`
(claude, codex, cursor, or opencode) so install commands are checked before
they execute.

MCP server, if your client supports one:

    {{"mcpServers": {{"dep-vet": {{"command": "dep-vet", "args": ["mcp"]}}}}}}

Tools: `vet_package`, `vet_command`, `vet_fix`, `vet_lockfile_change`,
`vet_lockfile`, `vet_manifest`, `scan_workflows`, `scan_mcp_config`.
"#
    .to_string()
}

fn npmrc(days: u32) -> String {
    format!("min-release-age={days}\n")
}

fn pnpm_workspace(days: u32) -> String {
    format!("minimumReleaseAge: {}\n", u64::from(days) * 1_440)
}

fn yarnrc(days: u32) -> String {
    format!("npmMinimalAgeGate: \"{days}d\"\n")
}

fn bunfig(days: u32) -> String {
    format!(
        "[install]\nminimumReleaseAge = {}\n",
        u64::from(days) * 86_400
    )
}

/// `uv.toml` takes top-level `exclude-newer`; a `uv.toml` beside
/// `pyproject.toml` makes uv ignore `[tool.uv]` entirely.
fn uv_toml(days: u32) -> String {
    format!("exclude-newer = \"{days} days\"\n")
}

fn pyproject_snippet(days: u32) -> String {
    format!("[tool.uv]\nexclude-newer = \"{days} days\"\n")
}

fn pip_env(days: u32) -> String {
    format!("PIP_UPLOADED_PRIOR_TO=P{days}D\n")
}

fn renovate(days: u32) -> String {
    format!(
        r#"{{
  "$schema": "https://docs.renovatebot.com/renovate-schema.json",
  "minimumReleaseAge": "{days} days"
}}
"#
    )
}

fn dependabot_snippet(days: u32) -> String {
    format!(
        r#"updates:
  - package-ecosystem: npm
    directory: /
    schedule:
      interval: weekly
    cooldown:
      default-days: {days}
"#
    )
}

/// Files dep-vet may create for a cooldown. `uv.toml` is only included when
/// `pyproject.toml` is absent.
fn cooldown_files(days: u32, pyproject_exists: bool) -> Vec<(&'static str, String)> {
    let mut files = vec![
        (".npmrc", npmrc(days)),
        ("pnpm-workspace.yaml", pnpm_workspace(days)),
        (".yarnrc.yml", yarnrc(days)),
        ("bunfig.toml", bunfig(days)),
    ];
    if !pyproject_exists {
        files.push(("uv.toml", uv_toml(days)));
    }
    files.push(("renovate.json", renovate(days)));
    files
}

/// The print-only parts of the cooldown section, shown in dry runs and writes.
fn cooldown_print_only(days: u32, pyproject_exists: bool) -> String {
    let mut text = String::new();
    if pyproject_exists {
        text.push_str(&format!(
            "=== pyproject.toml [tool.uv] snippet (merge manually; uv.toml is not created because uv ignores [tool.uv] when a uv.toml exists) ===\n{}",
            pyproject_snippet(days)
        ));
    }
    text.push_str(&format!(
        "=== pip environment variable (not a file; print-only) ===\n{}",
        pip_env(days)
    ));
    text.push_str(&format!(
        "=== .github/dependabot.yml snippet (print-only; add under each updates[] entry) ===\n{}",
        dependabot_snippet(days)
    ));
    text
}

fn cooldown_section(days: u32) -> String {
    let pyproject_exists = Path::new("pyproject.toml").exists();
    let mut text = format!(
        "=== package-manager cooldown ({days} days) ===\n\
         Native config for each package manager; dep-vet never edits files it does not own.\n\n"
    );
    for (path, body) in cooldown_files(days, pyproject_exists) {
        let note = if Path::new(path).exists() {
            " (already exists; merge manually)"
        } else {
            ""
        };
        text.push_str(&format!("=== {path}{note} ===\n{body}\n"));
    }
    text.push_str(&cooldown_print_only(days, pyproject_exists));
    text.push_str(
        "\nA cooldown delays brand-new releases; it does not make an aged package safe.\n",
    );
    text
}

fn write_cooldown(days: u32) -> io::Result<()> {
    let pyproject_exists = Path::new("pyproject.toml").exists();
    let mut text = String::new();
    for (path, body) in cooldown_files(days, pyproject_exists) {
        if Path::new(path).exists() {
            text.push_str(&format!(
                "=== {path} (already exists; merge manually) ===\n{body}\n"
            ));
            continue;
        }
        std::fs::write(path, body)?;
        text.push_str(&format!("wrote {path}\n"));
    }
    text.push_str(&cooldown_print_only(days, pyproject_exists));
    let _ = crate::commands::output::write_stdout(&text);
    Ok(())
}

pub fn run(write: bool, force: bool, cooldown_days: Option<u32>) -> io::Result<u8> {
    if let Some(days) = cooldown_days
        && !(1..=365).contains(&days)
    {
        eprintln!("dep-vet: --cooldown-days must be between 1 and 365 days (got {days})");
        eprintln!("dep-vet: nothing was written (exit {}).", super::TOOL_ERROR);
        return Ok(super::TOOL_ERROR);
    }

    let config = config_template(cooldown_days);
    if !write {
        let mut text = format!(
            "This is a dry run; nothing was written.\n\n\
             === {CONFIG_PATH} ===\n{}\n\
             === {WORKFLOW_PATH} ===\n{}\n\
             === agent instructions (paste into AGENTS.md, CLAUDE.md, or .github/copilot-instructions.md) ===\n{}\n\
             Re-run with --write to create the first two files.",
            config,
            workflow(),
            agent_instructions()
        );
        if let Some(days) = cooldown_days {
            text = text.replace(
                "Re-run with --write to create the first two files.",
                "Re-run with --write to create the first two files and the package-manager cooldown files below.",
            );
            text.push_str("\n\n");
            text.push_str(&cooldown_section(days));
        }
        return match crate::commands::output::write_stdout(&text) {
            Ok(()) => Ok(0),
            Err(error) if error.kind() == io::ErrorKind::BrokenPipe => Ok(0),
            Err(error) => Err(error),
        };
    }

    let targets = [(CONFIG_PATH, config), (WORKFLOW_PATH, workflow())];
    for (path, _) in &targets {
        if Path::new(path).exists() && !force {
            eprintln!(
                "dep-vet: {path} already exists; pass --force to overwrite it, or read it and edit it yourself"
            );
            eprintln!("dep-vet: nothing was written (exit {}).", super::TOOL_ERROR);
            return Ok(super::TOOL_ERROR);
        }
    }
    for (path, body) in &targets {
        if let Some(parent) = Path::new(path).parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(path, body)?;
        let _ = crate::commands::output::write_stdout(&format!("wrote {path}"));
    }
    if let Some(days) = cooldown_days {
        write_cooldown(days)?;
    }
    let _ = crate::commands::output::write_stdout(
        "Paste the agent instructions into AGENTS.md, CLAUDE.md, or \
         .github/copilot-instructions.md; they are printed, not appended, because \
         those files belong to the repository.",
    );
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_workflow_pins_the_binary_and_the_file() {
        let workflow = workflow();
        assert_eq!(workflow.matches(WORKFLOW_REF).count(), 2, "{workflow}");
        assert!(workflow.contains("pull_request"), "{workflow}");
    }

    #[test]
    fn agent_instructions_name_every_tool_and_exit_code() {
        let instructions = agent_instructions();
        for expected in [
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
            assert!(instructions.contains(expected), "{expected} missing");
        }
    }

    #[test]
    fn the_starter_config_is_all_comments() {
        for line in CONFIG.lines() {
            assert!(
                line.trim().is_empty() || line.trim_start().starts_with('#'),
                "the starter config must change nothing until edited: {line}"
            );
        }
    }

    #[test]
    fn cooldown_units_convert_from_days() {
        assert_eq!(npmrc(7), "min-release-age=7\n");
        for (days, minutes) in [(1, 1_440), (7, 10_080), (365, 525_600)] {
            assert_eq!(
                pnpm_workspace(days),
                format!("minimumReleaseAge: {minutes}\n")
            );
        }
        assert_eq!(yarnrc(7), "npmMinimalAgeGate: \"7d\"\n");
        assert_eq!(bunfig(1), "[install]\nminimumReleaseAge = 86400\n");
        assert_eq!(bunfig(7), "[install]\nminimumReleaseAge = 604800\n");
        assert_eq!(uv_toml(7), "exclude-newer = \"7 days\"\n");
        assert_eq!(
            pyproject_snippet(7),
            "[tool.uv]\nexclude-newer = \"7 days\"\n"
        );
        assert_eq!(pip_env(7), "PIP_UPLOADED_PRIOR_TO=P7D\n");
        let json: serde_json::Value = serde_json::from_str(&renovate(3)).unwrap();
        assert_eq!(
            json["$schema"],
            "https://docs.renovatebot.com/renovate-schema.json"
        );
        assert_eq!(json["minimumReleaseAge"], "3 days");
        assert!(dependabot_snippet(7).contains("default-days: 7"));
    }

    #[test]
    fn config_template_seeds_the_matching_release_age_policy() {
        assert!(CONFIG.contains("# min_release_age_days = 3"));
        assert_eq!(config_template(None), CONFIG);
        let active = config_template(Some(7));
        assert!(
            active.contains("[policy]\n# min_age_days = 30\nmin_release_age_days = 7\n"),
            "{active}"
        );
        assert!(!active.contains("# [policy]"), "{active}");
        assert!(!active.contains("# min_release_age_days = 3"), "{active}");
    }

    #[test]
    fn cooldown_files_only_include_uv_toml_without_pyproject() {
        let names = |pyproject_exists| {
            cooldown_files(7, pyproject_exists)
                .into_iter()
                .map(|(path, _)| path)
                .collect::<Vec<_>>()
        };
        assert!(names(false).contains(&"uv.toml"));
        assert!(!names(true).contains(&"uv.toml"));
    }
}

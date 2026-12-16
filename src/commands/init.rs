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
pub const WORKFLOW_REF: &str = "v1.9.0";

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
# min_weekly_downloads = 1000
# require_provenance = true
# max_advisory_severity = "high"
# allowed_licenses = ["MIT", "Apache-2.0", "BSD-3-Clause"]
# denied_licenses = ["GPL-3.0-only"]
# severity = "warn"          # info, warn, or high
"#;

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

pub fn run(write: bool, force: bool) -> io::Result<u8> {
    if !write {
        let text = format!(
            "This is a dry run; nothing was written.\n\n\
             === {CONFIG_PATH} ===\n{}\n\
             === {WORKFLOW_PATH} ===\n{}\n\
             === agent instructions (paste into AGENTS.md, CLAUDE.md, or .github/copilot-instructions.md) ===\n{}\n\
             Re-run with --write to create the first two files.",
            CONFIG,
            workflow(),
            agent_instructions()
        );
        return match crate::commands::output::write_stdout(&text) {
            Ok(()) => Ok(0),
            Err(error) if error.kind() == io::ErrorKind::BrokenPipe => Ok(0),
            Err(error) => Err(error),
        };
    }

    let targets = [
        (CONFIG_PATH, CONFIG.to_string()),
        (WORKFLOW_PATH, workflow()),
    ];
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
}

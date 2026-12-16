## Dependency safety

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

    {"mcpServers": {"dep-vet": {"command": "dep-vet", "args": ["mcp"]}}}

Tools: `vet_package`, `vet_command`, `vet_fix`, `vet_lockfile_change`,
`vet_lockfile`, `vet_manifest`, `scan_workflows`, `scan_mcp_config`.

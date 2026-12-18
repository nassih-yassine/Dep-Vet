# Dep-Vet MCP server (Docker)

Vet a package before install and audit lockfiles without installing or
executing package code.

- Source and full documentation: https://github.com/nassih-yassine/Dep-Vet
- License: MIT
- Tools: `vet_package`, `vet_command`, `vet_fix`, `vet_lockfile_change`,
  `vet_lockfile`, `vet_manifest`, `scan_workflows`, `scan_mcp_config`
- Typical tool: `vet_package`

The server speaks stdio JSON-RPC. `vet_package`, `vet_command`, and `vet_fix`
work without project files. Lockfile and scanner tools need the project mounted
into the container:

```sh
docker run --rm -i -v "$PWD:/work" -w /work ghcr.io/nassih-yassine/dep-vet:v1.10.0 mcp
```

MCP file paths are restricted to the working directory. The container still
has its own filesystem, a writable `/tmp/dep-vet-cache`, and outbound network
access to the registries it queries. A check that cannot run reports exit code
`3`, never a clean pass.

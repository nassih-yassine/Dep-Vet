//! A stdio MCP server: newline-delimited JSON-RPC 2.0 on stdin/stdout.
//!
//! stdout carries only MCP messages; logging belongs on stderr. The transport
//! is pinned to the 2025-06-18 spec: one JSON object per line, no embedded
//! newlines, no `Content-Length` framing.

use std::io::{BufRead, Write};

use serde_json::{Value, json};

pub const MAX_LINE_BYTES: usize = 1024 * 1024;
pub const PROTOCOL_VERSIONS: &[&str] = &["2025-06-18", "2025-03-26", "2024-11-05"];
pub const DEFAULT_PROTOCOL_VERSION: &str = "2025-06-18";

/// One newline-delimited message, or a refusal for a line over the limit.
#[derive(Debug, PartialEq, Eq)]
pub enum ReadLine {
    Message(Vec<u8>),
    TooLong,
    Eof,
}

/// Read one line with a hard cap. The buffer never grows past `limit`; an
/// oversized line is drained to its newline and reported as `TooLong`.
pub fn read_line_bounded(input: &mut impl BufRead, limit: usize) -> std::io::Result<ReadLine> {
    let mut line = Vec::new();
    // Read at most `limit` content bytes plus a newline, and one byte to detect
    // an oversized line. The allocation is bounded even without a newline.
    let mut limited = std::io::Read::take(&mut *input, (limit + 2) as u64);
    let read = limited.read_until(b'\n', &mut line)?;
    if read == 0 {
        return Ok(ReadLine::Eof);
    }
    let newline = line.last() == Some(&b'\n');
    let content = if newline {
        &line[..line.len() - 1]
    } else {
        &line[..]
    };
    if content.len() > limit {
        if !newline {
            drain_to_newline(input)?;
        }
        return Ok(ReadLine::TooLong);
    }
    if newline || read < limit + 2 {
        // A complete line, or a final unterminated line at EOF.
        return Ok(ReadLine::Message(content.to_vec()));
    }
    // No newline and the capped read was full: the line is longer than the cap.
    drain_to_newline(input)?;
    Ok(ReadLine::TooLong)
}

fn drain_to_newline(input: &mut impl BufRead) -> std::io::Result<()> {
    loop {
        let buffer = input.fill_buf()?;
        if buffer.is_empty() {
            return Ok(());
        }
        match buffer.iter().position(|byte| *byte == b'\n') {
            Some(position) => {
                input.consume(position + 1);
                return Ok(());
            }
            None => {
                let length = buffer.len();
                input.consume(length);
            }
        }
    }
}

/// A tool call. `Err` is a JSON-RPC error code plus message.
pub type ToolResult = Result<Value, (i64, String)>;

pub fn serve(
    input: impl BufRead,
    output: &mut impl Write,
    mut call_tool: impl FnMut(&str, &Value) -> ToolResult,
) -> std::io::Result<()> {
    let mut input = input;
    loop {
        let response = match read_line_bounded(&mut input, MAX_LINE_BYTES)? {
            ReadLine::Eof => return Ok(()),
            ReadLine::TooLong => Some(error_response(
                Value::Null,
                -32600,
                "request line is too large",
            )),
            ReadLine::Message(bytes) => {
                let line = String::from_utf8_lossy(&bytes);
                let line = line.trim();
                if line.is_empty() {
                    None
                } else {
                    match serde_json::from_str::<Value>(line) {
                        Ok(request) => handle(&request, &mut call_tool),
                        Err(error) => Some(error_response(
                            Value::Null,
                            -32700,
                            &format!("invalid JSON: {error}"),
                        )),
                    }
                }
            }
        };
        if let Some(response) = response {
            serde_json::to_writer(&mut *output, &response)?;
            output.write_all(b"\n")?;
            output.flush()?;
        }
    }
}

/// Handle one parsed message. `None` means "no response" (a notification).
pub fn handle(
    request: &Value,
    call_tool: &mut impl FnMut(&str, &Value) -> ToolResult,
) -> Option<Value> {
    if request.is_array() {
        return Some(error_response(
            Value::Null,
            -32600,
            "batch requests are not supported",
        ));
    }
    let Some(object) = request.as_object() else {
        return Some(error_response(
            Value::Null,
            -32600,
            "request must be an object",
        ));
    };
    let has_id = object.contains_key("id");
    let id = object.get("id").cloned();
    let is_notification = !has_id;
    let valid_id = id
        .as_ref()
        .is_none_or(|value| value.is_string() || value.is_number() || value.is_null());
    if !valid_id {
        return Some(error_response(
            Value::Null,
            -32600,
            "id must be a string, number, or null",
        ));
    }
    // A notification is a request without an id. Malformed notifications get
    // no response, but they never reach a tool.
    let invalid = |message: &str| {
        if is_notification {
            None
        } else {
            Some(error_response(
                id.clone().unwrap_or(Value::Null),
                -32600,
                message,
            ))
        }
    };
    if request.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return invalid("jsonrpc must be \"2.0\"");
    }
    let Some(method) = request.get("method").and_then(Value::as_str) else {
        return invalid("method must be a string");
    };

    let result: Result<Value, (i64, String)> = match method {
        "initialize" => {
            let requested = request["params"]["protocolVersion"]
                .as_str()
                .unwrap_or(DEFAULT_PROTOCOL_VERSION);
            let version = if PROTOCOL_VERSIONS.contains(&requested) {
                requested
            } else {
                DEFAULT_PROTOCOL_VERSION
            };
            Ok(json!({
                "protocolVersion": version,
                "capabilities": {"tools": {}, "prompts": {}, "resources": {}},
                "serverInfo": {
                    "name": "dep-vet",
                    "version": env!("CARGO_PKG_VERSION"),
                }
            }))
        }
        "initialized" | "notifications/initialized" => return None,
        "ping" => Ok(json!({})),
        "tools/list" => Ok(tools()),
        "tools/call" => {
            let name = match request["params"]["name"].as_str() {
                Some(name) => name,
                None => {
                    return if is_notification {
                        None
                    } else {
                        id.map(|id| error_response(id, -32602, "missing tool name"))
                    };
                }
            };
            let arguments = request["params"]["arguments"].clone();
            let arguments = if arguments.is_null() {
                json!({})
            } else {
                arguments
            };
            call_tool(name, &arguments)
        }
        "prompts/list" => Ok(prompts()),
        "prompts/get" => match request["params"]["name"].as_str() {
            Some(name) => get_prompt(name, &request["params"]["arguments"]),
            None => Err((-32602, "missing prompt name".to_string())),
        },
        "resources/list" => Ok(resources()),
        "resources/templates/list" => Ok(json!({"resourceTemplates": []})),
        "resources/read" => match request["params"]["uri"].as_str() {
            Some(uri) => read_resource(uri),
            None => Err((-32602, "missing resource uri".to_string())),
        },
        _ => Err((-32601, format!("unknown method '{method}'"))),
    };
    if is_notification {
        return None;
    }
    let id = id.unwrap_or(Value::Null);
    Some(match result {
        Ok(result) => json!({"jsonrpc": "2.0", "id": id, "result": result}),
        Err((code, message)) => error_response(id, code, &message),
    })
}

fn error_response(id: Value, code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {"code": code, "message": message}
    })
}

pub fn tools() -> Value {
    json!({"tools": [
        {
            "name": "vet_package",
            "title": "Vet a package",
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": true
            },
            "description": "Vet one package at an exact version before installing it. Reports advisories with fixed versions, install hooks, typosquats, freshness, maintainers, provenance and license, each with an evidence URL. Read-only: nothing is downloaded, extracted or executed. Returns a verdict plus exit code; an incomplete check reports 3, never clean.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "required": ["ecosystem", "name"],
                "properties": {
                    "ecosystem": {
                        "type": "string",
                        "description": "Registry to query. Required; there is no default.",
                        "enum": ["npm", "pypi", "crates", "go", "jsr", "rubygems", "nuget", "maven", "composer", "pub"]
                    },
                    "name": {
                        "type": "string",
                        "description": "Package name as the registry spells it, for example 'left-pad', '@scope/pkg', or 'group:artifact' for Maven."
                    },
                    "version": {
                        "type": "string",
                        "description": "Exact version or dist-tag. Omit to audit the latest published release. Ranges and carets are refused rather than resolved."
                    }
                }
            }
        },
        {
            "name": "vet_command",
            "title": "Vet an install command",
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": true
            },
            "description": "Vet the direct packages an install command names, using the same parser as the agent hook. The command is parsed, never executed, and transitive dependencies are not checked.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "required": ["command"],
                "properties": {
                    "command": {
                        "type": "string",
                        "description": "One install command, for example \"npm i left-pad@1.3.0\". Shell operators, URLs, git and local paths are reported as notes instead of guessed."
                    }
                }
            }
        },
        {
            "name": "vet_fix",
            "title": "Plan a fix",
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": true
            },
            "description": "Turn a vet_package verdict into the command that closes it. Takes the same ecosystem, name and version as vet_package and returns the target version, the lockfile-only command to run (with build scripts off), or the advice that no exact-pin command exists. Read-only: nothing is run. Call vet_package first; this repeats the audit so the answer matches the current registry state.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "required": ["ecosystem", "name"],
                "properties": {
                    "ecosystem": {
                        "type": "string",
                        "description": "Registry to query. Required; there is no default.",
                        "enum": ["npm", "pypi", "crates", "go", "jsr", "rubygems", "nuget", "maven", "composer", "pub"]
                    },
                    "name": {
                        "type": "string",
                        "description": "Package name as the registry spells it."
                    },
                    "version": {
                        "type": "string",
                        "description": "Exact version or dist-tag. Omit to audit the latest published release."
                    }
                }
            }
        },
        {
            "name": "vet_lockfile_change",
            "title": "Vet a lockfile change",
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": true
            },
            "description": "Audit only the packages a lockfile change adds, comparing the working file against a git ref. Returns one verdict per added package plus an aggregate exit code; an incomplete audit reports 3, never a pass.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "required": ["lockfile"],
                "properties": {
                    "lockfile": {
                        "type": "string",
                        "description": "Lockfile path, relative to the working directory and inside it: package-lock.json, requirements.txt, Cargo.lock, pnpm-lock.yaml, deno.lock, and the rest."
                    },
                    "base": {
                        "type": "string",
                        "description": "Git ref to compare against, such as HEAD~1 or origin/main. Defaults to HEAD."
                    }
                }
            }
        },
        {
            "name": "vet_lockfile",
            "title": "Audit a lockfile",
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": true
            },
            "description": "Audit every package a lockfile installs, with the same verdicts and exit code as `dep-vet audit --json`. The path must be inside the working directory. Read-only: nothing is installed or executed. An incomplete check reports 3 and sets isError.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "required": ["lockfile"],
                "properties": {
                    "lockfile": {
                        "type": "string",
                        "description": "Lockfile path, relative to the working directory and inside it."
                    },
                    "base": {
                        "type": "string",
                        "description": "Audit only packages this lockfile change adds, comparing against this git ref."
                    }
                }
            }
        },
        {
            "name": "vet_manifest",
            "title": "Vet a package.json",
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": true
            },
            "description": "Vet every dependency declared by an npm package.json before a lockfile exists. Resolves declared ranges, npm aliases (to the real package while preserving alias attribution), and their transitive tree from registry metadata, audits each resolved version, and reports unresolved or non-registry specs as not checked. Read-only: nothing is installed or executed. An incomplete check reports 3 and sets isError.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "required": ["manifest"],
                "properties": {
                    "manifest": {
                        "type": "string",
                        "description": "Path to an npm package.json, relative to the working directory and inside it."
                    }
                }
            }
        },
        {
            "name": "scan_workflows",
            "title": "Scan GitHub workflows",
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            },
            "description": "Scan GitHub Actions workflow files for supply-chain risks: unpinned actions, script injection, curl-pipe-shell, secrets in logs. The path must be inside the working directory.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "required": ["path"],
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "Workflow file or directory, relative to the working directory."
                    }
                }
            }
        },
        {
            "name": "scan_mcp_config",
            "title": "Scan MCP configs",
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            },
            "description": "Scan MCP server configs for unpinned packages, plaintext secrets, insecure URLs, and remote launches. Pass a path inside the working directory, or user=true for the known per-user locations.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "Config file or directory, relative to the working directory."
                    },
                    "user": {
                        "type": "boolean",
                        "description": "Scan the known per-user config locations instead of a path."
                    }
                }
            }
        }
    ]})
}

/// MCP prompts: reusable instruction templates a client can surface to a model.
pub fn prompts() -> Value {
    json!({"prompts": [
        {
            "name": "vet-package-before-install",
            "description": "Guide an agent to vet an exact package version with the vet_package tool before installing it, and to report the evidence and unchecked signals accurately.",
            "arguments": [
                {
                    "name": "ecosystem",
                    "description": "Package ecosystem as used by dep-vet: npm, pypi, crates, go, jsr, rubygems, nuget, maven, composer or pub.",
                    "required": true
                },
                {
                    "name": "name",
                    "description": "Package name exactly as its registry spells it, such as express or @scope/pkg.",
                    "required": true
                },
                {
                    "name": "version",
                    "description": "Exact version or dist-tag to check. Omit to check the latest published release; ranges are not accepted.",
                    "required": false
                }
            ]
        },
        {
            "name": "vet-install-command",
            "description": "Guide an agent to vet the packages named in an install command with the vet_command tool before running the command.",
            "arguments": [
                {
                    "name": "command",
                    "description": "Install command to parse and audit, for example \"npm install express@5.3.0\" or \"pip install requests\".",
                    "required": true
                }
            ]
        }
    ]})
}

fn prompt_argument<'a>(
    prompt: &str,
    arguments: &'a Value,
    name: &str,
) -> Result<&'a str, (i64, String)> {
    match arguments.get(name).and_then(Value::as_str) {
        Some(value) if !value.trim().is_empty() => Ok(value),
        _ => Err((
            -32602,
            format!("missing or invalid argument '{name}' for prompt '{prompt}'"),
        )),
    }
}

/// Render one prompt template. `arguments` is the MCP `arguments` object;
/// prompt text is static guidance, never a tool call.
pub fn get_prompt(name: &str, arguments: &Value) -> Result<Value, (i64, String)> {
    if !arguments.is_null() && !arguments.is_object() {
        return Err((-32602, "prompt arguments must be an object".to_string()));
    }
    match name {
        "vet-package-before-install" => {
            let ecosystem = prompt_argument(name, arguments, "ecosystem")?;
            let package = prompt_argument(name, arguments, "name")?;
            let version = match arguments.get("version") {
                None | Some(Value::Null) => None,
                Some(Value::String(value)) if !value.trim().is_empty() => Some(value.as_str()),
                Some(_) => {
                    return Err((
                        -32602,
                        "invalid argument 'version' for prompt 'vet-package-before-install'"
                            .to_string(),
                    ));
                }
            };
            let target = match version {
                Some(version) => {
                    format!("the {ecosystem} package `{package}` at exact version `{version}`")
                }
                None => {
                    format!("the latest published version of the {ecosystem} package `{package}`")
                }
            };
            let mut call = json!({"ecosystem": ecosystem, "name": package});
            if let Some(version) = version {
                call["version"] = json!(version);
            }
            let text = format!(
                "Vet {target} with dep-vet before installing it.\n\nCall the `vet_package` tool with arguments {call}. Do not install, download, extract or execute the package while checking it.\n\nReport:\n1. The verdict and exit code.\n2. Every finding with its severity, rule or advisory ID, and evidence URL.\n3. Anything listed as not checked.\n4. The next action when a finding names a fixed version or replacement.\n\nExit 0 is not a guarantee that the package is safe: it means no findings at WARN or above from the signals that ran. Exit 3 means the check could not finish; treat it as incomplete, never as clean."
            );
            Ok(json!({
                "description": "Vet an exact package version with dep-vet before installing it.",
                "messages": [{"role": "user", "content": {"type": "text", "text": text}}]
            }))
        }
        "vet-install-command" => {
            let command = prompt_argument(name, arguments, "command")?;
            let text = format!(
                "Vet this install command with dep-vet before running it:\n\n{command}\n\nCall the `vet_command` tool with the command exactly as written. Do not run the install command yourself until you have reviewed the result.\n\nSummarize:\n1. Which packages were vetted, each verdict, and the exit code.\n2. Every finding with its severity and evidence URL.\n3. Anything listed as not checked and any parser notes. dep-vet is a best-effort parser, not a shell: command substitution, eval, nested shells, URLs, VCS/path specs and bare `npm install` are noted rather than silently passed, and transitive dependencies are not checked by this tool.\n\nExit 3 means the check could not finish; never treat it as clean."
            );
            Ok(json!({
                "description": "Vet the packages an install command names before running it.",
                "messages": [{"role": "user", "content": {"type": "text", "text": text}}]
            }))
        }
        _ => Err((-32602, format!("unknown prompt '{name}'"))),
    }
}

/// MCP resources: read-only documentation an agent can attach as context.
pub fn resources() -> Value {
    json!({"resources": [
        {
            "uri": "dep-vet://docs/exit-codes",
            "name": "Exit codes and verdicts",
            "description": "dep-vet's 0/1/2/3 exit-code contract, --fail-on thresholds, and why exit 3 is never clean.",
            "mimeType": "text/markdown"
        },
        {
            "uri": "dep-vet://docs/limits",
            "name": "Scope and limits",
            "description": "What dep-vet checks do not cover: read-only scope, direct-only single-package checks, advisory scope, hooks, text scans, private registries and response caps.",
            "mimeType": "text/markdown"
        }
    ]})
}

/// Read one static documentation resource.
pub fn read_resource(uri: &str) -> Result<Value, (i64, String)> {
    let text = match uri {
        "dep-vet://docs/exit-codes" => EXIT_CODES_DOC,
        "dep-vet://docs/limits" => LIMITS_DOC,
        _ => return Err((-32002, format!("unknown resource '{uri}'"))),
    };
    Ok(json!({
        "contents": [{"uri": uri, "mimeType": "text/markdown", "text": text}]
    }))
}

const EXIT_CODES_DOC: &str = r##"# dep-vet exit codes and verdicts

| Exit code | Meaning |
| --- | --- |
| `0` | No findings at WARN or above from the signals that ran, or informational findings only. |
| `1` | Warnings: review before adding. |
| `2` | High risk: a HIGH finding such as malware-shaped install behavior or a near-identical name. |
| `3` | The check could not run or could not finish (bad input, a registry request that failed, an unreadable response, or a lockfile package that could not be fetched). |

Exit 0 is not "safe": it means no findings above INFO from the signals that actually ran for that exact version. Signals that could not run are listed under `not checked`, never treated as a pass. A report with packages that could not be checked says `INCOMPLETE` on its verdict line instead of `INFO`.

Exit 3 is never folded into 0, 1 or 2. It exists so CI and callers can distinguish "this package is risky" from "the scanner could not check it" (unreachable registry, unreadable lockfile, malformed input, or a truncated check). Usage errors are remapped to 3 rather than clap's 2, because 2 means high risk; `--help` and `--version` still exit 0.

`--fail-on` moves the threshold that fails the run for `audit`, `lock`, and the single-package checks:

- `warn` (default): warnings exit 1 and high risk exits 2.
- `high`: warnings are reported, but the process exits 0 unless a HIGH finding exists.
- `info`: any finding, including informational, exits 1 (never 2).

If only the advisory service is unreachable, the report lists `advisories (source unavailable)` under `not checked`; the default `--fail-on warn` exits 1 while `--fail-on high` lets that outage pass. Commands that own their exit code (for example `guard`, `hook`, `plan`, `inspect`, `workflows`, `mcp-config`, `update` and `outdated`) refuse `--fail-on` with exit 3 rather than ignoring it. JSON and SARIF carry the same effective status under `exit_code` and `exitCode`.
"##;

const LIMITS_DOC: &str = r##"# dep-vet scope and limits

- It is not a replacement for `npm audit`, Dependabot, or a hosted service. It adds the pre-install question those tools skip.
- It is not a risk score. Every finding links to its evidence, and no LLM is in a verdict.
- Advisories describe the named version, not the transitive install scripts it would run.
- Transitive coverage depends on input: lockfiles give the installed tree, `plan` resolves npm and Maven, and single-package checks cover direct packages only.
- Typosquatting uses a seed list, names shorter than four characters are skipped, and an established package is not flagged for merely resembling a nearby one.
- `audit`, `lock`, `guard`, `inspect`, and `diff` do not install or execute the package under review. `fix --apply` runs your package manager and prints each command first; Yarn Berry runs the project install and `go get` downloads modules.
- Agent hooks are advisory against a hostile agent: absolute paths, `python -c`, nested subprocesses, and a bare `npm install` can bypass the command parser. It is not a sandbox.
- Workflow, MCP-config, and instruction-file scans are text passes with documented blind spots; they do not replace a semantic analyzer.
- Maven has no lockfile. Trees come from `mvn dependency:tree` or `plan maven`; version ranges and `LATEST`/`RELEASE` remain unresolved.
- Private-registry support is npm and PyPI only. Routing never falls back to the public registry, and metadata a simple index cannot answer is reported as not checked.
- HTTP response bodies are capped at 64 MB. A larger packument is a tool error (exit 3), not a truncated parse.
- Exit 0 is not "safe": missing signals appear as `not checked`, and an incomplete audit exits 3.
"##;

#[cfg(test)]
mod tests {
    use super::*;

    fn run(lines: &[&str]) -> Vec<Value> {
        let mut out = Vec::new();
        serve(std::io::Cursor::new(lines.concat()), &mut out, |_, _| {
            Err((-32601, "no tools in this test".to_string()))
        })
        .unwrap();
        String::from_utf8(out)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).expect("valid JSON line"))
            .collect()
    }

    fn no_tools(_: &str, _: &Value) -> ToolResult {
        Err((-32601, "no tools in this test".to_string()))
    }

    #[test]
    fn jsonrpc_version_and_id_validation_precede_tool_calls() {
        let called = std::cell::Cell::new(false);
        let mut tool = |_: &str, _: &Value| {
            called.set(true);
            Ok(json!({"unexpected": true}))
        };

        for request in [
            json!({"id": 1, "method": "ping"}),
            json!({"jsonrpc": "1.0", "id": 1, "method": "ping"}),
            json!({"jsonrpc": "2.0", "id": true, "method": "ping"}),
            json!({"jsonrpc": "2.0", "id": 1}),
            json!({"jsonrpc": "2.0", "id": 1, "method": 4}),
        ] {
            let response = handle(&request, &mut tool).expect("request gets an error");
            assert_eq!(response["error"]["code"], -32600, "{response}");
        }
        assert!(!called.get());

        assert!(handle(&json!({"jsonrpc": "2.0", "method": "ping"}), &mut tool).is_none());
        assert!(
            handle(
                &json!({"method": "tools/call", "params": {"name": "x"}}),
                &mut tool
            )
            .is_none()
        );
        assert!(!called.get());

        let response = handle(
            &json!({"jsonrpc": "2.0", "id": null, "method": "ping"}),
            &mut tool,
        )
        .expect("null id is a request");
        assert_eq!(response["id"], Value::Null);

        let response = handle(
            &json!({"jsonrpc": "2.0", "id": "abc", "method": "ping"}),
            &mut tool,
        )
        .unwrap();
        assert_eq!(response["id"], "abc");

        let response = handle(
            &json!({"jsonrpc": "2.0", "id": 7, "method": "ping"}),
            &mut tool,
        )
        .unwrap();
        assert_eq!(response["id"], 7);

        let response = handle(&json!([]), &mut tool).expect("batch is rejected");
        assert_eq!(response["error"]["code"], -32600);
        assert!(!called.get());
    }

    #[test]
    fn invalid_messages_never_call_a_tool() {
        let called = std::cell::Cell::new(false);
        let mut tool = |_: &str, _: &Value| {
            called.set(true);
            Ok(json!({}))
        };
        for request in [
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call"}),
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"arguments": {}}}),
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": 4}}),
            json!({"id": 1, "method": "tools/call", "params": {"name": "x"}}),
        ] {
            let _ = handle(&request, &mut tool);
        }
        assert!(!called.get());
    }

    #[test]
    fn initialize_negotiates_a_supported_version() {
        let request = json!({
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                       "clientInfo": {"name": "test", "version": "1"}}
        });
        let response = handle(&request, &mut no_tools).expect("response");
        assert_eq!(response["id"], 1);
        assert_eq!(response["result"]["protocolVersion"], "2025-06-18");
        assert_eq!(response["result"]["serverInfo"]["name"], "dep-vet");
        assert!(response["result"]["capabilities"]["tools"].is_object());
        assert!(response["result"]["capabilities"]["prompts"].is_object());
        assert!(response["result"]["capabilities"]["resources"].is_object());
    }

    #[test]
    fn prompts_are_described_and_render_their_arguments() {
        let prompts = prompts();
        let list = prompts["prompts"].as_array().expect("prompts array");
        assert_eq!(list.len(), 2);
        for prompt in list {
            assert!(prompt["name"].as_str().is_some_and(|name| !name.is_empty()));
            assert!(
                prompt["description"]
                    .as_str()
                    .is_some_and(|description| description.len() > 20)
            );
            let arguments = prompt["arguments"].as_array().expect("arguments array");
            assert!(!arguments.is_empty());
            for argument in arguments {
                assert!(
                    argument["name"]
                        .as_str()
                        .is_some_and(|name| !name.is_empty())
                );
                assert!(
                    argument["description"]
                        .as_str()
                        .is_some_and(|description| description.len() > 20)
                );
            }
        }

        let package = get_prompt(
            "vet-package-before-install",
            &json!({"ecosystem": "npm", "name": "crossenv", "version": "0.0.2-security"}),
        )
        .unwrap();
        let text = package["messages"][0]["content"]["text"].as_str().unwrap();
        assert!(text.contains("npm"), "{text}");
        assert!(text.contains("crossenv"), "{text}");
        assert!(text.contains("0.0.2-security"), "{text}");
        assert!(text.contains("vet_package"), "{text}");
        assert!(text.contains("exit 3") || text.contains("Exit 3"), "{text}");

        let command = get_prompt(
            "vet-install-command",
            &json!({"command": "npm install express@5.3.0"}),
        )
        .unwrap();
        let text = command["messages"][0]["content"]["text"].as_str().unwrap();
        assert!(text.contains("npm install express@5.3.0"), "{text}");
        assert!(text.contains("vet_command"), "{text}");
        assert!(text.contains("exit 3") || text.contains("Exit 3"), "{text}");

        for request in [
            json!({"jsonrpc": "2.0", "id": 1, "method": "prompts/get", "params": {"name": "nope"}}),
            json!({"jsonrpc": "2.0", "id": 2, "method": "prompts/get", "params": {"name": "vet-package-before-install", "arguments": {"ecosystem": "npm"}}}),
            json!({"jsonrpc": "2.0", "id": 3, "method": "prompts/get", "params": {"name": "vet-package-before-install", "arguments": {"ecosystem": "npm", "name": "x", "version": 4}}}),
            json!({"jsonrpc": "2.0", "id": 4, "method": "prompts/get", "params": {"name": "vet-install-command", "arguments": {}}}),
        ] {
            let response = handle(&request, &mut no_tools).unwrap();
            assert_eq!(response["error"]["code"], -32602, "{response}");
        }

        let response = handle(
            &json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
            &mut no_tools,
        );
        assert!(response.is_none());
    }

    #[test]
    fn resources_are_described_and_readable() {
        let resources = resources();
        let list = resources["resources"].as_array().expect("resources array");
        assert_eq!(list.len(), 2);
        let uris: Vec<&str> = list
            .iter()
            .map(|resource| resource["uri"].as_str().unwrap())
            .collect();
        assert!(uris.contains(&"dep-vet://docs/exit-codes"));
        assert!(uris.contains(&"dep-vet://docs/limits"));
        for resource in list {
            assert!(resource["name"].as_str().is_some());
            assert!(
                resource["description"]
                    .as_str()
                    .is_some_and(|description| description.len() > 20)
            );
            assert_eq!(resource["mimeType"], "text/markdown");
        }

        let exit_codes = read_resource("dep-vet://docs/exit-codes").unwrap();
        let contents = exit_codes["contents"].as_array().unwrap();
        assert_eq!(contents.len(), 1);
        assert_eq!(contents[0]["uri"], "dep-vet://docs/exit-codes");
        assert_eq!(contents[0]["mimeType"], "text/markdown");
        let text = contents[0]["text"].as_str().unwrap();
        assert!(text.contains("Exit 0 is not"), "{text}");
        assert!(text.contains("Exit 3"), "{text}");
        assert!(text.contains("--fail-on"), "{text}");

        let limits = read_resource("dep-vet://docs/limits").unwrap();
        let text = limits["contents"][0]["text"].as_str().unwrap();
        assert!(text.contains("not a replacement"), "{text}");
        assert!(text.contains("sandbox"), "{text}");
        assert!(text.contains("64 MB"), "{text}");

        let response = handle(
            &json!({"jsonrpc": "2.0", "id": 5, "method": "resources/templates/list"}),
            &mut no_tools,
        )
        .unwrap();
        assert_eq!(response["result"]["resourceTemplates"], json!([]));

        for (code, request) in [
            (
                -32602,
                json!({"jsonrpc": "2.0", "id": 6, "method": "resources/read", "params": {}}),
            ),
            (
                -32002,
                json!({"jsonrpc": "2.0", "id": 7, "method": "resources/read", "params": {"uri": "dep-vet://docs/missing"}}),
            ),
        ] {
            let response = handle(&request, &mut no_tools).unwrap();
            assert_eq!(response["error"]["code"], code, "{response}");
        }
    }

    #[test]
    fn unknown_protocol_version_gets_the_latest_supported() {
        let request = json!({
            "jsonrpc": "2.0", "id": 2, "method": "initialize",
            "params": {"protocolVersion": "1999-01-01", "capabilities": {},
                       "clientInfo": {"name": "test", "version": "1"}}
        });
        assert_eq!(
            handle(&request, &mut no_tools).unwrap()["result"]["protocolVersion"],
            "2025-06-18"
        );
    }

    #[test]
    fn notifications_get_no_response_and_unknown_methods_error() {
        assert!(
            handle(
                &json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
                &mut no_tools
            )
            .is_none()
        );
        let response = handle(
            &json!({"jsonrpc": "2.0", "id": 3, "method": "nope"}),
            &mut no_tools,
        )
        .unwrap();
        assert_eq!(response["error"]["code"], -32601);
    }

    #[test]
    fn ping_answers_with_an_empty_result() {
        let response = handle(
            &json!({"jsonrpc": "2.0", "id": 4, "method": "ping"}),
            &mut no_tools,
        )
        .unwrap();
        assert_eq!(response["result"], json!({}));
    }

    #[test]
    fn bounded_reader_accepts_a_line_exactly_at_the_limit() {
        let line = format!("{}\n", "a".repeat(64));
        let mut input = std::io::Cursor::new(line.into_bytes());
        assert_eq!(
            read_line_bounded(&mut input, 64).unwrap(),
            ReadLine::Message(vec![b'a'; 64])
        );
        assert_eq!(read_line_bounded(&mut input, 64).unwrap(), ReadLine::Eof);
    }

    #[test]
    fn bounded_reader_rejects_an_oversized_line_and_recovers() {
        let mut bytes = "a".repeat(65).into_bytes();
        bytes.push(b'\n');
        bytes.extend_from_slice(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\n");
        let mut input = std::io::Cursor::new(bytes);
        assert_eq!(
            read_line_bounded(&mut input, 64).unwrap(),
            ReadLine::TooLong
        );
        match read_line_bounded(&mut input, 64).unwrap() {
            ReadLine::Message(message) => {
                assert!(String::from_utf8(message).unwrap().contains("ping"))
            }
            other => panic!("expected the next message, got {other:?}"),
        }
    }

    #[test]
    fn bounded_reader_handles_a_huge_line_without_newline() {
        let mut bytes = vec![b'a'; 8 * MAX_LINE_BYTES];
        bytes.push(b'\n');
        bytes.extend_from_slice(b"{\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"ping\"}\n");
        let mut input = std::io::Cursor::new(bytes);
        assert_eq!(
            read_line_bounded(&mut input, MAX_LINE_BYTES).unwrap(),
            ReadLine::TooLong
        );
        assert!(matches!(
            read_line_bounded(&mut input, MAX_LINE_BYTES).unwrap(),
            ReadLine::Message(_)
        ));
    }

    #[test]
    fn bounded_reader_accepts_a_final_unterminated_line() {
        let mut input = std::io::Cursor::new(b"{\"jsonrpc\":\"2.0\"}".to_vec());
        assert_eq!(
            read_line_bounded(&mut input, 64).unwrap(),
            ReadLine::Message(b"{\"jsonrpc\":\"2.0\"}".to_vec())
        );
        assert_eq!(read_line_bounded(&mut input, 64).unwrap(), ReadLine::Eof);
    }

    #[test]
    fn bounded_reader_reports_eof_with_nothing_buffered() {
        let mut input = std::io::Cursor::new(Vec::new());
        assert_eq!(read_line_bounded(&mut input, 64).unwrap(), ReadLine::Eof);
    }

    #[test]
    fn a_non_json_line_is_a_parse_error() {
        let output = run(&["not json\n"]);
        assert_eq!(output[0]["error"]["code"], -32700);
    }

    #[test]
    fn an_oversized_line_is_rejected_and_the_loop_continues() {
        let huge = "x".repeat(MAX_LINE_BYTES + 10);
        let output = run(&[
            &format!("{huge}\n"),
            "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"ping\"}\n",
        ]);
        assert_eq!(output[0]["error"]["code"], -32600);
        assert_eq!(output[1]["id"], 7);
    }

    #[test]
    fn tools_are_strict_schemas() {
        let tools = tools();
        let list = tools["tools"].as_array().unwrap();
        assert_eq!(list.len(), 8);
        for expected in [
            "vet_package",
            "vet_command",
            "vet_fix",
            "vet_lockfile_change",
            "vet_lockfile",
            "vet_manifest",
            "scan_workflows",
            "scan_mcp_config",
        ] {
            assert!(
                list.iter().any(|tool| tool["name"] == expected),
                "{expected} is missing"
            );
        }
        let fix = list.iter().find(|tool| tool["name"] == "vet_fix").unwrap();
        assert_eq!(fix["inputSchema"]["required"], json!(["ecosystem", "name"]));
        for tool in list {
            assert_eq!(tool["inputSchema"]["type"], "object");
            assert_eq!(tool["inputSchema"]["additionalProperties"], false);
            assert!(tool["description"].as_str().unwrap().len() > 20);
        }
        let package = list
            .iter()
            .find(|tool| tool["name"] == "vet_package")
            .unwrap();
        assert_eq!(
            package["inputSchema"]["required"],
            json!(["ecosystem", "name"])
        );
        assert!(
            package["inputSchema"]["properties"]["ecosystem"]["enum"]
                .as_array()
                .unwrap()
                .iter()
                .any(|value| value == "pypi")
        );
        assert!(
            package["inputSchema"]["properties"]["ecosystem"]["enum"]
                .as_array()
                .unwrap()
                .iter()
                .any(|value| value == "pub"),
            "the Pub ecosystem must be selectable"
        );
    }

    #[test]
    fn tools_have_titles_and_annotations() {
        let tools = tools();
        let list = tools["tools"].as_array().unwrap();
        for tool in list {
            let name = tool["name"].as_str().unwrap();
            assert!(
                tool["title"]
                    .as_str()
                    .is_some_and(|title| !title.is_empty()),
                "{name} is missing a title"
            );
            for hint in [
                "readOnlyHint",
                "destructiveHint",
                "idempotentHint",
                "openWorldHint",
            ] {
                assert!(
                    tool["annotations"][hint].is_boolean(),
                    "{name} is missing boolean annotation {hint}"
                );
            }
            assert_eq!(tool["annotations"]["readOnlyHint"], true, "{name}");
            assert_eq!(tool["annotations"]["destructiveHint"], false, "{name}");
            assert_eq!(tool["annotations"]["idempotentHint"], true, "{name}");
            let local = matches!(name, "scan_workflows" | "scan_mcp_config");
            assert_eq!(tool["annotations"]["openWorldHint"], !local, "{name}");
        }
    }

    #[test]
    fn every_tool_parameter_is_described_for_the_model() {
        // Bare properties cost tool-definition quality and make an agent guess
        // what to pass, so each one ships with a description.
        for tool in tools()["tools"].as_array().unwrap() {
            let name = tool["name"].as_str().unwrap();
            let properties = tool["inputSchema"]["properties"].as_object().unwrap();
            assert!(!properties.is_empty(), "{name} has no parameters");
            for (parameter, schema) in properties {
                let description = schema["description"].as_str().unwrap_or("");
                assert!(
                    description.len() > 20,
                    "{name}.{parameter} needs a description, got {description:?}"
                );
            }
        }
    }
}

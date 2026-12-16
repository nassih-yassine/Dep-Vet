//! `dep-vet mcp`: the stdio server and its tools. Tool logic reuses the CLI
//! pipeline; nothing here draws progress or touches stdout except JSON-RPC.

use std::io::{self, IsTerminal as _};

use crate::commands::output::now_seconds;
use dep_vet::auditor::Auditor;
use dep_vet::model::PackageReport;

pub fn run(
    auditor: &Auditor,
    allowlist: &dep_vet::allowlist::Allowlist,
    print_config: bool,
    jobs: usize,
) -> anyhow::Result<u8> {
    if print_config {
        let executable = std::env::current_exe()?;
        let path = executable.display().to_string();
        let snippet = serde_json::json!({
            "mcpServers": {
                "dep-vet": {"command": path, "args": ["mcp"]}
            }
        });
        println!("{}", serde_json::to_string_pretty(&snippet)?);
        println!();
        println!("claude mcp add dep-vet -- {path} mcp");
        return Ok(0);
    }
    let stdin = io::stdin();
    if io::stdin().is_terminal() {
        eprintln!(
            "dep-vet: reading MCP requests on stdin; pipe a client into this command, or run --print-config for a snippet"
        );
    }
    let stdout = io::stdout();
    dep_vet::mcp::serve(stdin.lock(), &mut stdout.lock(), |name, arguments| {
        mcp_call(auditor, allowlist, name, arguments, jobs)
    })?;
    Ok(0)
}

pub fn tool_result(structured: serde_json::Value, text: String) -> serde_json::Value {
    let is_error = structured
        .get("exit_code")
        .and_then(serde_json::Value::as_u64)
        == Some(u64::from(dep_vet::model::TOOL_ERROR_EXIT_CODE));
    serde_json::json!({
        "content": [{"type": "text", "text": text}],
        "structuredContent": structured,
        "isError": is_error
    })
}

pub fn package_summary(report: &PackageReport) -> String {
    let verdict = report
        .findings
        .iter()
        .map(|finding| finding.severity)
        .chain(report.advisories.iter().map(|advisory| advisory.severity))
        .max()
        .unwrap_or(dep_vet::model::Severity::Info);
    let exit = report.exit_code();
    let label = if exit == dep_vet::model::TOOL_ERROR_EXIT_CODE {
        "incomplete".to_string()
    } else {
        verdict.label().to_ascii_lowercase()
    };
    let mut lines = vec![format!(
        "{} {}@{}: {} (exit {})",
        report.name, report.ecosystem, report.version, label, exit
    )];
    for finding in report.findings.iter().take(3) {
        let url = finding
            .evidence
            .iter()
            .find_map(|evidence| evidence.url.clone())
            .unwrap_or_default();
        lines.push(format!(
            "- [{}] {} ({}) — {url}",
            finding.severity.label(),
            finding.title,
            finding.id
        ));
    }
    for advisory in report.advisories.iter().take(3) {
        lines.push(format!(
            "- [{}] {} — https://osv.dev/vulnerability/{}",
            advisory.severity.label(),
            advisory.summary,
            advisory.id
        ));
    }
    if !report.not_checked.is_empty() {
        lines.push(format!("not checked: {}", report.not_checked.join(", ")));
    }
    lines.push("Direct packages only; transitive dependencies were not checked.".to_string());
    let mut text = lines.join("\n");
    clip_summary(&mut text);
    text
}

/// MCP clients get a bounded summary. The cut must land on a char boundary: a
/// multibyte advisory summary must not panic the server.
fn clip_summary(text: &mut String) {
    const LIMIT: usize = 20_000;
    if text.len() <= LIMIT {
        return;
    }
    let mut end = LIMIT;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text.truncate(end);
    text.push_str("\n_truncated_");
}

/// Parses the ecosystem/name/version arguments shared by `vet_package` and
/// `vet_fix`, audits the package, and applies the allowlist.
fn audit_one_argument(
    auditor: &Auditor,
    allowlist: &dep_vet::allowlist::Allowlist,
    arguments: &serde_json::Value,
) -> Result<(dep_vet::model::Ecosystem, dep_vet::model::PackageReport), (i64, String)> {
    let ecosystem = arguments["ecosystem"]
        .as_str()
        .ok_or((-32602, "ecosystem is required".to_string()))
        .and_then(|value| {
            crate::commands::audit::inspect_ecosystem(value)
                .map_err(|error| (-32602, error.to_string()))
        })?;
    let package = arguments["name"]
        .as_str()
        .ok_or((-32602, "name is required".to_string()))?;
    let version = arguments["version"].as_str();
    let raw = match version {
        Some(version) => {
            let separator = if ecosystem == dep_vet::model::Ecosystem::Pypi {
                "=="
            } else {
                "@"
            };
            format!("{package}{separator}{version}")
        }
        None => package.to_string(),
    };
    let spec = crate::commands::audit::inspect_spec(ecosystem, &raw)
        .map_err(|error| (-32602, error.to_string()))?;
    let mut report = crate::commands::audit::audit_intent(auditor, ecosystem, &spec, now_seconds())
        .map_err(|error| (-32603, error))?;
    allowlist.apply(&mut report);
    Ok((ecosystem, report))
}

pub fn mcp_call(
    auditor: &Auditor,
    allowlist: &dep_vet::allowlist::Allowlist,
    name: &str,
    arguments: &serde_json::Value,
    jobs: usize,
) -> dep_vet::mcp::ToolResult {
    match name {
        "vet_package" => {
            let (_, report) = audit_one_argument(auditor, allowlist, arguments)?;
            let text = package_summary(&report);
            let guard = dep_vet::guard::GuardReport {
                command: String::new(),
                parse: dep_vet::intent::ParseOutcome::default(),
                packages: vec![report],
                errors: Vec::new(),
                checked: true,
            };
            let structured: serde_json::Value =
                serde_json::from_str(&guard.to_json()).unwrap_or_else(|_| serde_json::json!({}));
            Ok(tool_result(structured, text))
        }
        "vet_fix" => {
            let (ecosystem, report) = audit_one_argument(auditor, allowlist, arguments)?;
            let target = report
                .upgrades
                .iter()
                .find_map(|upgrade| upgrade.target().map(str::to_string));
            let format = dep_vet::fix::format_for(ecosystem);
            let command = match (target.as_deref(), format) {
                (Some(version), Some(format)) => dep_vet::fix::command_for(
                    format,
                    &report.name,
                    version,
                    false,
                    dep_vet::fix::YarnFlavor::detect(std::path::Path::new(".")),
                )
                .map(|argv| argv.join(" ")),
                _ => None,
            };
            let advice = match (&target, &command) {
                (None, _) => "no published upgrade closes these findings".to_string(),
                (Some(_), None) => format!(
                    "no lockfile-only command honours an exact pin on {ecosystem}; upgrade with your package manager"
                ),
                (Some(_), Some(_)) => String::new(),
            };
            let replace_with = report
                .upgrades
                .iter()
                .find_map(|upgrade| upgrade.replace_with.clone());
            let fixed_advisories: Vec<String> = report
                .upgrades
                .iter()
                .flat_map(|upgrade| upgrade.fixes.clone())
                .collect();
            let structured = serde_json::json!({
                "package": report.name,
                "version": report.version,
                "ecosystem": serde_json::to_value(report.ecosystem).unwrap_or_default(),
                "verdict": report.verdict().label().to_ascii_lowercase(),
                "exit_code": report.exit_code(),
                "fix": {
                    "target_version": target,
                    "command": command,
                    "replace_with": replace_with,
                    "fixed_advisories": fixed_advisories,
                    "advice": advice,
                },
            });
            let text = serde_json::to_string_pretty(&structured).unwrap_or_default();
            Ok(tool_result(structured, text))
        }
        "vet_command" => {
            let command = arguments["command"]
                .as_str()
                .ok_or((-32602, "command is required".to_string()))?;
            if command.len() > dep_vet::intent::MAX_COMMAND_BYTES {
                return Err((-32602, "command is too large".to_string()));
            }
            let parsed = dep_vet::intent::parse(command);
            let (packages, errors) =
                crate::commands::audit::audit_specs(auditor, allowlist, &parsed, jobs);
            let report = dep_vet::guard::GuardReport {
                command: command.to_string(),
                parse: parsed,
                packages,
                errors,
                checked: true,
            };
            let structured: serde_json::Value =
                serde_json::from_str(&report.to_json()).unwrap_or_else(|_| serde_json::json!({}));
            Ok(tool_result(structured, report.to_human()))
        }
        "vet_lockfile_change" => {
            let lockfile = arguments["lockfile"]
                .as_str()
                .ok_or((-32602, "lockfile is required".to_string()))?;
            let base = arguments["base"].as_str().unwrap_or("HEAD");
            run_mcp_lockfile(auditor, allowlist, lockfile, base, jobs)
        }
        "vet_lockfile" => {
            let lockfile = arguments["lockfile"]
                .as_str()
                .ok_or((-32602, "lockfile is required".to_string()))?;
            let path = mcp_lockfile_path(lockfile).map_err(|error| (-32602, error))?;
            let report = match arguments["base"].as_str() {
                Some(base) => {
                    let diff = crate::commands::audit::diff_lockfile(
                        auditor, allowlist, &path, base, false, jobs,
                    )
                    .map_err(|error| (-32603, error.to_string()))?;
                    dep_vet::model::AuditReport {
                        lockfile: path.display().to_string(),
                        packages: diff.new_packages,
                        errors: diff.errors,
                        notes: diff.notes,
                    }
                }
                None => crate::commands::audit::audit_report(auditor, allowlist, &path, jobs)
                    .map_err(|error| (-32603, error.to_string()))?,
            };
            let rendered = dep_vet::report::render_audit_json(&report)
                .map_err(|error| (-32603, error.to_string()))?;
            let structured: serde_json::Value =
                serde_json::from_str(&rendered).map_err(|error| (-32603, error.to_string()))?;
            Ok(tool_result(
                structured,
                dep_vet::report::render_audit_human(&report, false),
            ))
        }
        "vet_manifest" => {
            let manifest = arguments["manifest"]
                .as_str()
                .ok_or((-32602, "manifest is required".to_string()))?;
            let path = mcp_manifest_path(manifest).map_err(|error| (-32602, error))?;
            let report =
                crate::commands::audit::audit_manifest_report(auditor, allowlist, &path, jobs)
                    .map_err(|error| (-32603, error.to_string()))?;
            let rendered = dep_vet::report::render_manifest_json(&report)
                .map_err(|error| (-32603, error.to_string()))?;
            let structured: serde_json::Value =
                serde_json::from_str(&rendered).map_err(|error| (-32603, error.to_string()))?;
            Ok(tool_result(
                structured,
                dep_vet::report::render_manifest_human(&report, false),
            ))
        }
        "scan_workflows" => {
            let path = arguments["path"]
                .as_str()
                .ok_or((-32602, "path is required".to_string()))?;
            let path = mcp_scan_path(path).map_err(|error| (-32602, error))?;
            let report =
                dep_vet::workflows::scan(&path).map_err(|error| (-32603, error.to_string()))?;
            let structured: serde_json::Value = serde_json::from_str(
                &dep_vet::report::render_workflows_json(&report)
                    .map_err(|error| (-32603, error.to_string()))?,
            )
            .unwrap_or_default();
            Ok(tool_result(
                structured,
                dep_vet::report::render_workflows_human(&report, false),
            ))
        }
        "scan_mcp_config" => {
            let user = arguments["user"].as_bool().unwrap_or(false);
            let path = match arguments["path"].as_str() {
                Some(path) => Some(mcp_scan_path(path).map_err(|error| (-32602, error))?),
                None => None,
            };
            if !user && path.is_none() {
                return Err((-32602, "path is required unless user is true".to_string()));
            }
            let report =
                dep_vet::mcp_config::scan_with(dep_vet::mcp_config::ScanOptions { path, user })
                    .map_err(|error| (-32603, error.to_string()))?;
            let structured: serde_json::Value = serde_json::from_str(
                &dep_vet::report::render_mcp_config_json(&report)
                    .map_err(|error| (-32603, error.to_string()))?,
            )
            .unwrap_or_default();
            Ok(tool_result(
                structured,
                dep_vet::report::render_mcp_config_human(&report, false),
            ))
        }
        _ => Err((-32602, format!("unknown tool '{name}'"))),
    }
}

pub fn mcp_lockfile_path(input: &str) -> Result<std::path::PathBuf, String> {
    mcp_workspace_file(input, "lockfile")
}

fn mcp_manifest_path(input: &str) -> Result<std::path::PathBuf, String> {
    let path = mcp_workspace_file(input, "manifest")?;
    let is_manifest =
        crate::commands::audit::is_manifest_path(&path).map_err(|error| error.to_string())?;
    if !is_manifest {
        return Err(
            "manifest must be an npm package.json file inside the working directory".to_string(),
        );
    }
    Ok(path)
}

fn mcp_workspace_file(input: &str, label: &str) -> Result<std::path::PathBuf, String> {
    let cwd = std::env::current_dir().map_err(|error| error.to_string())?;
    let cwd = cwd.canonicalize().map_err(|error| error.to_string())?;
    let candidate = std::path::Path::new(input);
    let joined = if candidate.is_absolute() {
        candidate.to_path_buf()
    } else {
        cwd.join(candidate)
    };
    let resolved = joined.canonicalize().map_err(|error| error.to_string())?;
    if !resolved.starts_with(&cwd) {
        return Err(format!("{label} path is outside the working directory"));
    }
    if !resolved.is_file() {
        return Err(format!("{label} is not a regular file"));
    }
    Ok(resolved)
}

/// A path the agent asked to scan: inside the working directory, and it must
/// exist. A directory is fine (workflow and MCP scans walk it).
fn mcp_scan_path(input: &str) -> Result<std::path::PathBuf, String> {
    let cwd = std::env::current_dir().map_err(|error| error.to_string())?;
    let cwd = cwd.canonicalize().map_err(|error| error.to_string())?;
    let candidate = std::path::Path::new(input);
    let joined = if candidate.is_absolute() {
        candidate.to_path_buf()
    } else {
        cwd.join(candidate)
    };
    let resolved = joined.canonicalize().map_err(|error| error.to_string())?;
    if !resolved.starts_with(&cwd) {
        return Err("path is outside the working directory".to_string());
    }
    Ok(resolved)
}

pub fn run_mcp_lockfile(
    auditor: &Auditor,
    allowlist: &dep_vet::allowlist::Allowlist,
    lockfile: &str,
    base: &str,
    jobs: usize,
) -> dep_vet::mcp::ToolResult {
    let path = mcp_lockfile_path(lockfile).map_err(|error| (-32602, error))?;
    let report =
        crate::commands::audit::diff_lockfile(auditor, allowlist, &path, base, false, jobs)
            .map_err(|error| (-32603, error.to_string()))?;
    let intents: Vec<serde_json::Value> = report
        .new_packages
        .iter()
        .map(|package| {
            serde_json::json!({
                "ecosystem": package.ecosystem.to_string(),
                "kind": "install",
                "specs": [{
                    "name": package.name,
                    "version": package.version,
                }],
                "lockfile": null,
            })
        })
        .collect();
    let errors: Vec<String> = report
        .errors
        .iter()
        .map(|error| format!("{}: {}", error.package, error.message))
        .collect();
    let structured = serde_json::json!({
        "command": format!("lockfile change: {lockfile} vs {base}"),
        "intents": intents,
        "lockfile": report.lockfile,
        "base": report.base,
        "packages": report.new_packages,
        "errors": errors,
        "error_details": &report.errors,
        "notes": report.notes,
        "verdict": report.verdict().label().to_ascii_lowercase(),
        "exit_code": report.exit_code(),
        "unofficial_registry": dep_vet::netpolicy::insecure_active(),
    });
    Ok(tool_result(
        structured,
        dep_vet::report::render_lock_human(&report, false),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An advisory summary can be multibyte. Byte 20,000 landed inside `é`
    /// and `String::truncate` panicked instead of answering the client.
    #[test]
    fn tool_result_marks_incomplete_exit_code_as_error() {
        let incomplete = tool_result(
            serde_json::json!({"exit_code": dep_vet::model::TOOL_ERROR_EXIT_CODE}),
            "incomplete".to_string(),
        );
        assert_eq!(incomplete["isError"], true);
        let clean = tool_result(serde_json::json!({"exit_code": 0}), "ok".to_string());
        assert_eq!(clean["isError"], false);
        let unrelated = tool_result(serde_json::json!({"ok": true}), "ok".to_string());
        assert_eq!(unrelated["isError"], false);
    }

    #[test]
    fn mcp_truncation_respects_a_char_boundary() {
        let mut text = "a".repeat(19_999);
        text.push_str(&"é".repeat(10));
        clip_summary(&mut text);
        assert!(text.ends_with("_truncated_"), "{text:?}");
        assert_eq!(
            text.len() - "\n_truncated_".len(),
            19_999,
            "the cut must not split a character"
        );
    }
}

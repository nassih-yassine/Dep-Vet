//! `dep-vet fix`: turn findings into the ecosystem's own update command.
//!
//! The plan is pure (`dep_vet::fix`); this module owns the two side effects:
//! running a command and re-auditing to prove the finding is gone. `--apply` is
//! opt-in, and every command is printed before it runs.

use std::path::{Path, PathBuf};

use dep_vet::auditor::Auditor;
use dep_vet::cli::Cli;
use dep_vet::fix::{Plan, PlanEntry, plan};
use dep_vet::lockfile;
use dep_vet::model::{Ecosystem, LockFetchError, PackageReport};

use crate::commands::audit::{attach_dependency_paths, audit_packages};
use crate::commands::output::now_seconds;

/// Runs one command. A trait so tests record argv instead of spawning npm.
pub trait Runner {
    fn run(&mut self, argv: &[String]) -> std::io::Result<i32>;
}

pub struct ProcessRunner {
    directory: PathBuf,
}

impl ProcessRunner {
    pub fn new(directory: impl Into<PathBuf>) -> Self {
        Self {
            directory: directory.into(),
        }
    }
}

impl Runner for ProcessRunner {
    fn run(&mut self, argv: &[String]) -> std::io::Result<i32> {
        let (program, args) = argv.split_first().expect("a command always has a program");
        let status = std::process::Command::new(program)
            .args(args)
            .current_dir(&self.directory)
            .status()?;
        Ok(status.code().unwrap_or(1))
    }
}

/// Re-read and re-audit one lockfile. Shared by the first pass and the proof
/// after `--apply`, so both see exactly the same pipeline.
fn gather(
    auditor: &Auditor,
    allowlist: &dep_vet::allowlist::Allowlist,
    path: &Path,
    jobs: usize,
) -> anyhow::Result<(Vec<PackageReport>, Vec<LockFetchError>)> {
    let format = lockfile::detect_existing(path)?;
    let (contents, body) = lockfile::read_with_body(path)?;
    let now = now_seconds();
    let (mut reports, mut errors) = audit_packages(
        auditor,
        format.ecosystem(),
        &contents.packages,
        &[],
        now,
        true,
        jobs,
    );
    let (jsr, jsr_errors) =
        audit_packages(auditor, Ecosystem::Jsr, &contents.jsr, &[], now, true, jobs);
    reports.extend(jsr);
    errors.extend(jsr_errors);
    // An entry the parser could not read is not a clean audit. Without this,
    // `fix` planned and exited 0 over an incomplete tree.
    errors.extend(crate::commands::audit::skipped_errors(&contents));
    attach_dependency_paths(format, &body, &mut reports);
    for report in &mut reports {
        allowlist.apply_at(report, now);
    }
    // An allowed or baselined finding needs no fix. Without this, `fix` was
    // planning `npm install` (or a replacement) for a finding the report had
    // already accepted with a reason.
    drop_accepted_upgrades(&mut reports);
    Ok((reports, errors))
}

fn drop_accepted_upgrades(reports: &mut [PackageReport]) {
    for report in reports {
        // An accepted typosquat must not outrank a live advisory fix: drop the
        // replacement, keep the advisory upgrade.
        let typosquat_accepted = report.findings.iter().any(|finding| {
            finding.id == "typosquat" && (finding.allowed || finding.is_baselined())
        });
        if typosquat_accepted {
            for upgrade in &mut report.upgrades {
                upgrade.replace_with = None;
            }
        }
        if !report.findings.is_empty()
            && report
                .findings
                .iter()
                .all(|finding| finding.allowed || finding.is_baselined())
        {
            report.upgrades.clear();
        }
    }
}

/// What the user asked `fix` to do.
pub struct Options {
    pub apply: bool,
    pub major: bool,
    pub json: bool,
}

pub fn run_fix(
    auditor: &Auditor,
    allowlist: &dep_vet::allowlist::Allowlist,
    path: &Path,
    options: Options,
    cli: &Cli,
    jobs: usize,
) -> anyhow::Result<u8> {
    let Options { apply, major, json } = options;
    if apply && (cli.offline || dep_vet::http::offline_from_env()) {
        anyhow::bail!(
            "`fix --apply` is not available in offline mode: it runs the package manager, which can use the network; run without --apply to print the plan"
        );
    }
    auditor.start_deadline(crate::commands::audit::AUDIT_BUDGET);
    let format = lockfile::detect_existing(path)?;
    let (reports, errors) = gather(auditor, allowlist, path, jobs)?;
    let incomplete = !errors.is_empty() || reports.iter().any(PackageReport::offline_incomplete);
    for error in &errors {
        eprintln!("dep-vet: {}: {}", error.package, error.message);
    }
    let directory = path.parent().filter(|p| !p.as_os_str().is_empty());
    let yarn = dep_vet::fix::YarnFlavor::detect(directory.unwrap_or(Path::new(".")));
    let planned = plan(format, &reports, major, yarn);

    if json {
        crate::commands::output::emit(&render_json(&planned), 0)?;
    } else {
        crate::commands::output::emit(
            &crate::commands::output::human(cli, render_human(&planned, path)),
            0,
        )?;
    }

    if planned.entries.is_empty() {
        // Nothing to do: the verdict is whatever the audit already said.
        let report = dep_vet::model::AuditReport {
            lockfile: path.display().to_string(),
            packages: reports,
            errors,
            notes: Vec::new(),
        };
        return Ok(report.exit_code_with(cli.fail_threshold()));
    }

    if !apply {
        // Findings exist and fixes are printed, but nothing changed. A failed
        // package check is still not a verdict.
        return Ok(if incomplete {
            dep_vet::model::TOOL_ERROR_EXIT_CODE
        } else {
            1
        });
    }

    let mut runner = ProcessRunner::new(directory.unwrap_or(Path::new(".")));
    let failures = apply_plan(&planned, &mut runner);

    let (after, mut after_errors) = gather(auditor, allowlist, path, jobs)?;
    after_errors.extend(errors);
    let report = dep_vet::model::AuditReport {
        lockfile: path.display().to_string(),
        packages: after,
        errors: after_errors,
        notes: Vec::new(),
    };
    let code = applied_exit_code(&failures, report.exit_code_with(cli.fail_threshold()));
    Ok(if incomplete && failures.is_empty() {
        dep_vet::model::TOOL_ERROR_EXIT_CODE
    } else {
        code
    })
}

/// A failed update command is a tool failure, not a verdict about the tree.
/// The re-audit can look clean for a low-severity finding, which would have
/// reported success after doing nothing.
fn applied_exit_code(failures: &[(String, i32)], report_code: u8) -> u8 {
    if failures.is_empty() {
        return report_code;
    }
    for (package, code) in failures {
        eprintln!("dep-vet: {package}: the update command exited {code}");
    }
    dep_vet::model::TOOL_ERROR_EXIT_CODE
}

/// Run each command in plan order, stopping at the first non-zero exit so the
/// tree stays consistent. Returns the commands that failed.
pub fn apply_plan(plan: &Plan, runner: &mut impl Runner) -> Vec<(String, i32)> {
    let mut failures = Vec::new();
    for entry in &plan.entries {
        eprintln!("dep-vet: running {}", entry.command.join(" "));
        match runner.run(&entry.command) {
            Ok(0) => {}
            Ok(code) => {
                failures.push((entry.package.clone(), code));
                break;
            }
            Err(error) => {
                eprintln!("dep-vet: could not run {}: {error}", entry.command[0]);
                failures.push((entry.package.clone(), 1));
                break;
            }
        }
    }
    failures
}

fn render_human(planned: &Plan, path: &Path) -> String {
    let mut out = String::new();
    out.push_str(&format!("{} (fix plan)\n\n", path.display()));
    if planned.entries.is_empty() && planned.skipped.is_empty() {
        out.push_str("  nothing to fix\n");
        return out;
    }
    for entry in &planned.entries {
        out.push_str(&entry_line(entry));
    }
    if !planned.skipped.is_empty() {
        out.push_str("\n  not fixed\n");
        for skipped in &planned.skipped {
            out.push_str(&format!("    {:<32} {}\n", skipped.package, skipped.reason));
        }
    }
    if !planned.entries.is_empty() {
        out.push_str("\n  run with --apply to execute these commands\n");
    }
    out
}

fn entry_line(entry: &PlanEntry) -> String {
    let mut line = format!(
        "  {:<32} {} -> {}{}\n",
        entry.package,
        entry.current,
        entry.target,
        if entry.major { "  (major)" } else { "" }
    );
    if !entry.fixes.is_empty() {
        line.push_str(&format!("    fixes {}\n", entry.fixes.join(", ")));
    }
    line.push_str(&format!("    {}\n", entry.command.join(" ")));
    line
}

fn render_json(planned: &Plan) -> String {
    let entries: Vec<serde_json::Value> = planned
        .entries
        .iter()
        .map(|entry| {
            serde_json::json!({
                "package": entry.package,
                "current": entry.current,
                "target": entry.target,
                "fixes": entry.fixes,
                "command": entry.command,
                "major": entry.major,
            })
        })
        .collect();
    let skipped: Vec<serde_json::Value> = planned
        .skipped
        .iter()
        .map(|skipped| serde_json::json!({ "package": skipped.package, "reason": skipped.reason }))
        .collect();
    serde_json::json!({ "fixes": entries, "skipped": skipped }).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use dep_vet::fix::Skipped;

    struct Recorder {
        calls: Vec<Vec<String>>,
        exit: i32,
    }

    impl Runner for Recorder {
        fn run(&mut self, argv: &[String]) -> std::io::Result<i32> {
            self.calls.push(argv.to_vec());
            Ok(self.exit)
        }
    }

    fn entry(package: &str) -> PlanEntry {
        PlanEntry {
            package: package.to_string(),
            current: "1.0.0".to_string(),
            target: "1.0.1".to_string(),
            fixes: vec!["ADV-1".to_string()],
            command: vec!["npm".to_string(), "install".to_string()],
            major: false,
        }
    }

    fn plan_with(names: &[&str]) -> Plan {
        Plan {
            entries: names.iter().map(|name| entry(name)).collect(),
            skipped: vec![Skipped {
                package: "bad".to_string(),
                reason: "no fixed version published".to_string(),
            }],
        }
    }

    #[test]
    fn apply_runs_every_entry_in_order() {
        let mut runner = Recorder {
            calls: Vec::new(),
            exit: 0,
        };
        let failures = apply_plan(&plan_with(&["a", "b"]), &mut runner);
        assert!(failures.is_empty());
        assert_eq!(runner.calls.len(), 2);
        assert_eq!(runner.calls[0], vec!["npm", "install"]);
    }

    #[test]
    fn apply_stops_at_the_first_failure() {
        let mut runner = Recorder {
            calls: Vec::new(),
            exit: 7,
        };
        let failures = apply_plan(&plan_with(&["a", "b"]), &mut runner);
        assert_eq!(failures, vec![("a".to_string(), 7)]);
        assert_eq!(runner.calls.len(), 1, "must not continue after a failure");
    }

    #[test]
    fn an_allowed_finding_does_not_produce_a_plan_entry() {
        let mut report = dep_vet::model::PackageReport {
            ecosystem: dep_vet::model::Ecosystem::Npm,
            name: "crossenv".to_string(),
            version: "0.0.2-security".to_string(),
            first_published_at: None,
            published_at: None,
            weekly_downloads: None,
            maintainers: Vec::new(),
            publisher: None,
            install_scripts: Vec::new(),
            repository: None,
            deprecated: None,
            provenance: dep_vet::model::Provenance::Unavailable,
            attestation_subject_matches: None,
            attestation: None,
            advisories: Vec::new(),
            hidden_advisories: 0,
            not_checked: Vec::new(),
            registry_url: String::new(),
            review_url: None,
            upgrades: vec![dep_vet::model::Upgrade {
                fixed: Vec::new(),
                fix_unknown: false,
                newest: None,
                fixes: Vec::new(),
                replace_with: Some("cross-env".to_string()),
                recommended: None,
            }],
            dependency_paths: Vec::new(),
            aliases: Vec::new(),
            findings: vec![dep_vet::model::Finding {
                id: "typosquat",
                severity: dep_vet::model::Severity::Info,
                title: "name is close to a popular package".to_string(),
                detail: "allowed by .depvet.toml".to_string(),
                allowed: true,
                baselined: false,
                evidence: Vec::new(),
            }],
            scorecard: None,
            license: None,

            notes: Vec::new(),
            offline: false,
        };
        drop_accepted_upgrades(std::slice::from_mut(&mut report));
        assert!(report.upgrades.is_empty());
    }

    #[test]
    fn a_failed_update_is_a_tool_error_not_a_clean_verdict() {
        let failures = vec![("a".to_string(), 7)];
        assert_eq!(applied_exit_code(&failures, 0), 3);
        assert_eq!(applied_exit_code(&[], 0), 0);
        assert_eq!(applied_exit_code(&[], 2), 2);
    }

    #[test]
    fn json_escapes_and_contains_both_sections() {
        let body = render_json(&plan_with(&["a"]));
        assert!(body.contains("\"fixes\""));
        assert!(body.contains("\"skipped\""));
        assert!(!body.contains('\u{1b}'), "no ANSI in JSON");
    }
}

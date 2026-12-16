//! Rendering: a human report for the terminal and a stable JSON shape for CI.

use owo_colors::OwoColorize;
use serde::Serialize;

use crate::model::{
    AuditReport, Finding, LockFetchError, LockReport, PackageReport, Severity, Upgrade,
};
use crate::version::leading_number;

/// Findings carry a rule-level confidence next to their severity. It is added
/// at the serialization boundary so rule structs stay unchanged.
pub fn serialize_findings<S>(findings: &[Finding], serializer: S) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    use serde::ser::SerializeSeq;
    #[derive(Serialize)]
    struct WithConfidence<'a> {
        #[serde(flatten)]
        finding: &'a Finding,
        confidence: crate::model::Confidence,
    }

    let mut sequence = serializer.serialize_seq(Some(findings.len()))?;
    for finding in findings {
        sequence.serialize_element(&WithConfidence {
            finding,
            confidence: finding.confidence(),
        })?;
    }
    sequence.end()
}

pub fn render_json(report: &PackageReport) -> Result<String, serde_json::Error> {
    render_json_with(report, Severity::Warn)
}

/// `render_json` under an explicit `--fail-on` threshold.
pub fn render_json_with(
    report: &PackageReport,
    fail_on: Severity,
) -> Result<String, serde_json::Error> {
    #[derive(Serialize)]
    struct JsonReport<'a> {
        kind: &'static str,
        #[serde(flatten)]
        package: &'a PackageReport,
        /// One element, so a consumer parses `packages[]` for every command.
        packages: [&'a PackageReport; 1],
        verdict: Severity,
        exit_code: u8,
        #[serde(skip_serializing_if = "std::ops::Not::not")]
        unofficial_registry: bool,
    }

    serde_json::to_string_pretty(&JsonReport {
        kind: "package",
        package: report,
        packages: [report],
        verdict: report.verdict(),
        exit_code: report.exit_code_with(fail_on),
        unofficial_registry: crate::netpolicy::insecure_active(),
    })
}

fn unofficial_banner() -> &'static str {
    if crate::netpolicy::insecure_active() {
        "UNOFFICIAL REGISTRY: a development override is active; results are not production registry data\n\n"
    } else {
        ""
    }
}

pub fn render_human(report: &PackageReport, color: bool) -> String {
    render_human_with(report, color, Severity::Warn)
}

/// `render_human` under an explicit `--fail-on` threshold. An exit-3 result
/// says INCOMPLETE rather than wearing its worst-finding label.
pub fn render_human_with(report: &PackageReport, color: bool, fail_on: Severity) -> String {
    let mut out = String::new();
    let title = format!(
        "{}@{}",
        report.name,
        if report.version.is_empty() {
            "unknown".to_string()
        } else {
            report.version.clone()
        }
    );
    out.push_str(&format!("{} · {}\n", title, report.ecosystem));

    let verdict = report.verdict();
    let exit_code = report.exit_code_with(fail_on);
    out.push_str(&format!(
        "{}\n",
        verdict_line(
            paint(
                outcome_label(verdict, exit_code),
                outcome_color(verdict, exit_code),
                color
            ),
            exit_code,
            &summary_counts(report)
        )
    ));
    out.push_str(&rule());
    out.push('\n');
    if let Some(date) = report.first_published_date() {
        push_field(&mut out, "first seen", &date);
    }
    if let Some(date) = report.published_date() {
        push_field(&mut out, "published", &date);
    }
    if let Some(downloads) = report.weekly_downloads {
        push_field(
            &mut out,
            "downloads",
            &format!("{}/week", thousands(downloads)),
        );
    }
    if !report.maintainers.is_empty() {
        push_field(&mut out, "maintainers", &report.maintainers.join(", "));
    }
    if let Some(repository) = &report.repository {
        push_field(&mut out, "repository", repository);
    }
    if let Some(license) = &report.license {
        push_field(&mut out, "license", license);
    }
    if let Some(scorecard) = &report.scorecard {
        let date: String = scorecard.date.chars().take(10).collect();
        push_field(
            &mut out,
            "scorecard",
            &format!(
                "{:.1}/10 (OpenSSF, {})",
                scorecard.overall,
                if date.is_empty() {
                    "date unknown"
                } else {
                    &date
                }
            ),
        );
        if !scorecard.checks.is_empty() {
            let checks = scorecard
                .checks
                .iter()
                .map(|check| {
                    if check.score < 0 {
                        format!("{} n/a", check.name)
                    } else {
                        format!("{} {}", check.name, check.score)
                    }
                })
                .collect::<Vec<_>>()
                .join(", ");
            push_field(&mut out, "scorecard checks", &checks);
        }
    }
    // A direct dependency needs no path; its header already names it.
    if let Some(path) = report.dependency_paths.iter().find(|path| path.len() > 1) {
        push_field(&mut out, "via", &path.join(" > "));
    }
    if !report.aliases.is_empty() {
        push_field(&mut out, "aliases", &report.aliases.join(", "));
    }
    if !report.not_checked.is_empty() {
        push_field(&mut out, "not checked", &report.not_checked.join(", "));
    }
    match report.provenance {
        crate::model::Provenance::Present => {
            let label = match report.attestation_subject_matches {
                Some(true) => {
                    "attestation present, subject matches this tarball (signature not verified)"
                }
                Some(false) => "attestation present but names a different artifact",
                None => "attestation present (not verified)",
            };
            push_field(&mut out, "provenance", label);
        }
        crate::model::Provenance::Missing => {
            push_field(&mut out, "provenance", "not published");
        }
        crate::model::Provenance::Unavailable => {}
    }
    if let Some(attestation) = &report.attestation {
        if let Some(repository) = &attestation.source_repository {
            push_field(&mut out, "attested src", &format!("{repository} (claimed)"));
        }
        if let Some(builder) = &attestation.builder {
            push_field(&mut out, "builder", &format!("{builder} (claimed)"));
        }
        if let Some(commit) = &attestation.source_commit {
            let short: String = commit.chars().take(12).collect();
            push_field(&mut out, "commit", &format!("{short} (claimed)"));
        }
    }
    if let Some(publisher) = &report.publisher {
        let is_maintainer = report
            .maintainers
            .iter()
            .any(|maintainer| maintainer.eq_ignore_ascii_case(publisher));
        if !is_maintainer {
            push_field(&mut out, "published by", publisher);
        }
    }

    out.push('\n');
    if report.findings.is_empty() {
        out.push_str("  no findings: nothing in the registry metadata stands out\n");
    } else {
        out.push_str(&format!(
            "  {} finding{}\n\n",
            report.findings.len(),
            if report.findings.len() == 1 { "" } else { "s" }
        ));

        for finding in &report.findings {
            let label = if finding.allowed {
                "[ALLOWED]".to_string()
            } else if finding.is_baselined() {
                "[BASELINED]".to_string()
            } else {
                format!("[{}]", finding.severity.label())
            };
            let label_color = if finding.allowed {
                verdict_color(Severity::Info)
            } else {
                verdict_color(finding.severity)
            };
            out.push_str(&format!(
                "  {}  {}\n",
                paint(&label, label_color, color),
                finding.title
            ));
            for line in wrap(&finding.detail, 72) {
                out.push_str(&format!("        {line}\n"));
            }
            for evidence in &finding.evidence {
                out.push_str(&format!(
                    "        {}: {}\n",
                    evidence.label,
                    truncate(&evidence.value, 140)
                ));
                if let Some(url) = &evidence.url {
                    push_link(&mut out, url);
                }
            }
            out.push('\n');
        }
    }

    // An allowed finding keeps its evidence but not its remedy: telling the
    // user to replace a package they have just reviewed and allowed would
    // contradict the reason they wrote.
    let actionable = report.findings.is_empty()
        || report
            .findings
            .iter()
            .any(|finding| !finding.allowed && !finding.is_baselined());
    if !report.upgrades.is_empty() && actionable {
        out.push_str(&render_advice(
            &report.upgrades,
            &report.version,
            report.ecosystem,
            &report.name,
        ));
    }

    out.push_str(&format!(
        "  review: {}\n",
        report
            .review_url
            .clone()
            .unwrap_or_else(|| report.ecosystem.package_url(&report.name, &report.version))
    ));
    out
}

/// The `fixes` block of a single-package report. A replacement hides version
/// advice: a newer copy of a lookalike is not the fix.
/// The command a user can paste to move one package to `target`.
fn upgrade_command(ecosystem: crate::model::Ecosystem, name: &str, target: &str) -> Option<String> {
    use crate::model::Ecosystem;
    Some(match ecosystem {
        Ecosystem::Npm => format!("npm install {name}@{target}"),
        Ecosystem::Pypi => format!("pip install {name}=={target}"),
        Ecosystem::CratesIo => format!("cargo update -p {name} --precise {target}"),
        Ecosystem::Go => format!("go get {name}@v{}", target.trim_start_matches('v')),
        Ecosystem::Jsr => format!("npx jsr add {name}@{target}"),
        Ecosystem::RubyGems => format!("bundle update {name}"),
        Ecosystem::NuGet => format!("dotnet add package {name} --version {target}"),
        Ecosystem::Maven => return None,
        Ecosystem::Composer => format!("composer require {name}:{target}"),
        Ecosystem::Pub => format!("dart pub add {name}:{target}"),
    })
}

fn replace_command(
    ecosystem: crate::model::Ecosystem,
    name: &str,
    replacement: &str,
) -> Option<String> {
    use crate::model::Ecosystem;
    Some(match ecosystem {
        Ecosystem::Npm => format!("npm uninstall {name} && npm install {replacement}"),
        Ecosystem::Pypi => format!("pip uninstall -y {name} && pip install {replacement}"),
        Ecosystem::CratesIo => {
            format!("cargo remove {name} && cargo add {replacement}")
        }
        Ecosystem::Go => format!("go get {replacement} && go mod tidy"),
        Ecosystem::Jsr => format!("npx jsr remove {name} && npx jsr add {replacement}"),
        Ecosystem::RubyGems => format!("bundle remove {name} && bundle add {replacement}"),
        Ecosystem::NuGet => {
            format!("dotnet remove package {name} && dotnet add package {replacement}")
        }
        Ecosystem::Maven => return None,
        Ecosystem::Composer => {
            format!("composer remove {name} && composer require {replacement}")
        }
        Ecosystem::Pub => format!("dart pub remove {name} && dart pub add {replacement}"),
    })
}

fn render_advice(
    upgrades: &[Upgrade],
    version: &str,
    ecosystem: crate::model::Ecosystem,
    name: &str,
) -> String {
    let mut out = String::from("  what to do\n");
    let current = leading_number(version);
    // Several advisories can name the same release; the user needs the action
    // once, not once per advisory.
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();

    for upgrade in upgrades {
        if let Some(replacement) = &upgrade.replace_with {
            if !seen.insert(format!("replace:{replacement}")) {
                continue;
            }
            out.push_str(&format!("    use {replacement} instead\n"));
            if let Some(command) = replace_command(ecosystem, name, replacement) {
                out.push_str(&format!("      {command}\n"));
            }
            continue;
        }

        if !upgrade.fixed.is_empty() {
            // The version to act on is the one that closes every advisory, not
            // the first one OSV listed.
            let target = upgrade.target().unwrap_or_default();
            if !seen.insert(format!("fixed:{target}")) {
                continue;
            }
            let others: Vec<&str> = upgrade
                .fixed
                .iter()
                .map(String::as_str)
                .filter(|version| *version != target)
                .take(3)
                .collect();
            let extra = upgrade
                .fixed
                .len()
                .saturating_sub(others.len())
                .saturating_sub(1);
            let mut line = format!("fixed in {target}");
            if !others.is_empty() {
                line.push_str(&format!(" (also {})", others.join(", ")));
                if extra > 0 {
                    line.push_str(&format!(" (+{extra} more)"));
                }
            }
            if !upgrade.fixes.is_empty() {
                let shown: Vec<&str> = upgrade.fixes.iter().take(3).map(String::as_str).collect();
                let extra = upgrade.fixes.len().saturating_sub(shown.len());
                line.push_str(&format!("   fixes {}", shown.join(", ")));
                if extra > 0 {
                    line.push_str(&format!(" (+{extra})"));
                }
            }
            if leading_number(target) != current {
                line.push_str("   (major jump, may break)");
            }
            out.push_str(&format!("    {line}\n"));
            if let Some(command) = upgrade_command(ecosystem, name, target) {
                out.push_str(&format!("      {command}\n"));
            }
        } else if !upgrade.fix_unknown {
            out.push_str("    no fixed version published\n");
        }
        if upgrade.fix_unknown {
            out.push_str("    fix unknown (advisory details unavailable)\n");
        }

        if let Some(newest) = &upgrade.newest {
            let jump = leading_number(newest) != current;
            let suffix = if jump { "   major jump, may break" } else { "" };
            out.push_str(&format!("    newest {newest}{suffix}\n"));
        }
    }
    out.push('\n');
    out
}

pub fn render_inspection_json(
    report: &crate::inspect::InspectionReport,
) -> Result<String, serde_json::Error> {
    #[derive(Serialize)]
    struct Json<'a> {
        #[serde(flatten)]
        report: &'a crate::inspect::InspectionReport,
        verdict: Severity,
        exit_code: u8,
        #[serde(skip_serializing_if = "std::ops::Not::not")]
        unofficial_registry: bool,
    }

    serde_json::to_string_pretty(&Json {
        report,
        verdict: report.verdict(),
        exit_code: report.exit_code(),
        unofficial_registry: crate::netpolicy::insecure_active(),
    })
}

pub fn render_inspection_human(report: &crate::inspect::InspectionReport, color: bool) -> String {
    let mut out = format!(
        "{}inspection: {}/{}@{}\n\n",
        unofficial_banner(),
        report.ecosystem,
        report.name,
        report.version
    );
    push_field(
        &mut out,
        "archive",
        &format!(
            "{} {}, {} bytes",
            report.archive_kind,
            report.integrity,
            thousands(report.bytes as u64)
        ),
    );
    push_field(
        &mut out,
        "files",
        &format!(
            "{} scanned, {} skipped",
            report.files_scanned, report.files_skipped
        ),
    );
    if let Some(provenance) = &report.provenance {
        if provenance.verified() {
            push_field(
                &mut out,
                "provenance",
                "signature verified (Fulcio certificate, SCT, Rekor)",
            );
            if let Some(identity) = &provenance.identity {
                push_field(&mut out, "identity", identity);
            }
            if let Some(issuer) = &provenance.issuer {
                push_field(&mut out, "issuer", issuer);
            }
        } else {
            let reason = provenance.reason.as_deref().unwrap_or("unknown reason");
            push_field(&mut out, "provenance", &format!("not verified: {reason}"));
        }
    }
    if report.package_signature.is_some() {
        push_field(&mut out, "signature", "file present (not verified)");
    }
    if !report.not_checked.is_empty() {
        push_field(&mut out, "not checked", &report.not_checked.join(", "));
    }

    out.push('\n');
    if report.findings.is_empty() {
        out.push_str("  no findings: no rule matched the files in this archive\n");
    } else {
        out.push_str(&format!(
            "  {} finding{}\n\n",
            report.findings.len(),
            if report.findings.len() == 1 { "" } else { "s" }
        ));
        for finding in &report.findings {
            out.push_str(&format!(
                "  {}  {} {}\n",
                paint(
                    &format!("[{}]", finding.severity.label()),
                    verdict_color(finding.severity),
                    color
                ),
                finding.rule,
                finding.title
            ));
            if !finding.file.is_empty() {
                out.push_str(&format!("        {}:{}\n", finding.file, finding.line));
            }
            for line in wrap(&finding.evidence, 88) {
                out.push_str(&format!("        {line}\n"));
            }
            out.push_str(&format!("        {}\n", finding.recommendation));
            if let Some(reference) = finding.references.first() {
                push_link(&mut out, reference);
            }
            out.push('\n');
        }
    }
    out.push_str(&format!(
        "  {}\n",
        verdict_line(
            paint(
                report.verdict().label(),
                verdict_color(report.verdict()),
                color
            ),
            report.exit_code(),
            ""
        )
    ));
    out
}

pub fn render_diff_json(report: &crate::inspect::DiffReport) -> Result<String, serde_json::Error> {
    #[derive(Serialize)]
    struct Json<'a> {
        #[serde(flatten)]
        report: &'a crate::inspect::DiffReport,
        verdict: Severity,
        exit_code: u8,
        #[serde(skip_serializing_if = "std::ops::Not::not")]
        unofficial_registry: bool,
    }

    serde_json::to_string_pretty(&Json {
        report,
        verdict: report.verdict(),
        exit_code: report.exit_code(),
        unofficial_registry: crate::netpolicy::insecure_active(),
    })
}

pub fn render_diff_human(report: &crate::inspect::DiffReport, color: bool) -> String {
    let mut out = format!(
        "{}diff: {}/{} {} -> {}\n\n",
        unofficial_banner(),
        report.ecosystem,
        report.name,
        report.from_version,
        report.to_version
    );
    push_field(
        &mut out,
        "integrity",
        &format!("{} -> {}", report.from_integrity, report.to_integrity),
    );
    if report.from_publisher.is_some() || report.to_publisher.is_some() {
        push_field(
            &mut out,
            "publisher",
            &format!(
                "{} -> {}",
                report.from_publisher.as_deref().unwrap_or("unknown"),
                report.to_publisher.as_deref().unwrap_or("unknown")
            ),
        );
    }
    push_field(
        &mut out,
        "files",
        &format!(
            "{} added, {} removed, {} modified, {} unchanged",
            report.added.len(),
            report.removed.len(),
            report.modified.len(),
            report.unchanged
        ),
    );
    for (label, files) in [
        ("added", &report.added),
        ("removed", &report.removed),
        ("modified", &report.modified),
    ] {
        if files.is_empty() {
            continue;
        }
        let shown = files.iter().take(8).cloned().collect::<Vec<_>>().join(", ");
        let extra = files.len().saturating_sub(8);
        push_field(
            &mut out,
            label,
            &if extra > 0 {
                format!("{shown} (+{extra} more)")
            } else {
                shown
            },
        );
    }
    if !report.not_checked.is_empty() {
        push_field(&mut out, "not checked", &report.not_checked.join(", "));
    }

    out.push('\n');
    if report.findings.is_empty() {
        out.push_str("  no new findings in this release\n");
    } else {
        out.push_str(&format!(
            "  {} new finding{}\n\n",
            report.findings.len(),
            if report.findings.len() == 1 { "" } else { "s" }
        ));
        for finding in &report.findings {
            out.push_str(&format!(
                "  {}  {} {}\n",
                paint(
                    &format!("[{}]", finding.severity.label()),
                    verdict_color(finding.severity),
                    color
                ),
                finding.rule,
                finding.title
            ));
            if !finding.file.is_empty() {
                out.push_str(&format!("        {}:{}\n", finding.file, finding.line));
            }
            for line in wrap(&finding.evidence, 88) {
                out.push_str(&format!("        {line}\n"));
            }
            if let Some(reference) = finding.references.first() {
                push_link(&mut out, reference);
            }
            out.push('\n');
        }
    }
    if !report.new_advisories.is_empty() {
        out.push_str(&format!(
            "  {} new advisor{} since {}\n\n",
            report.new_advisories.len(),
            if report.new_advisories.len() == 1 {
                "y"
            } else {
                "ies"
            },
            report.from_version
        ));
        for advisory in &report.new_advisories {
            out.push_str(&format!(
                "  {}  {} {}\n",
                paint(
                    &format!("[{}]", advisory.severity.label()),
                    verdict_color(advisory.severity),
                    color
                ),
                advisory.id,
                advisory.summary
            ));
            if let Some(score) = &advisory.epss {
                out.push_str(&format!(
                    "        EPSS {:.3} ({}th percentile)\n",
                    score.epss,
                    (score.percentile * 100.0).round() as i64
                ));
            }
            if let Some(kev) = &advisory.kev {
                out.push_str(&format!(
                    "        exploited in the wild (CISA KEV, added {})\n",
                    kev.date_added
                ));
            }
            push_link(&mut out, &advisory.url);
            out.push('\n');
        }
    }
    if !report.resolved_advisories.is_empty() {
        out.push_str(&format!(
            "  {} advisor{} resolved since {}\n\n",
            report.resolved_advisories.len(),
            if report.resolved_advisories.len() == 1 {
                "y"
            } else {
                "ies"
            },
            report.from_version
        ));
        for advisory in &report.resolved_advisories {
            out.push_str(&format!("  {}  {}\n", advisory.id, advisory.summary));
        }
        out.push('\n');
    }
    if !report.resolved.is_empty() {
        out.push_str(&format!(
            "  {} finding{} gone since {}\n",
            report.resolved.len(),
            if report.resolved.len() == 1 { "" } else { "s" },
            report.from_version
        ));
    }
    out.push_str(&format!(
        "\n  {}\n",
        verdict_line(
            paint(
                report.verdict().label(),
                verdict_color(report.verdict()),
                color
            ),
            report.exit_code(),
            ""
        )
    ));
    out
}

pub fn render_lock_json(report: &LockReport) -> Result<String, serde_json::Error> {
    render_lock_json_with(report, Severity::Warn)
}

/// `render_lock_json` under an explicit `--fail-on` threshold.
pub fn render_lock_json_with(
    report: &LockReport,
    fail_on: Severity,
) -> Result<String, serde_json::Error> {
    #[derive(Serialize)]
    struct Json<'a> {
        kind: &'static str,
        #[serde(flatten)]
        report: &'a LockReport,
        verdict: Severity,
        exit_code: u8,
        #[serde(skip_serializing_if = "std::ops::Not::not")]
        unofficial_registry: bool,
    }

    serde_json::to_string_pretty(&Json {
        kind: "lock",
        report,
        verdict: report.verdict(),
        exit_code: report.exit_code_with(fail_on),
        unofficial_registry: crate::netpolicy::insecure_active(),
    })
}

pub fn render_lock_human(report: &LockReport, color: bool) -> String {
    render_lock_human_with(report, color, Severity::Warn)
}

/// `render_lock_human` under an explicit `--fail-on` threshold.
pub fn render_lock_human_with(report: &LockReport, color: bool, fail_on: Severity) -> String {
    render_tree(TreeView {
        verbose: false,
        list_all: true,
        header: format!("{} vs {}", report.lockfile, report.base),
        empty: "no new packages".to_string(),
        noun: "new package",
        plural: "new packages",
        packages: &report.new_packages,
        errors: &report.errors,
        notes: &report.notes,
        verdict: report.verdict(),
        exit_code: report.exit_code_with(fail_on),
        fail_on,
        color,
    })
}

/// Manifest audits resolve npm ranges rather than reading pinned versions, so
/// their envelope names the manifest instead of a lockfile and marks the kind.
pub fn render_manifest_json(report: &AuditReport) -> Result<String, serde_json::Error> {
    render_manifest_json_with(report, Severity::Warn)
}

pub fn render_manifest_json_with(
    report: &AuditReport,
    fail_on: Severity,
) -> Result<String, serde_json::Error> {
    #[derive(Serialize)]
    struct Json<'a> {
        kind: &'static str,
        manifest: &'a str,
        packages: &'a [PackageReport],
        errors: &'a [crate::model::LockFetchError],
        #[serde(skip_serializing_if = "Vec::is_empty")]
        notes: &'a Vec<String>,
        verdict: Severity,
        exit_code: u8,
        #[serde(skip_serializing_if = "std::ops::Not::not")]
        unofficial_registry: bool,
    }

    serde_json::to_string_pretty(&Json {
        kind: "manifest",
        manifest: &report.lockfile,
        packages: &report.packages,
        errors: &report.errors,
        notes: &report.notes,
        verdict: report.verdict(),
        exit_code: report.exit_code_with(fail_on),
        unofficial_registry: crate::netpolicy::insecure_active(),
    })
}

pub fn render_manifest_human(report: &AuditReport, color: bool) -> String {
    render_manifest_human_full(report, color, Severity::Warn, false)
}

pub fn render_manifest_human_full(
    report: &AuditReport,
    color: bool,
    fail_on: Severity,
    verbose: bool,
) -> String {
    render_tree(TreeView {
        verbose,
        list_all: verbose,
        header: format!(
            "{} (manifest dependencies resolved from declared ranges)",
            report.lockfile
        ),
        empty: if report.errors.is_empty() {
            "package.json declares no dependencies".to_string()
        } else {
            "no dependency could be checked".to_string()
        },
        noun: "package audited",
        plural: "packages audited",
        packages: &report.packages,
        errors: &report.errors,
        notes: &report.notes,
        verdict: report.verdict(),
        exit_code: report.exit_code_with(fail_on),
        fail_on,
        color,
    })
}

pub fn render_workspace_json(
    report: &crate::model::WorkspaceReport,
) -> Result<String, serde_json::Error> {
    render_workspace_json_with(report, Severity::Warn)
}

pub fn render_workspace_json_with(
    report: &crate::model::WorkspaceReport,
    fail_on: Severity,
) -> Result<String, serde_json::Error> {
    #[derive(Serialize)]
    struct FileJson<'a> {
        #[serde(flatten)]
        report: &'a AuditReport,
        verdict: Severity,
        exit_code: u8,
    }

    #[derive(Serialize)]
    struct Json<'a> {
        kind: &'static str,
        root: &'a str,
        files: Vec<FileJson<'a>>,
        #[serde(skip_serializing_if = "Vec::is_empty")]
        skipped_directories: &'a Vec<String>,
        #[serde(skip_serializing_if = "Vec::is_empty")]
        notes: &'a Vec<String>,
        errors: &'a [crate::model::LockFetchError],
        verdict: Severity,
        exit_code: u8,
        #[serde(skip_serializing_if = "std::ops::Not::not")]
        unofficial_registry: bool,
    }

    let files = report
        .files
        .iter()
        .map(|file| FileJson {
            report: file,
            verdict: file.verdict(),
            exit_code: file.exit_code_with(fail_on),
        })
        .collect();
    serde_json::to_string_pretty(&Json {
        kind: "workspace",
        root: &report.root,
        files,
        skipped_directories: &report.skipped_directories,
        notes: &report.notes,
        errors: &report.errors,
        verdict: report.verdict(),
        exit_code: report.exit_code_with(fail_on),
        unofficial_registry: crate::netpolicy::insecure_active(),
    })
}

pub fn render_workspace_human(
    report: &crate::model::WorkspaceReport,
    color: bool,
    fail_on: Severity,
) -> String {
    render_workspace_human_full(report, color, fail_on, false)
}

pub fn render_workspace_human_full(
    report: &crate::model::WorkspaceReport,
    color: bool,
    fail_on: Severity,
    verbose: bool,
) -> String {
    let root = visible_text(&report.root);
    let mut out = format!("{}{} (workspace)\n\n", unofficial_banner(), root);
    if report.files.is_empty() {
        if report.skipped_directories.is_empty() {
            out.push_str(&format!("  no supported lockfiles found under {root}\n"));
        } else {
            out.push_str("  no lockfiles audited; skipped directories contain lockfiles\n");
        }
    } else {
        out.push_str(&format!(
            "  {} lockfile{} audited · {} package{} · {} finding{}\n\n",
            report.files.len(),
            if report.files.len() == 1 { "" } else { "s" },
            report.packages(),
            if report.packages() == 1 { "" } else { "s" },
            report.findings(),
            if report.findings() == 1 { "" } else { "s" }
        ));
        let width = report
            .files
            .iter()
            .map(|file| visible_text(&file.lockfile).chars().count())
            .max()
            .unwrap_or(8)
            .clamp(12, 56);
        out.push_str(&format!(
            "  {:<width$}  {:<10}  {:<8}  {}\n",
            "LOCKFILE", "VERDICT", "PACKAGES", "FINDINGS"
        ));
        for file in &report.files {
            let exit_code = file.exit_code_with(fail_on);
            let label = outcome_label(file.verdict(), exit_code);
            let findings: usize = file
                .packages
                .iter()
                .map(|package| package.findings.len())
                .sum();
            let path = visible_text(&file.lockfile);
            out.push_str(&format!(
                "  {:<width$}  {:<10}  {:<8}  {}\n",
                truncate_middle(&path, width),
                paint(label, outcome_color(file.verdict(), exit_code), color),
                file.packages.len(),
                findings
            ));
        }
    }
    if !report.errors.is_empty() {
        out.push_str(&format!(
            "\n  could not scan {} workspace path{}:\n",
            report.errors.len(),
            if report.errors.len() == 1 { "" } else { "s" }
        ));
        for error in &report.errors {
            out.push_str(&format!(
                "    {}: {}\n",
                visible_text(&error.package),
                visible_text(&error.message)
            ));
        }
        out.push_str("  this report is incomplete\n");
    }
    if !report.skipped_directories.is_empty() {
        out.push_str("\n  skipped directories containing lockfiles (not audited):\n");
        for directory in &report.skipped_directories {
            out.push_str(&format!("    {}\n", visible_text(directory)));
        }
    }
    if !report.notes.is_empty() {
        out.push_str("\n  notes:\n");
        for note in &report.notes {
            out.push_str(&format!("    {}\n", visible_text(note)));
        }
    }
    for file in &report.files {
        let path = visible_text(&file.lockfile);
        let actionable = file.verdict() > Severity::Info
            || !file.errors.is_empty()
            || file.packages.iter().any(|package| {
                package
                    .findings
                    .iter()
                    .any(|finding| finding.allowed || finding.is_baselined())
            });
        if verbose || actionable {
            out.push_str(&format!("\n--- {path} ---\n\n"));
            let mut display = file.clone();
            display.lockfile = path.clone();
            for error in &mut display.errors {
                error.package = visible_text(&error.package);
                error.message = visible_text(&error.message);
            }
            for note in &mut display.notes {
                *note = visible_text(note);
            }
            out.push_str(&render_audit_human_full(&display, color, fail_on, verbose));
        } else {
            // A clean file can still carry parser notes or per-package
            // "not checked" coverage; those explanations disappear if only
            // actionable package details are rendered.
            let has_coverage = !file.notes.is_empty()
                || file
                    .packages
                    .iter()
                    .any(|package| !package.not_checked.is_empty());
            if has_coverage {
                out.push_str(&format!("\n--- {path} ---\n"));
                for note in &file.notes {
                    out.push_str(&format!("  note: {}\n", visible_text(note)));
                }
                for package in &file.packages {
                    if !package.not_checked.is_empty() {
                        out.push_str(&format!(
                            "  {}@{} not checked: {}\n",
                            visible_text(&package.name),
                            visible_text(&package.version),
                            package.not_checked.join(", ")
                        ));
                    }
                }
            }
        }
    }
    let exit_code = report.exit_code_with(fail_on);
    out.push_str(&format!(
        "\n  {}\n",
        verdict_line(
            paint(
                outcome_label(report.verdict(), exit_code),
                outcome_color(report.verdict(), exit_code),
                color
            ),
            exit_code,
            &format!(
                " · {} lockfile{}, {} package{}, {} finding{}",
                report.files.len(),
                if report.files.len() == 1 { "" } else { "s" },
                report.packages(),
                if report.packages() == 1 { "" } else { "s" },
                report.findings(),
                if report.findings() == 1 { "" } else { "s" }
            )
        )
    ));
    out
}

/// Render path and diagnostic data without terminal control sequences.
fn visible_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            other if other.is_control() || !other.is_ascii() => {
                out.push_str(&format!("\\u{{{:x}}}", other as u32));
            }
            other => out.push(other),
        }
    }
    out
}

/// Keep both ends of a long path so a suffix that distinguishes two lockfiles
/// is not hidden by the table column width.
fn truncate_middle(value: &str, limit: usize) -> String {
    let chars: Vec<char> = value.chars().collect();
    if chars.len() <= limit {
        return value.to_string();
    }
    if limit <= 1 {
        return "…".to_string();
    }
    let left = (limit - 1) / 2;
    let right = limit - 1 - left;
    let mut out: String = chars[..left].iter().collect();
    out.push('…');
    out.extend(chars[chars.len() - right..].iter());
    out
}

pub fn render_audit_json(report: &AuditReport) -> Result<String, serde_json::Error> {
    render_audit_json_with(report, Severity::Warn)
}

/// `render_audit_json` under an explicit `--fail-on` threshold.
pub fn render_audit_json_with(
    report: &AuditReport,
    fail_on: Severity,
) -> Result<String, serde_json::Error> {
    #[derive(Serialize)]
    struct Json<'a> {
        kind: &'static str,
        #[serde(flatten)]
        report: &'a AuditReport,
        verdict: Severity,
        exit_code: u8,
        #[serde(skip_serializing_if = "std::ops::Not::not")]
        unofficial_registry: bool,
    }

    serde_json::to_string_pretty(&Json {
        kind: "audit",
        report,
        verdict: report.verdict(),
        exit_code: report.exit_code_with(fail_on),
        unofficial_registry: crate::netpolicy::insecure_active(),
    })
}

pub fn render_audit_human(report: &AuditReport, color: bool) -> String {
    render_audit_human_with(report, color, Severity::Warn)
}

/// `render_audit_human` under an explicit `--fail-on` threshold.
pub fn render_audit_human_with(report: &AuditReport, color: bool, fail_on: Severity) -> String {
    render_audit_human_full(report, color, fail_on, false)
}

/// `render_audit_human_with` with every package's detail block shown.
pub fn render_audit_human_full(
    report: &AuditReport,
    color: bool,
    fail_on: Severity,
    verbose: bool,
) -> String {
    render_tree(TreeView {
        verbose,
        list_all: verbose,
        header: format!("{} (every installed package)", report.lockfile),
        empty: if report.errors.is_empty() {
            "lockfile has no packages".to_string()
        } else {
            "no package could be checked".to_string()
        },
        noun: "package audited",
        plural: "packages audited",
        packages: &report.packages,
        errors: &report.errors,
        notes: &report.notes,
        verdict: report.verdict(),
        exit_code: report.exit_code_with(fail_on),
        fail_on,
        color,
    })
}

struct TreeView<'a> {
    verbose: bool,
    /// List every package, including clean ones. `lock` does: the new
    /// packages are the answer. `audit` leaves it to `--verbose`.
    list_all: bool,
    header: String,
    empty: String,
    noun: &'static str,
    plural: &'static str,
    packages: &'a [PackageReport],
    errors: &'a [LockFetchError],
    notes: &'a [String],
    verdict: Severity,
    exit_code: u8,
    fail_on: Severity,
    color: bool,
}

/// One actionable block for a whole tree, worst verdict first. Clean packages
/// are absent, so this never reads as an "out of date" list.
/// `: 2 high, 1 warn` after the package count, or nothing when all are clean.
fn tree_counts(packages: &[&PackageReport]) -> String {
    let parts = severity_parts(
        packages
            .iter()
            .filter(|package| !package.findings.is_empty())
            .map(|package| package.verdict()),
    );
    if parts.is_empty() {
        String::new()
    } else {
        format!(": {parts}")
    }
}

/// The version to move to, or the package to use instead.
fn tree_fix(package: &PackageReport) -> String {
    if !package.findings.is_empty()
        && package
            .findings
            .iter()
            .all(|finding| finding.allowed || finding.is_baselined())
    {
        return "—".to_string();
    }
    for upgrade in &package.upgrades {
        if let Some(replacement) = &upgrade.replace_with {
            return format!("→ {replacement}");
        }
        if let Some(target) = upgrade.target() {
            return target.to_string();
        }
    }
    "—".to_string()
}

fn render_tree_advice(packages: &[PackageReport]) -> Option<String> {
    let mut advised: Vec<&PackageReport> = packages
        .iter()
        .filter(|package| {
            !package.upgrades.is_empty()
                && (package.findings.is_empty()
                    || package
                        .findings
                        .iter()
                        .any(|finding| !finding.allowed && !finding.is_baselined()))
        })
        .collect();
    if advised.is_empty() {
        return None;
    }
    advised.sort_by(|left, right| {
        right
            .verdict()
            .cmp(&left.verdict())
            .then_with(|| left.name.cmp(&right.name))
    });

    let mut out = String::from("\n  what to do\n\n");
    for package in advised {
        for upgrade in &package.upgrades {
            let subject = format!("{} {}", package.name, package.version);
            let action = if let Some(replacement) = &upgrade.replace_with {
                format!("→ {replacement}")
            } else if let Some(fixed) = upgrade.target() {
                let mut line = format!("→ {fixed}");
                if !upgrade.fixes.is_empty() {
                    let shown: Vec<&str> =
                        upgrade.fixes.iter().take(3).map(String::as_str).collect();
                    let extra = upgrade.fixes.len().saturating_sub(shown.len());
                    line.push_str(&format!("   fixes {}", shown.join(", ")));
                    if extra > 0 {
                        line.push_str(&format!(" (+{extra})"));
                    }
                }
                if leading_number(fixed) != leading_number(&package.version) {
                    line.push_str("   (major jump, may break)");
                }
                line
            } else if upgrade.fix_unknown {
                "→ fix unknown".to_string()
            } else if let Some(newest) = &upgrade.newest {
                format!("no fixed version published; newest {newest}")
            } else {
                "no fixed version published".to_string()
            };
            out.push_str(&format!("    {subject:<40} {action}\n"));
            let command = if let Some(replacement) = &upgrade.replace_with {
                replace_command(package.ecosystem, &package.name, replacement)
            } else {
                upgrade
                    .target()
                    .and_then(|target| upgrade_command(package.ecosystem, &package.name, target))
            };
            if let Some(command) = command {
                out.push_str(&format!("      {command}\n"));
            }
        }
    }
    Some(out)
}

fn render_tree(view: TreeView<'_>) -> String {
    let mut out = format!("{}{}\n\n", unofficial_banner(), view.header);

    if view.packages.is_empty() {
        out.push_str(&format!("  {}\n", view.empty));
    } else {
        // A package with no actionable finding needs no row. `--verbose`
        // lists every package, including informational-only ones.
        let visible: Vec<&PackageReport> = view
            .packages
            .iter()
            .filter(|package| {
                view.list_all
                    || package.verdict() > Severity::Info
                    || package
                        .findings
                        .iter()
                        .any(|finding| finding.allowed || finding.is_baselined())
            })
            .collect();
        out.push_str(&format!(
            "  {} {}{}\n\n",
            view.packages.len(),
            if view.packages.len() == 1 {
                view.noun
            } else {
                view.plural
            },
            tree_counts(&visible)
        ));
        let hidden = view.packages.len().saturating_sub(visible.len());
        let name_width = visible
            .iter()
            .map(|package| package.name.len() + package.version.len() + 1)
            .max()
            .unwrap_or(10)
            .clamp(10, 40);
        if !visible.is_empty() {
            out.push_str(&format!(
                "  {:<name_width$}  {:<7}  {:<8}  {}\n",
                "PACKAGE", "VERDICT", "FINDINGS", "FIX"
            ));
        }
        for package in &visible {
            let severity = package.verdict();
            let found = package.findings.len();
            let label = truncate(&format!("{}@{}", package.name, package.version), name_width);
            out.push_str(&format!(
                "  {:<name_width$}  {:<7}  {:<8}  {}\n",
                label,
                paint(severity.label(), verdict_color(severity), view.color),
                if found == 0 {
                    "—".to_string()
                } else {
                    found.to_string()
                },
                tree_fix(package),
            ));
        }
        if hidden > 0 {
            out.push_str(&format!(
                "\n  {hidden} package{} with no actionable findings hidden; --verbose lists every package\n",
                if hidden == 1 { "" } else { "s" }
            ));
        }
        // A clean line must not imply the disabled signals were checked.
        let mut missing: Vec<&str> = view
            .packages
            .iter()
            .flat_map(|package| package.not_checked.iter().copied())
            .collect();
        missing.sort_unstable();
        missing.dedup();
        if !missing.is_empty() {
            out.push_str(&format!("\n  not checked: {}\n", missing.join(", ")));
        }
        for package in view.packages.iter().filter(|package| {
            view.verbose
                || package.verdict() > Severity::Info
                || package
                    .findings
                    .iter()
                    .any(|finding| finding.allowed || finding.is_baselined())
        }) {
            out.push('\n');
            out.push_str(&render_human_with(package, view.color, view.fail_on));
        }
    }

    if !view.notes.is_empty() {
        out.push_str("\n  notes:\n");
        for note in view.notes {
            out.push_str(&format!("    {note}\n"));
        }
    }

    if !view.errors.is_empty() {
        out.push_str(&format!(
            "\n  could not check {} package{}:\n",
            view.errors.len(),
            if view.errors.len() == 1 { "" } else { "s" }
        ));
        for error in view.errors {
            out.push_str(&format!("    {}: {}\n", error.package, error.message));
        }
        out.push_str("  this report is incomplete\n");
    }

    if let Some(block) = render_tree_advice(view.packages) {
        out.push_str(&block);
    }

    let total_findings: usize = view
        .packages
        .iter()
        .map(|package| package.findings.len())
        .sum();
    let detail = format!(
        " · {} {}, {} finding{}",
        view.packages.len(),
        if view.packages.len() == 1 {
            view.noun
        } else {
            view.plural
        },
        total_findings,
        if total_findings == 1 { "" } else { "s" }
    );
    out.push_str(&format!(
        "\n  {}\n",
        verdict_line(
            paint(
                outcome_label(view.verdict, view.exit_code),
                outcome_color(view.verdict, view.exit_code),
                view.color
            ),
            view.exit_code,
            &detail
        )
    ));
    out
}

/// `"2 high, 1 warn"` for a stream of severities; empty when there are none.
fn severity_parts(severities: impl Iterator<Item = Severity>) -> String {
    let mut high = 0usize;
    let mut warn = 0usize;
    let mut info = 0usize;
    for severity in severities {
        match severity {
            Severity::High => high += 1,
            Severity::Warn => warn += 1,
            Severity::Info => info += 1,
        }
    }
    let mut parts = Vec::new();
    if high > 0 {
        parts.push(format!("{high} high"));
    }
    if warn > 0 {
        parts.push(format!("{warn} warn"));
    }
    if info > 0 {
        parts.push(format!("{info} info"));
    }
    parts.join(", ")
}

/// One line under the verdict: what was found, by severity.
fn summary_counts(report: &PackageReport) -> String {
    if report.findings.is_empty() {
        return " · no findings".to_string();
    }
    format!(
        " · {} finding{}: {}",
        report.findings.len(),
        if report.findings.len() == 1 { "" } else { "s" },
        severity_parts(report.findings.iter().map(|finding| finding.severity))
    )
}

/// The one verdict line every human renderer ends with: the label, the exit
/// code, and whatever detail the renderer can count.
pub fn verdict_line(label: impl std::fmt::Display, exit_code: u8, detail: &str) -> String {
    format!("{label} (exit {exit_code}){detail}")
}

fn rule() -> String {
    const WIDTH: usize = 68;
    format!("{}\n", "─".repeat(WIDTH))
}

fn push_field(out: &mut String, label: &str, value: &str) {
    out.push_str(&format!("  {label:<12} {value}\n"));
}

fn paint(text: &str, color: fn(&str) -> String, enabled: bool) -> String {
    if enabled {
        color(text)
    } else {
        text.to_string()
    }
}

fn verdict_color(severity: Severity) -> fn(&str) -> String {
    match severity {
        Severity::High => |text: &str| text.red().bold().to_string(),
        Severity::Warn => |text: &str| text.yellow().bold().to_string(),
        Severity::Info => |text: &str| text.cyan().to_string(),
    }
}

/// The verdict word for a report. Exit 3 means "could not check", so an
/// otherwise-empty report must say INCOMPLETE rather than INFO: the label is
/// what a reader sees first, and it cannot contradict the exit code.
pub fn outcome_label(severity: Severity, exit_code: u8) -> &'static str {
    if exit_code == crate::model::TOOL_ERROR_EXIT_CODE {
        "INCOMPLETE"
    } else {
        severity.label()
    }
}

fn outcome_color(severity: Severity, exit_code: u8) -> fn(&str) -> String {
    if exit_code == crate::model::TOOL_ERROR_EXIT_CODE {
        verdict_color(Severity::Warn)
    } else {
        verdict_color(severity)
    }
}

fn truncate(value: &str, limit: usize) -> String {
    let single_line = value.replace(['\n', '\r'], " ");
    if single_line.chars().count() <= limit {
        return single_line;
    }
    let mut truncated: String = single_line.chars().take(limit.saturating_sub(1)).collect();
    truncated.push('…');
    truncated
}

/// Break a URL at a fixed width: unlike prose it has no spaces to wrap on.
fn wrap_hard(text: &str, width: usize) -> Vec<String> {
    let width = width.max(1);
    let mut lines = Vec::new();
    let mut current = String::new();
    for ch in text.chars() {
        if current.chars().count() >= width {
            lines.push(std::mem::take(&mut current));
        }
        current.push(ch);
    }
    if !current.is_empty() {
        lines.push(current);
    }
    lines
}

/// Print a reference URL with an indented continuation so long entries do
/// not stretch the report past the terminal edge.
fn push_link(out: &mut String, reference: &str) {
    for (index, chunk) in wrap_hard(reference, 76).into_iter().enumerate() {
        if index == 0 {
            out.push_str(&format!("        -> {chunk}\n"));
        } else {
            out.push_str(&format!("           {chunk}\n"));
        }
    }
}

fn wrap(text: &str, width: usize) -> Vec<String> {
    let mut lines = Vec::new();
    let mut current = String::new();
    for word in text.split_whitespace() {
        if !current.is_empty() && current.chars().count() + 1 + word.chars().count() > width {
            lines.push(current);
            current = String::new();
        }
        if !current.is_empty() {
            current.push(' ');
        }
        current.push_str(word);
    }
    if !current.is_empty() {
        lines.push(current);
    }
    lines
}

fn thousands(value: u64) -> String {
    let digits = value.to_string();
    let mut out = String::new();
    for (index, ch) in digits.chars().enumerate() {
        if index > 0 && (digits.len() - index).is_multiple_of(3) {
            out.push(',');
        }
        out.push(ch);
    }
    out
}

pub fn render_mcp_config_json(
    report: &crate::mcp_config::McpConfigReport,
) -> Result<String, serde_json::Error> {
    #[derive(Serialize)]
    struct Json<'a> {
        files: &'a [String],
        servers: usize,
        #[serde(serialize_with = "serialize_findings")]
        findings: &'a [crate::model::Finding],
        not_checked: &'a [String],
        verdict: Severity,
        exit_code: u8,
    }

    serde_json::to_string_pretty(&Json {
        files: &report.files,
        servers: report.servers,
        findings: &report.findings,
        not_checked: &report.not_checked,
        verdict: report.verdict(),
        exit_code: report.exit_code(),
    })
}

pub fn render_mcp_config_human(report: &crate::mcp_config::McpConfigReport, color: bool) -> String {
    let mut out = format!(
        "mcp config scan: {} file{}, {} server{}\n\n",
        report.files.len(),
        if report.files.len() == 1 { "" } else { "s" },
        report.servers,
        if report.servers == 1 { "" } else { "s" }
    );
    if report.files.is_empty() {
        out.push_str("  no .mcp.json, claude_desktop_config.json, .cursor/mcp.json, or .vscode/mcp.json was found\n\n");
    }
    if report.findings.is_empty() {
        if !report.files.is_empty() {
            out.push_str("  no findings: no MCP config rule matched\n\n");
        }
    } else {
        out.push_str(&format!(
            "  {} finding{}\n\n",
            report.findings.len(),
            if report.findings.len() == 1 { "" } else { "s" }
        ));
        for finding in &report.findings {
            out.push_str(&format!(
                "  {}  {}\n",
                paint(
                    &format!("[{}]", finding.severity.label()),
                    verdict_color(finding.severity),
                    color
                ),
                finding.title
            ));
            for line in wrap(&finding.detail, 92) {
                out.push_str(&format!("        {line}\n"));
            }
            let field = |label: &str| {
                finding
                    .evidence
                    .iter()
                    .find(|evidence| evidence.label == label)
                    .map(|evidence| evidence.value.as_str())
                    .unwrap_or_default()
            };
            out.push_str(&format!(
                "        {}  {} ({})\n",
                field("config"),
                field("server"),
                field("field")
            ));
            if let Some(reference) = finding
                .evidence
                .iter()
                .find_map(|evidence| evidence.url.as_deref())
            {
                push_link(&mut out, reference);
            }
            out.push('\n');
        }
    }
    if !report.not_checked.is_empty() {
        out.push_str(&format!("  scope: {}\n\n", report.not_checked.join("; ")));
    }
    let verdict = report.verdict();
    out.push_str(&format!(
        "  {}\n",
        verdict_line(
            paint(verdict.label(), verdict_color(verdict), color),
            report.exit_code(),
            ""
        )
    ));
    out
}

pub fn render_workflows_json(
    report: &crate::workflows::WorkflowReport,
) -> Result<String, serde_json::Error> {
    #[derive(Serialize)]
    struct Json<'a> {
        files: &'a [String],
        #[serde(serialize_with = "serialize_findings")]
        findings: &'a [crate::model::Finding],
        not_checked: &'a [String],
        verdict: Severity,
        exit_code: u8,
    }

    serde_json::to_string_pretty(&Json {
        files: &report.files,
        findings: &report.findings,
        not_checked: &report.not_checked,
        verdict: report.verdict(),
        exit_code: report.exit_code(),
    })
}

pub fn render_workflows_human(report: &crate::workflows::WorkflowReport, color: bool) -> String {
    let mut out = format!(
        "workflow scan: {} file{}\n\n",
        report.files.len(),
        if report.files.len() == 1 { "" } else { "s" }
    );
    if report.files.is_empty() {
        out.push_str("  no .yml or .yaml files were found\n\n");
    }
    if report.findings.is_empty() {
        if !report.files.is_empty() {
            out.push_str("  no findings: no workflow rule matched\n\n");
        }
    } else {
        out.push_str(&format!(
            "  {} finding{}\n\n",
            report.findings.len(),
            if report.findings.len() == 1 { "" } else { "s" }
        ));
        for finding in &report.findings {
            out.push_str(&format!(
                "  {}  {}\n",
                paint(
                    &format!("[{}]", finding.severity.label()),
                    verdict_color(finding.severity),
                    color
                ),
                finding.title
            ));
            for line in wrap(&finding.detail, 92) {
                out.push_str(&format!("        {line}\n"));
            }
            let workflow = finding
                .evidence
                .iter()
                .find(|evidence| evidence.label == "workflow")
                .map(|evidence| evidence.value.as_str())
                .unwrap_or_default();
            let line = finding
                .evidence
                .iter()
                .find_map(|evidence| evidence.label.strip_prefix("line "))
                .unwrap_or_default();
            if !workflow.is_empty() {
                out.push_str(&format!("        {workflow}:{line}\n"));
            }
            if let Some(reference) = finding
                .evidence
                .iter()
                .find_map(|evidence| evidence.url.as_deref())
            {
                push_link(&mut out, reference);
            }
            out.push('\n');
        }
    }
    if !report.not_checked.is_empty() {
        out.push_str(&format!("  scope: {}\n\n", report.not_checked.join("; ")));
    }
    let verdict = report.verdict();
    out.push_str(&format!(
        "  {}\n",
        verdict_line(
            paint(verdict.label(), verdict_color(verdict), color),
            report.exit_code(),
            ""
        )
    ));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Ecosystem, Evidence, Finding, InstallScript};

    fn report(findings: Vec<Finding>) -> PackageReport {
        PackageReport {
            ecosystem: Ecosystem::Npm,
            name: "evil-pkg".to_string(),
            version: "1.0.0".to_string(),
            first_published_at: Some(1_704_067_200),
            published_at: Some(1_767_225_600),
            weekly_downloads: Some(1234),
            maintainers: vec!["alice".to_string(), "bob".to_string()],
            publisher: Some("mallory".to_string()),
            install_scripts: vec![InstallScript {
                name: "postinstall".to_string(),
                command: "node setup.js".to_string(),
            }],
            repository: Some("https://github.com/alice/evil-pkg".to_string()),
            deprecated: None,
            provenance: crate::model::Provenance::Unavailable,
            attestation_subject_matches: None,
            attestation: None,
            advisories: Vec::new(),
            hidden_advisories: 0,
            not_checked: Vec::new(),
            registry_url: "https://registry.npmjs.org/evil-pkg".to_string(),
            review_url: None,
            upgrades: Vec::new(),
            dependency_paths: Vec::new(),
            aliases: Vec::new(),
            findings,
            scorecard: None,
            license: None,

            notes: Vec::new(),
            offline: false,
        }
    }

    fn finding(severity: Severity) -> Finding {
        Finding {
            id: "install-scripts",
            severity,
            title: "runs code during npm install".to_string(),
            detail: "install-time scripts are legitimate for native builds, but they are also how malicious packages run code".to_string(),
            allowed: false,
            baselined: false,
            evidence: vec![Evidence {
                label: "postinstall".to_string(),
                value: "node setup.js".to_string(),
                url: Some("https://registry.npmjs.org/evil-pkg".to_string()),
            }],
        }
    }

    #[test]
    fn human_report_includes_verdict_findings_and_links() {
        let text = render_human(&report(vec![finding(Severity::High)]), false);
        assert!(text.contains("evil-pkg@1.0.0 · npm"));
        assert!(text.contains("HIGH (exit 2)"));
        assert!(text.contains("[HIGH]  runs code during npm install"));
        assert!(text.contains("postinstall: node setup.js"));
        assert!(text.contains("-> https://registry.npmjs.org/evil-pkg"));
        assert!(text.contains("1,234/week"));
        assert!(text.contains("https://www.npmjs.com/package/evil-pkg/v/1.0.0"));
    }

    #[test]
    fn human_report_shows_a_transitive_path_but_not_a_direct_one() {
        let mut direct = report(Vec::new());
        direct.dependency_paths = vec![vec!["evil-pkg@1.0.0".to_string()]];
        assert!(!render_human(&direct, false).contains("via"));

        let mut transitive = report(Vec::new());
        transitive.dependency_paths =
            vec![vec!["app@1.0.0".to_string(), "evil-pkg@1.0.0".to_string()]];
        let text = render_human(&transitive, false);
        assert!(
            text.contains("app@1.0.0 > evil-pkg@1.0.0"),
            "the shortest transitive path is shown: {text}"
        );
    }

    fn report_with_upgrades(upgrades: Vec<crate::model::Upgrade>, version: &str) -> PackageReport {
        let mut report = report(Vec::new());
        report.version = version.to_string();
        report.upgrades = upgrades;
        report
    }

    fn upgrade(fixed: &[&str], newest: Option<&str>) -> crate::model::Upgrade {
        crate::model::Upgrade {
            fixed: fixed.iter().map(|value| value.to_string()).collect(),
            fix_unknown: false,
            newest: newest.map(str::to_string),
            fixes: vec!["GHSA-a".to_string()],
            replace_with: None,
            recommended: None,
        }
    }

    #[test]
    fn human_report_lines_fit_80_columns() {
        let mut report = report_with_upgrades(vec![upgrade(&["2.0.1"], None)], "1.0.0");
        report.name = "crossenv".to_string();
        report.version = "0.0.2-security".to_string();
        report.findings = vec![finding(Severity::High)];
        let out = render_human(&report, false);
        let long: Vec<&str> = out
            .lines()
            .filter(|line| line.chars().count() > 80)
            .collect();
        assert!(long.is_empty(), "lines over 80 columns: {long:#?}\n{out}");
    }

    /// Two advisories fixed in the same release are one action, not two
    /// copies of the same command.
    #[test]
    fn the_fix_advice_prints_once_per_target() {
        let report = report_with_upgrades(
            vec![upgrade(&["1.0.5"], None), upgrade(&["1.0.5"], None)],
            "1.0.0",
        );
        let out = render_human(&report, false);
        assert_eq!(out.matches("what to do").count(), 1, "{out}");
        assert_eq!(out.matches("fixed in 1.0.5").count(), 1, "{out}");
        assert_eq!(
            out.matches("npm install evil-pkg@1.0.5").count(),
            1,
            "{out}"
        );
    }

    #[test]
    fn advice_shows_the_fixed_version_and_newest_hint() {
        let report =
            report_with_upgrades(vec![upgrade(&["2.0.1", "1.2.3"], Some("3.0.0"))], "2.1.0");
        let out = render_human(&report, false);
        assert!(out.contains("fixed in 2.0.1"), "{out}");
        assert!(out.contains("also 1.2.3"), "{out}");
        assert!(out.contains("newest 3.0.0"), "{out}");
        assert!(out.contains("major jump, may break"), "{out}");
    }

    #[test]
    fn unknown_fix_is_not_worded_as_no_fix() {
        let mut item = upgrade(&[], None);
        item.fix_unknown = true;
        item.fixes = vec!["GHSA-x".to_string()];
        let report = report_with_upgrades(vec![item], "1.0.0");
        let out = render_human(&report, false);
        assert!(out.contains("fix unknown"), "{out}");
        assert!(!out.contains("no fixed version published"), "{out}");
    }

    #[test]
    fn a_mixed_unknown_advisory_is_printed_as_unknown() {
        let mut item = upgrade(&["2.0.1"], None);
        item.fix_unknown = true;
        item.fixes = vec!["GHSA-fixed".to_string()];
        let report = report_with_upgrades(vec![item], "2.0.0");
        let out = render_human(&report, false);
        assert!(out.contains("fixed in 2.0.1"), "{out}");
        assert!(out.contains("fix unknown"), "{out}");
        assert!(!out.contains("GHSA-unknown"), "{out}");
    }

    #[test]
    fn a_replacement_hides_version_advice() {
        let mut item = upgrade(&["2.0.1"], Some("3.0.0"));
        item.replace_with = Some("cross-env".to_string());
        let report = report_with_upgrades(vec![item], "1.0.0");
        let out = render_human(&report, false);
        assert!(out.contains("use cross-env instead"), "{out}");
        assert!(!out.contains("fixed in"), "{out}");
    }

    #[test]
    fn an_allowed_finding_has_no_advice_block() {
        let mut allowed = finding(Severity::Info);
        allowed.allowed = true;
        let mut report = report_with_upgrades(
            vec![{
                let mut item = upgrade(&[], None);
                item.replace_with = Some("ndarray".to_string());
                item
            }],
            "0.1.4",
        );
        report.findings = vec![allowed];
        let out = render_human(&report, false);
        assert!(!out.contains("  what to do"), "{out}");
        assert!(!out.contains("use ndarray instead"), "{out}");
    }

    #[test]
    fn a_go_fix_command_carries_the_v_prefix() {
        let mut report = report_with_upgrades(vec![upgrade(&["1.9.1"], None)], "1.9.0");
        report.ecosystem = crate::model::Ecosystem::Go;
        let out = render_human(&report, false);
        assert!(out.contains("go get evil-pkg@v1.9.1"), "{out}");
        assert!(!out.contains("@1.9.1\n"), "{out}");
    }

    #[test]
    fn clean_rows_do_not_count_as_info_in_the_tree_header() {
        let mut audit = audit_report();
        let mut high = report(vec![finding(Severity::High)]);
        high.name = "risky".to_string();
        let mut clean = report(vec![]);
        clean.name = "clean".to_string();
        audit.packages = vec![clean, high];
        let text = render_audit_human(&audit, false);
        assert!(text.contains("1 high"), "{text}");
        assert!(!text.contains("1 info"), "{text}");
    }

    #[test]
    fn a_clean_report_has_no_advice_block() {
        let report = report_with_upgrades(Vec::new(), "1.0.0");
        let out = render_human(&report, false);
        assert!(!out.contains("  what to do"), "{out}");
    }

    #[test]
    fn long_fixed_lists_are_capped() {
        let report = report_with_upgrades(
            vec![upgrade(&["2.0.1", "2.0.2", "2.0.3", "2.0.4"], None)],
            "2.0.0",
        );
        let out = render_human(&report, false);
        assert!(
            out.contains("fixed in 2.0.1 (also 2.0.2, 2.0.3, 2.0.4)"),
            "{out}"
        );
    }

    #[test]
    fn a_baselined_finding_keeps_its_block_and_its_label() {
        // Downgraded to INFO, but it must still print with evidence: hiding a
        // known finding would make the baseline a silent allowlist.
        let mut known = finding(Severity::Info);
        known.baselined = true;
        known.detail = format!("{}: this version is yanked", crate::baseline::DETAIL_PREFIX);
        let package = report(vec![known]);
        let tree = render_audit_human_with(
            &AuditReport {
                lockfile: "Cargo.lock".to_string(),
                packages: vec![package],
                errors: vec![],
                notes: vec![],
            },
            false,
            Severity::Warn,
        );
        assert!(tree.contains("[BASELINED]"), "{tree}");
        assert!(tree.contains(crate::baseline::DETAIL_PREFIX), "{tree}");
    }

    #[test]
    fn review_link_follows_the_ecosystem() {
        let mut pypi = report(vec![]);
        pypi.ecosystem = Ecosystem::Pypi;
        pypi.name = "flask".to_string();
        pypi.version = "3.1.0".to_string();
        assert!(render_human(&pypi, false).contains("https://pypi.org/project/flask/3.1.0/"));

        let mut crates = report(vec![]);
        crates.ecosystem = Ecosystem::CratesIo;
        crates.name = "serde".to_string();
        assert!(render_human(&crates, false).contains("https://crates.io/crates/serde/1.0.0"));

        let mut go = report(vec![]);
        go.ecosystem = Ecosystem::Go;
        go.name = "github.com/gin-gonic/gin".to_string();
        assert!(
            render_human(&go, false).contains("https://pkg.go.dev/github.com/gin-gonic/gin@1.0.0")
        );
    }

    #[test]
    fn human_report_says_so_when_clean() {
        let text = render_human(&report(vec![]), false);
        assert!(text.contains("INFO (exit 0)"));
        assert!(text.contains("no findings"));
    }

    #[test]
    fn color_is_opt_in_only() {
        let plain = render_human(&report(vec![finding(Severity::High)]), false);
        assert!(!plain.contains('\u{1b}'));
        let painted = render_human(&report(vec![finding(Severity::High)]), true);
        assert!(painted.contains('\u{1b}'));
    }

    #[test]
    fn long_detail_is_wrapped_and_never_infinite() {
        let mut finding = finding(Severity::Warn);
        finding.detail = "word ".repeat(200);
        let text = render_human(&report(vec![finding]), false);
        for line in text.lines().filter(|line| line.contains("word word")) {
            assert!(line.chars().count() <= 140);
        }
    }

    #[test]
    fn multiline_evidence_is_collapsed() {
        let mut finding = finding(Severity::Warn);
        finding.evidence[0].value = "line one\nline two".to_string();
        let text = render_human(&report(vec![finding]), false);
        assert!(text.contains("postinstall: line one line two"));
    }

    #[test]
    fn long_package_labels_are_truncated_in_the_tree_table() {
        let mut audit = audit_report();
        let mut long = report(vec![finding(Severity::High)]);
        long.name = "a".repeat(60);
        audit.packages = vec![long];
        let text = render_audit_human(&audit, false);
        let expected = format!("{}…", "a".repeat(39));
        assert!(text.contains(&expected), "{text}");
        let row = text
            .lines()
            .find(|line| line.contains(&expected))
            .unwrap_or_default();
        assert!(row.chars().count() < 120, "{row}");
    }

    #[test]
    fn long_reference_urls_are_wrapped() {
        let mut finding = finding(Severity::Warn);
        let url = format!("https://example.com/{}", "a".repeat(160));
        finding.evidence[0].url = Some(url);
        let text = render_human(&report(vec![finding]), false);
        let link_lines: Vec<&str> = text
            .lines()
            .filter(|line| line.contains("example.com") || line.starts_with("           aaa"))
            .collect();
        assert!(link_lines.len() > 1, "{text}");
        for line in link_lines {
            assert!(line.chars().count() <= 88, "{line}");
        }
    }

    #[test]
    fn json_findings_carry_confidence_next_to_severity() {
        let json = render_json(&report(vec![finding(Severity::High)])).unwrap();
        let value: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(value["findings"][0]["severity"], "high");
        assert_eq!(value["findings"][0]["confidence"], "high");
        assert_eq!(value["findings"][0]["id"], "install-scripts");
    }

    #[test]
    fn clean_package_json_omits_empty_optional_blocks() {
        let json = render_json(&report(Vec::new())).unwrap();
        let value: serde_json::Value = serde_json::from_str(&json).unwrap();
        let object = value.as_object().unwrap();
        for key in ["upgrades", "review_url"] {
            assert!(!object.contains_key(key), "{key} should be omitted");
        }
        for key in [
            "ecosystem",
            "name",
            "version",
            "findings",
            "registry_url",
            "verdict",
            "exit_code",
        ] {
            assert!(object.contains_key(key), "{key} missing");
        }
    }

    #[test]
    fn json_has_verdict_and_exit_code_at_the_top_level() {
        let json = render_json(&report(vec![finding(Severity::Warn)])).unwrap();
        let value: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(value["name"], "evil-pkg");
        assert_eq!(value["verdict"], "warn");
        assert_eq!(value["exit_code"], 1);
        assert_eq!(value["findings"][0]["severity"], "warn");
        assert!(value["findings"][0]["evidence"][0]["url"].is_string());
    }

    #[test]
    fn visible_text_keeps_literal_backslashes_distinct_from_escapes() {
        assert_ne!(visible_text("bad\nname"), visible_text("bad\\nname"));
        assert_eq!(visible_text("bad\nname"), "bad\\nname");
        assert_eq!(visible_text("bad\\nname"), "bad\\\\nname");
        assert_ne!(visible_text("café"), visible_text("cafe"));
        assert_eq!(visible_text("café"), "caf\\u{e9}");
        let path = format!("dir/{}/lockfile-with-a-unique-suffix.json", "x".repeat(80));
        let shown = truncate_middle(&path, 32);
        assert!(
            shown.starts_with("dir/") && shown.contains("suffix.json"),
            "{shown}"
        );
    }

    #[test]
    fn human_report_lists_signals_that_were_not_checked() {
        let mut report = report(vec![]);
        report.not_checked = vec!["maintainers", "downloads"];
        let text = render_human(&report, false);
        assert!(text.contains("not checked"));
        assert!(text.contains("maintainers, downloads"));
    }

    #[test]
    fn json_carries_not_checked_only_when_something_is_missing() {
        let clean: serde_json::Value =
            serde_json::from_str(&render_json(&report(vec![])).unwrap()).unwrap();
        assert!(clean.get("not_checked").is_none());

        let mut partial = report(vec![]);
        partial.not_checked = vec!["maintainers"];
        let value: serde_json::Value =
            serde_json::from_str(&render_json(&partial).unwrap()).unwrap();
        assert_eq!(value["not_checked"][0], "maintainers");
    }

    #[test]
    fn json_is_stable_for_clean_packages() {
        let json = render_json(&report(vec![])).unwrap();
        let value: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(value["verdict"], "info");
        assert_eq!(value["exit_code"], 0);
        assert_eq!(value["findings"], serde_json::json!([]));
    }

    #[test]
    fn thousands_separator() {
        assert_eq!(thousands(0), "0");
        assert_eq!(thousands(999), "999");
        assert_eq!(thousands(1000), "1,000");
        assert_eq!(thousands(1234567), "1,234,567");
    }

    fn lock_report() -> LockReport {
        LockReport {
            lockfile: "package-lock.json".to_string(),
            base: "main".to_string(),
            new_packages: Vec::new(),
            errors: Vec::new(),
            notes: Vec::new(),
        }
    }

    fn audit_report() -> AuditReport {
        AuditReport {
            lockfile: "package-lock.json".to_string(),
            packages: Vec::new(),
            errors: Vec::new(),
            notes: Vec::new(),
        }
    }

    #[test]
    fn audit_report_lists_every_package() {
        let mut audit = audit_report();
        let mut risky = report(vec![finding(Severity::High)]);
        risky.name = "evil-pkg".to_string();
        let clean = report(vec![]);
        audit.packages = vec![clean, risky];

        let text = render_audit_human(&audit, false);
        assert!(text.contains("every installed package"));
        assert!(text.contains("2 packages audited"));
        assert!(text.contains("evil-pkg@1.0.0"));
        assert!(text.contains("HIGH (exit 2)"));
    }

    #[test]
    fn a_clean_tree_still_says_what_it_did_not_check() {
        let mut audit = audit_report();
        let mut clean = report(vec![]);
        clean.not_checked = vec!["maintainers", "downloads"];
        audit.packages = vec![clean];

        let text = render_audit_human(&audit, false);
        assert!(
            text.contains("not checked: downloads, maintainers"),
            "{text}"
        );
    }

    #[test]
    fn audit_report_prints_notes_without_failing() {
        let mut audit = audit_report();
        audit.notes = vec!["1 JSR package(s) not audited".to_string()];
        let text = render_audit_human(&audit, false);
        assert!(text.contains("notes:"));
        assert!(text.contains("1 JSR package"));
        assert!(text.contains("INFO (exit 0)"));
    }

    #[test]
    fn audit_report_handles_an_empty_lockfile() {
        let text = render_audit_human(&audit_report(), false);
        assert!(text.contains("lockfile has no packages"));
        assert!(text.contains("INFO (exit 0)"));
    }

    #[test]
    fn an_empty_tree_with_errors_does_not_claim_there_were_no_packages() {
        let mut audit = audit_report();
        audit.errors = vec![crate::model::LockFetchError {
            package: "pkg@1.0.0".to_string(),
            message: "boom".to_string(),
        }];
        let text = render_audit_human(&audit, false);
        assert!(text.contains("no package could be checked"), "{text}");
        assert!(!text.contains("lockfile has no packages"), "{text}");
    }

    #[test]
    fn audit_report_with_unchecked_packages_is_incomplete() {
        let mut audit = audit_report();
        audit.errors = vec![LockFetchError {
            package: "ghost@1.0.0".to_string(),
            message: "package 'ghost' was not found on npm".to_string(),
        }];
        let value: serde_json::Value =
            serde_json::from_str(&render_audit_json(&audit).unwrap()).unwrap();
        assert_eq!(value["errors"][0]["package"], "ghost@1.0.0");
        assert_eq!(value["exit_code"], 3);
        let text = render_audit_human(&audit, false);
        assert!(text.contains("incomplete"));
        assert!(
            text.contains("INCOMPLETE (exit 3)"),
            "an exit-3 report must not wear an INFO label: {text}"
        );
        assert!(!text.contains("INFO (exit 3)"), "{text}");
    }

    #[test]
    fn the_tree_block_lists_worst_first_and_skips_clean_packages() {
        let mut lock = lock_report();
        let mut high = report(vec![finding(Severity::High)]);
        high.name = "log4j-core".to_string();
        high.version = "2.14.1".to_string();
        high.upgrades = vec![upgrade(&["2.17.1"], None)];
        let mut warn = report(vec![finding(Severity::Warn)]);
        warn.name = "crossenv".to_string();
        warn.version = "0.0.2-security".to_string();
        warn.upgrades = vec![crate::model::Upgrade {
            fixed: Vec::new(),
            fix_unknown: false,
            newest: None,
            fixes: Vec::new(),
            replace_with: Some("cross-env".to_string()),
            recommended: None,
        }];
        let clean = report(vec![]);
        lock.new_packages = vec![clean, warn, high];

        let text = render_lock_human(&lock, false);
        // The tree block is last; per-package blocks now use the same title.
        let block = text.rfind("what to do").expect("missing block");
        let high_at = text[block..].find("log4j-core").expect("high line");
        let warn_at = text[block..].find("crossenv").expect("warn line");
        assert!(high_at < warn_at, "{text}");
        assert!(text[block..].contains("2.17.1"), "{text}");
        assert!(text[block..].contains("cross-env"), "{text}");
        assert!(!text[block..].contains("evil-pkg"), "{text}");
    }

    #[test]
    fn a_tree_without_advice_has_no_block() {
        let mut lock = lock_report();
        lock.new_packages = vec![report(Vec::new())];
        let text = render_lock_human(&lock, false);
        assert!(!text.contains("what to do"), "{text}");
    }

    #[test]
    fn lock_report_with_no_changes_is_clean() {
        let text = render_lock_human(&lock_report(), false);
        assert!(text.contains("no new packages"));
        assert!(text.contains("INFO (exit 0)"));
    }

    #[test]
    fn lock_report_lists_new_packages_and_details_for_warnings() {
        let mut lock = lock_report();
        let mut risky = report(vec![finding(Severity::High)]);
        risky.name = "evil-pkg".to_string();
        let clean = report(vec![]);
        lock.new_packages = vec![clean, risky];

        let text = render_lock_human(&lock, false);
        assert!(text.contains("2 new packages"));
        assert!(text.contains("evil-pkg@1.0.0"));
        assert!(text.contains("[HIGH]  runs code during npm install"));
        assert!(text.contains("HIGH (exit 2)"));
    }

    #[test]
    fn a_lock_report_with_unchecked_packages_is_incomplete() {
        let mut lock = lock_report();
        lock.errors = vec![crate::model::LockFetchError {
            package: "ghost@1.0.0".to_string(),
            message: "package 'ghost' was not found on npm".to_string(),
        }];
        let text = render_lock_human(&lock, false);
        assert!(text.contains("could not check 1 package"));
        assert!(text.contains("ghost@1.0.0"));
        assert!(text.contains("incomplete"));
        assert!(text.contains("INCOMPLETE (exit 3)"), "{text}");
    }

    #[test]
    fn lock_json_carries_verdict_and_errors() {
        let mut lock = lock_report();
        lock.new_packages = vec![self::report(vec![finding(Severity::Warn)])];
        lock.errors = vec![crate::model::LockFetchError {
            package: "ghost@1.0.0".to_string(),
            message: "not found".to_string(),
        }];
        let value: serde_json::Value =
            serde_json::from_str(&render_lock_json(&lock).unwrap()).unwrap();
        assert_eq!(value["base"], "main");
        assert_eq!(value["new_packages"][0]["name"], "evil-pkg");
        assert_eq!(value["errors"][0]["package"], "ghost@1.0.0");
        assert_eq!(value["verdict"], "warn");
        assert_eq!(value["exit_code"], 3);
    }
}

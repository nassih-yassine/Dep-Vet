//! Reporting for `dep-vet guard`: a command, the intents parsed from it, and
//! the audits of the packages it would install.

use crate::intent::{Intent, ParseOutcome};
use crate::model::{PackageReport, Severity};

#[derive(Debug)]
pub struct GuardReport {
    pub command: String,
    pub parse: ParseOutcome,
    pub packages: Vec<PackageReport>,
    pub errors: Vec<String>,
    /// False for `guard` without `--check`: the command was parsed, but no
    /// package was vetted, so the report must not print a verdict.
    pub checked: bool,
}

impl GuardReport {
    pub fn verdict(&self) -> Severity {
        self.packages
            .iter()
            .flat_map(|package| package.findings.iter())
            .map(|finding| finding.severity)
            .max()
            .unwrap_or(Severity::Info)
    }

    /// Any parsed install with no vetted package is "could not check".
    pub fn exit_code(&self) -> u8 {
        if self.packages.is_empty() {
            if self.parse.intents.is_empty() && self.parse.notes.is_empty() {
                0
            } else {
                3
            }
        } else if !self.errors.is_empty()
            || !self.parse.notes.is_empty()
            || self.packages.iter().any(|package| {
                package
                    .not_checked
                    .contains(&"advisories (source unavailable)")
                    || package.offline_incomplete()
            })
        {
            // Known HIGH still blocks even when another check is incomplete.
            if self
                .packages
                .iter()
                .any(|package| package.verdict() >= Severity::High)
            {
                Severity::High.exit_code()
            } else {
                3
            }
        } else {
            self.verdict().exit_code()
        }
    }

    pub fn to_json(&self) -> String {
        let value = serde_json::json!({
            "command": first_chars(&self.command, 2_000),
            "intents": self.parse.intents.iter().map(intent_json).collect::<Vec<_>>(),
            "packages": self
                .packages
                .iter()
                .map(package_json)
                .collect::<Vec<_>>(),
            "errors": self.errors,
            "notes": self.parse.notes,
            "verdict": self.verdict().label().to_ascii_lowercase(),
            "exit_code": self.exit_code(),
            "unofficial_registry": crate::netpolicy::insecure_active(),
        });
        value.to_string()
    }

    pub fn to_human(&self) -> String {
        let mut out = format!("guard: {}", self.command);
        if self.parse.intents.is_empty() && self.parse.notes.is_empty() {
            out.push_str("\n\n  nothing to install\n");
            return out;
        }
        out.push('\n');
        for intent in &self.parse.intents {
            for spec in &intent.specs {
                out.push_str(&format!(
                    "  {}/{}@{}\n",
                    ecosystem_label(intent),
                    spec.name,
                    spec.version.as_deref().unwrap_or("latest")
                ));
            }
            if intent.specs.is_empty() {
                out.push_str(&format!(
                    "  {} install: not checked{}\n",
                    ecosystem_label(intent),
                    intent
                        .lockfile
                        .as_deref()
                        .map(|path| format!(" (lockfile {path})"))
                        .unwrap_or_default()
                ));
            }
        }
        for note in &self.parse.notes {
            out.push_str(&format!("  note: {note}\n"));
        }
        for error in &self.errors {
            out.push_str(&format!("  error: {error}\n"));
        }
        if !self.checked && self.packages.is_empty() {
            out.push_str("\n  parse only: nothing was vetted; add --check\n");
            return out;
        }
        out.push('\n');
        for package in &self.packages {
            let verdict = package
                .findings
                .iter()
                .map(|finding| finding.severity)
                .max()
                .unwrap_or(Severity::Info);
            out.push_str(&format!(
                "  {} {}@{}: {}\n",
                ecosystem_label_for(&package.ecosystem),
                package.name,
                package.version,
                verdict.label().to_ascii_lowercase()
            ));
            for finding in &package.findings {
                out.push_str(&format!(
                    "    [{}] {} ({})\n",
                    finding.severity.label(),
                    finding.title,
                    finding.id
                ));
            }
            for advisory in &package.advisories {
                out.push_str(&format!(
                    "    [{}] advisory {}\n",
                    advisory.severity.label(),
                    advisory.id
                ));
            }
            if !package.not_checked.is_empty() {
                out.push_str(&format!(
                    "    not checked: {}\n",
                    package.not_checked.join(", ")
                ));
            }
        }
        let findings: usize = self
            .packages
            .iter()
            .map(|package| package.findings.len())
            .sum();
        out.push_str(&format!(
            "\n  {}\n",
            crate::report::verdict_line(
                crate::report::outcome_label(self.verdict(), self.exit_code()),
                self.exit_code(),
                &format!(
                    " · {} package{}, {} finding{}",
                    self.packages.len(),
                    if self.packages.len() == 1 { "" } else { "s" },
                    findings,
                    if findings == 1 { "" } else { "s" }
                )
            )
        ));
        if self.exit_code() == 3 {
            out.push_str(
                "  not checked: direct packages only; transitive dependencies and unparsed installs were not vetted\n",
            );
        }
        out
    }
}

fn first_chars(text: &str, limit: usize) -> String {
    let mut out: String = text.chars().take(limit).collect();
    if out.len() < text.len() {
        out.push('…');
    }
    out
}

fn ecosystem_label(intent: &Intent) -> &'static str {
    ecosystem_label_for(&intent.ecosystem)
}

fn ecosystem_label_for(ecosystem: &crate::model::Ecosystem) -> &'static str {
    use crate::model::Ecosystem;
    match ecosystem {
        Ecosystem::Npm => "npm",
        Ecosystem::Pypi => "pypi",
        Ecosystem::CratesIo => "crates",
        Ecosystem::Go => "go",
        Ecosystem::Jsr => "jsr",
        Ecosystem::RubyGems => "rubygems",
        Ecosystem::NuGet => "nuget",
        Ecosystem::Maven => "maven",
        Ecosystem::Composer => "composer",
        Ecosystem::Pub => "pub",
    }
}

fn intent_json(intent: &Intent) -> serde_json::Value {
    serde_json::json!({
        "ecosystem": ecosystem_label(intent),
        "kind": match intent.kind {
            crate::intent::IntentKind::Install => "install",
            crate::intent::IntentKind::Ephemeral => "ephemeral",
            crate::intent::IntentKind::Lockfile => "lockfile",
        },
        "specs": intent.specs.iter().map(|spec| serde_json::json!({
            "name": spec.name,
            "version": spec.version,
        })).collect::<Vec<_>>(),
        "lockfile": intent.lockfile,
    })
}

fn package_json(package: &PackageReport) -> serde_json::Value {
    let findings: Vec<serde_json::Value> = package
        .findings
        .iter()
        .map(|finding| {
            serde_json::json!({
                "id": finding.id,
                "severity": finding.severity.label().to_ascii_lowercase(),
                "confidence": finding.confidence(),
                "title": finding.title,
                "evidence": finding.evidence.iter().map(|evidence| serde_json::json!({
                    "label": evidence.label,
                    "value": evidence.value,
                    "url": evidence.url,
                })).collect::<Vec<_>>(),
                "replace_with": finding
                    .id
                    .eq("typosquat")
                    .then(|| package.upgrades.iter().find_map(|upgrade| upgrade.replace_with.clone()))
                    .flatten(),
                "fixed": package
                    .upgrades
                    .iter()
                    .find_map(|upgrade| upgrade.fixed.first().cloned()),
            })
        })
        .collect();
    let advisories: Vec<serde_json::Value> = package
        .advisories
        .iter()
        .map(|advisory| {
            serde_json::json!({
                "id": advisory.id,
                "severity": advisory.severity.label().to_ascii_lowercase(),
                "summary": advisory.summary,
                "url": format!("https://osv.dev/vulnerability/{}", advisory.id),
            })
        })
        .collect();
    let verdict = package
        .findings
        .iter()
        .map(|finding| finding.severity)
        .chain(package.advisories.iter().map(|advisory| advisory.severity))
        .max()
        .unwrap_or(Severity::Info);
    let exit_code = if package.offline_incomplete() {
        if package.verdict() >= Severity::High {
            Severity::High.exit_code()
        } else {
            crate::model::TOOL_ERROR_EXIT_CODE
        }
    } else {
        verdict.exit_code()
    };
    serde_json::json!({
        "ecosystem": ecosystem_label_for(&package.ecosystem),
        "name": package.name,
        "version": package.version,
        "verdict": verdict.label().to_ascii_lowercase(),
        "exit_code": exit_code,
        "findings": findings,
        "advisories": advisories,
        "not_checked": package.not_checked,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Ecosystem, PackageReport, Provenance};

    fn clean(name: &str) -> PackageReport {
        PackageReport {
            ecosystem: Ecosystem::Npm,
            name: name.to_string(),
            version: "1.0.0".to_string(),
            first_published_at: None,
            published_at: None,
            weekly_downloads: None,
            maintainers: Vec::new(),
            publisher: None,
            install_scripts: Vec::new(),
            repository: None,
            deprecated: None,
            provenance: Provenance::Unavailable,
            attestation_subject_matches: None,
            attestation: None,
            advisories: Vec::new(),
            hidden_advisories: 0,
            not_checked: Vec::new(),
            registry_url: String::new(),
            review_url: None,
            upgrades: Vec::new(),
            dependency_paths: Vec::new(),
            aliases: Vec::new(),
            findings: Vec::new(),
            scorecard: None,
            license: None,

            notes: Vec::new(),
            offline: false,
        }
    }

    #[test]
    fn a_known_high_still_blocks_when_offline_evidence_is_incomplete() {
        let mut package = clean("risky");
        package.offline = true;
        package.not_checked.push("advisories (source unavailable)");
        let report = GuardReport {
            command: "npm i risky".to_string(),
            parse: ParseOutcome::default(),
            packages: vec![package],
            errors: Vec::new(),
            checked: true,
        };
        assert_eq!(report.exit_code(), 3);

        let mut package = clean("risky");
        package.offline = true;
        package.findings.push(crate::model::Finding {
            id: "advisory",
            severity: Severity::High,
            title: "known high".to_string(),
            detail: String::new(),
            allowed: false,
            baselined: false,
            evidence: Vec::new(),
        });
        package.not_checked.push("advisories (source unavailable)");
        let report = GuardReport {
            command: "npm i risky".to_string(),
            parse: ParseOutcome::default(),
            packages: vec![package],
            errors: Vec::new(),
            checked: true,
        };
        assert_eq!(report.exit_code(), 2);
    }

    #[test]
    fn an_unparsed_install_is_not_a_clean_run_even_with_a_clean_package() {
        let report = GuardReport {
            command: "npm i clean-pkg && brew install eviltool".to_string(),
            parse: ParseOutcome {
                intents: Vec::new(),
                notes: vec![
                    "install-like command was not parsed: brew install eviltool".to_string(),
                ],
            },
            packages: vec![clean("clean-pkg")],
            errors: Vec::new(),
            checked: true,
        };
        assert_eq!(report.exit_code(), 3);
    }

    #[test]
    fn an_incomplete_guard_report_is_not_labelled_info() {
        let report = GuardReport {
            command: "npm i guard-ok guard-missing".to_string(),
            parse: crate::intent::parse("npm i guard-ok guard-missing"),
            packages: vec![clean("guard-ok")],
            errors: vec!["guard-missing was not found".to_string()],
            checked: true,
        };
        let text = report.to_human();
        assert!(text.contains("INCOMPLETE (exit 3)"), "{text}");
        assert!(!text.contains("INFO (exit 3)"), "{text}");
    }

    #[test]
    fn a_parse_only_guard_report_has_no_verdict() {
        let report = GuardReport {
            command: "npm install express".to_string(),
            parse: crate::intent::parse("npm install express"),
            packages: Vec::new(),
            errors: Vec::new(),
            checked: false,
        };
        let text = report.to_human();
        assert!(
            text.contains("parse only: nothing was vetted; add --check"),
            "{text}"
        );
        assert!(!text.contains("(exit"), "{text}");
    }
}

//! `--baseline`: accept today's findings so tomorrow's regression stands out.
//!
//! A baselined finding stays in the report — visible, with its evidence — and
//! is downgraded to INFO with a `known from baseline:` prefix, exactly like an
//! allowlisted finding. The match is strict: package, version, rule id and an
//! evidence digest must all agree. A new version or changed evidence URL is a
//! *new* finding, which is the point of pinning a baseline.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::model::{Finding, PackageReport, Severity};

/// A baseline is a list of findings, not a policy file. Refuse anything that
/// could not plausibly be one.
pub const MAX_BASELINE_BYTES: u64 = 8 * 1024 * 1024;
const FORMAT_VERSION: u32 = 1;
/// Detail prefix a baselined finding carries, so the renderer can label it.
pub const DETAIL_PREFIX: &str = "known from baseline";

#[derive(Debug, thiserror::Error)]
pub enum BaselineError {
    #[error("could not read {path}: {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("{path} is larger than {limit} bytes; refusing to parse it")]
    TooLarge { path: String, limit: u64 },
    #[error("{path} is not valid baseline JSON: {message}")]
    Malformed { path: String, message: String },
    #[error("{path} uses baseline format v{found}; this build reads v{expected}")]
    UnsupportedVersion {
        path: String,
        found: u32,
        expected: u32,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Baseline {
    pub version: u32,
    pub created: i64,
    #[serde(default)]
    pub entries: Vec<Entry>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct Entry {
    pub package: String,
    pub version: String,
    pub rule: String,
    /// Digest of the finding's evidence: a moved advisory is new information.
    pub digest: String,
    /// Severity when the baseline was written. A later escalation (Warn to
    /// High) must resurface, not stay accepted. Absent in older files.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity: Option<Severity>,
}

impl Baseline {
    /// Snapshot every finding currently in the reports.
    pub fn from_reports(reports: &[PackageReport], now: i64) -> Self {
        let mut entries = Vec::new();
        for report in reports {
            for finding in &report.findings {
                // An allowed finding is already explained by .depvet.toml;
                // baking it into the baseline would keep it silent on a
                // machine that cannot see that file.
                if finding.allowed {
                    continue;
                }
                entries.push(Entry {
                    package: report.name.clone(),
                    version: report.version.clone(),
                    rule: finding.id.to_string(),
                    digest: digest(finding),
                    severity: Some(finding.severity),
                });
            }
        }
        entries.sort();
        entries.dedup();
        Self {
            version: FORMAT_VERSION,
            created: now,
            entries,
        }
    }

    pub fn load(path: &Path) -> Result<Self, BaselineError> {
        let metadata = std::fs::metadata(path).map_err(|source| BaselineError::Io {
            path: path.display().to_string(),
            source,
        })?;
        if metadata.len() > MAX_BASELINE_BYTES {
            return Err(BaselineError::TooLarge {
                path: path.display().to_string(),
                limit: MAX_BASELINE_BYTES,
            });
        }
        let body = std::fs::read_to_string(path).map_err(|source| BaselineError::Io {
            path: path.display().to_string(),
            source,
        })?;
        Self::parse(path, &body)
    }

    pub fn parse(path: &Path, body: &str) -> Result<Self, BaselineError> {
        let baseline: Self =
            serde_json::from_str(body).map_err(|error| BaselineError::Malformed {
                path: path.display().to_string(),
                message: error.to_string(),
            })?;
        if baseline.version != FORMAT_VERSION {
            return Err(BaselineError::UnsupportedVersion {
                path: path.display().to_string(),
                found: baseline.version,
                expected: FORMAT_VERSION,
            });
        }
        Ok(baseline)
    }

    /// Pretty-printed so a baseline diffs readably in review.
    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).unwrap_or_else(|_| "{}".to_string())
    }

    pub fn matches(&self, report: &PackageReport, finding: &Finding) -> bool {
        self.matches_key(&report.name, &report.version, finding)
    }

    fn matches_key(&self, package: &str, version: &str, finding: &Finding) -> bool {
        self.entry_for(package, version, finding).is_some()
    }

    fn entry_for<'a>(
        &'a self,
        package: &str,
        version: &str,
        finding: &Finding,
    ) -> Option<&'a Entry> {
        let digest = digest(finding);
        let entry = self.entries.iter().find(|entry| {
            entry.package == package
                && entry.version == version
                && entry.rule == finding.id
                && entry.digest == digest
        })?;
        // A finding that got worse since the baseline was written is new
        // information, not a known one.
        // Files written before `severity` existed cannot prove the finding is
        // unchanged; treating them as INFO lets an escalation resurface.
        let known = entry.severity.unwrap_or(Severity::Info);
        if finding.severity > known {
            return None;
        }
        Some(entry)
    }

    /// Downgrade known findings to INFO and return how many changed.
    pub fn apply(&self, report: &mut PackageReport) -> usize {
        let package = report.name.clone();
        let version = report.version.clone();
        let mut known = 0;
        for finding in &mut report.findings {
            if !self.matches_key(&package, &version, finding) || finding.severity == Severity::Info
            {
                continue;
            }
            finding.severity = Severity::Info;
            finding.baselined = true;
            finding.detail = format!("{DETAIL_PREFIX}: {}", finding.detail);
            known += 1;
        }
        if known > 0 {
            report
                .findings
                .sort_by_key(|finding| std::cmp::Reverse(finding.severity));
        }
        known
    }
}

/// Stable across runs and machines: no timestamps, evidence sorted.
fn digest(finding: &Finding) -> String {
    let mut hasher = Sha256::new();
    hasher.update(finding.id.as_bytes());
    let mut evidence: Vec<String> = finding
        .evidence
        .iter()
        .map(|item| {
            format!(
                "{}\u{0}{}\u{0}{}",
                item.label,
                item.value,
                item.url.as_deref().unwrap_or("")
            )
        })
        .collect();
    evidence.sort();
    evidence.dedup();
    for item in evidence {
        hasher.update(item.as_bytes());
        hasher.update([0u8]);
    }
    hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Resolve a baseline path relative to the lockfile, so a repo can ship one.
pub fn resolve(lockfile: &Path, baseline: &Path) -> PathBuf {
    if baseline.is_absolute() {
        return baseline.to_path_buf();
    }
    lockfile
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .map(|parent| parent.join(baseline))
        .unwrap_or_else(|| baseline.to_path_buf())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Ecosystem, Evidence, Provenance};

    fn finding(rule: &'static str, url: &str) -> Finding {
        Finding {
            id: rule,
            severity: Severity::High,
            title: "title".to_string(),
            detail: "detail".to_string(),
            allowed: false,
            baselined: false,
            evidence: vec![Evidence {
                label: "advisory".to_string(),
                value: "RUSTSEC-1".to_string(),
                url: Some(url.to_string()),
            }],
        }
    }

    fn report(version: &str, finding: Finding) -> PackageReport {
        PackageReport {
            ecosystem: Ecosystem::CratesIo,
            name: "serde_json".to_string(),
            version: version.to_string(),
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
            findings: vec![finding],
            scorecard: None,
            license: None,

            notes: Vec::new(),
            offline: false,
        }
    }

    #[test]
    fn a_snapshot_round_trips_and_suppresses_the_same_finding() {
        let mut subject = report("1.0.154", finding("advisory", "https://osv.dev/1"));
        let baseline = Baseline::from_reports(&[subject.clone()], 1_700_000_000);
        let loaded = Baseline::parse(Path::new("b.json"), &baseline.to_json()).unwrap();
        assert_eq!(loaded, baseline);
        assert_eq!(loaded.apply(&mut subject), 1);
        assert_eq!(subject.findings[0].severity, Severity::Info);
        assert!(subject.findings[0].detail.starts_with(DETAIL_PREFIX));
    }

    #[test]
    fn a_baselined_finding_passes_even_at_fail_on_info() {
        let mut subject = report("1.0.154", finding("advisory", "https://osv.dev/1"));
        let baseline = Baseline::from_reports(&[subject.clone()], 0);
        assert_eq!(baseline.apply(&mut subject), 1);
        assert_eq!(subject.exit_code_with(Severity::Info), 0, "{subject:#?}");
        assert_eq!(
            subject.verdict(),
            Severity::Info,
            "verdict and exit_code must agree"
        );
    }

    #[test]
    fn a_severity_escalation_is_not_accepted_by_the_baseline() {
        let mut known = finding("advisory", "https://osv.dev/1");
        known.severity = Severity::Warn;
        let baseline = Baseline::from_reports(&[report("1.0.154", known)], 0);
        let mut escalated = report("1.0.154", finding("advisory", "https://osv.dev/1"));
        escalated.findings[0].severity = Severity::High;
        assert_eq!(baseline.apply(&mut escalated), 0);
        assert_eq!(escalated.findings[0].severity, Severity::High);
    }

    #[test]
    fn an_allowed_finding_is_not_written_into_the_baseline() {
        let mut allowed = finding("advisory", "https://osv.dev/1");
        allowed.allowed = true;
        let baseline = Baseline::from_reports(&[report("1.0.154", allowed)], 0);
        assert!(baseline.entries.is_empty());
    }

    #[test]
    fn a_legacy_entry_without_severity_does_not_accept_an_escalation() {
        let mut subject = report("1.0.154", finding("advisory", "https://osv.dev/1"));
        let mut baseline = Baseline::from_reports(&[subject.clone()], 0);
        for entry in &mut baseline.entries {
            entry.severity = None;
        }
        assert_eq!(baseline.apply(&mut subject), 0);
        assert_eq!(subject.findings[0].severity, Severity::High);
    }

    #[test]
    fn a_changed_version_is_a_new_finding() {
        let mut subject = report("1.0.157", finding("advisory", "https://osv.dev/1"));
        let baseline = Baseline::from_reports(
            &[report("1.0.154", finding("advisory", "https://osv.dev/1"))],
            0,
        );
        assert_eq!(baseline.apply(&mut subject), 0);
        assert_eq!(subject.findings[0].severity, Severity::High);
    }

    #[test]
    fn changed_evidence_is_a_new_finding() {
        let mut subject = report("1.0.154", finding("advisory", "https://osv.dev/2"));
        let baseline = Baseline::from_reports(
            &[report("1.0.154", finding("advisory", "https://osv.dev/1"))],
            0,
        );
        assert_eq!(baseline.apply(&mut subject), 0);
    }

    #[test]
    fn an_unknown_format_version_is_refused() {
        let error =
            Baseline::parse(Path::new("b.json"), r#"{"version":99,"created":0}"#).unwrap_err();
        assert!(matches!(error, BaselineError::UnsupportedVersion { .. }));
    }

    #[test]
    fn malformed_json_is_a_clear_error() {
        let error = Baseline::parse(Path::new("b.json"), "not json").unwrap_err();
        assert!(matches!(error, BaselineError::Malformed { .. }));
    }

    #[test]
    fn a_path_resolves_next_to_the_lockfile() {
        assert_eq!(
            resolve(
                Path::new("repo/package-lock.json"),
                Path::new(".depvet-baseline.json")
            ),
            PathBuf::from("repo/.depvet-baseline.json")
        );
        assert_eq!(
            resolve(
                Path::new("repo/package-lock.json"),
                Path::new("/tmp/b.json")
            ),
            PathBuf::from("/tmp/b.json")
        );
    }
}

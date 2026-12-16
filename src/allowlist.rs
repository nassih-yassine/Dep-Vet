//! `.depvet.toml`: reviewer-approved exceptions, each with a reason.
//!
//! An allowed finding stays in the report as INFO with the reason attached;
//! it never disappears. A config that cannot be read or understood is a tool
//! error, not an empty allowlist.

use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::model::{Evidence, Finding, PackageReport, Severity};

const CONFIG_NAME: &str = ".depvet.toml";

/// A `.depvet.toml` is small by nature; a huge one is a mistake or an attack,
/// never a legitimate config. Refuse it before parsing.
pub const MAX_CONFIG_BYTES: u64 = 1024 * 1024;

/// Every finding id dep-vet can emit. Keep in step with `signals.rs`.
pub const KNOWN_FINDINGS: &[&str] = &[
    "advisory",
    "advisories-truncated",
    "advisory-coverage-missing",
    "advisory-coverage-partial",
    "known-exploited",
    "known-malicious",
    "threat-data-unavailable",
    "low-scorecard",
    "policy-min-age",
    "policy-min-release-age",
    "policy-min-downloads",
    "policy-provenance",
    "policy-advisory-severity",
    "policy-license",
    "policy-license-denied",
    "install-scripts",
    "build-from-source",
    "typosquat",
    "fresh-package",
    "fresh-version",
    "publisher-not-maintainer",
    "maintainer-check-unavailable",
    "deprecated",
    "unmaintained",
    "bad-semver",
    "remote-dependency",
    "floating-dependency",
    "shrinkwrap",
    "manifest-confusion",
    "no-repository",
    "release-after-dormancy",
    "install-scripts-changed",
    "dependency-added",
    "dependency-confusion",
    "dependency-confusion-unchecked",
    "publisher-changed",
    "release-burst",
    "repository-changed",
    "provenance-dropped",
    "attestation-subject-mismatch",
    "attestation-source-mismatch",
    "archive-partially-scanned",
    "advisories-stale",
    "allow-entry-expired",
];

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Allowlist {
    #[serde(default)]
    allow: Vec<AllowEntry>,
    #[serde(default)]
    inspect: InspectConfig,
    #[serde(default)]
    provenance: ProvenancePolicyConfig,
    #[serde(default)]
    trusted_publishers: TrustedPublishersConfig,
    #[serde(default)]
    policy: Policy,
    /// Private-registry routing. Credentials are only read from the per-user
    /// file, so an `auth` here is a configuration error, not a silent ignore.
    #[serde(default)]
    registries: Vec<crate::registries::RegistryEntry>,
    /// Explicit `--config` or a file under `~/.config/dep-vet/`. A config that
    /// arrived with the checkout may allow scoped findings, but may not
    /// silence a rule or route a registry.
    #[serde(skip)]
    trusted: bool,
}

/// Thresholds for the install policy. Every field is off by default, so adding
/// `[policy]` with one key never changes another rule.
#[derive(Debug, Default, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    /// The package must have been first published at least this long ago.
    pub min_age_days: Option<u64>,
    /// The audited version must have been published at least this long ago.
    /// Security fixes are exempt: an upgrade target is never gated by it.
    pub min_release_age_days: Option<u64>,
    /// A known weekly download figure must be at least this many.
    pub min_weekly_downloads: Option<u64>,
    /// Require a provenance attestation where the ecosystem supports one.
    pub require_provenance: Option<bool>,
    /// Highest advisory severity the policy tolerates.
    pub max_advisory_severity: Option<Severity>,
    /// If non-empty, the package license must be on this list.
    #[serde(default)]
    pub allowed_licenses: Vec<String>,
    /// A license on this list is a HIGH finding.
    #[serde(default)]
    pub denied_licenses: Vec<String>,
    /// Severity for threshold violations. `denied_licenses` is always HIGH.
    pub severity: Option<Severity>,
}

impl Policy {
    pub fn violation_severity(&self) -> Severity {
        self.severity.unwrap_or(Severity::Warn)
    }
}

/// Opt-in provenance requirements. Both default to false, so adding this
/// section never changes a verdict by itself.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProvenancePolicyConfig {
    #[serde(default)]
    pub require_attestation: bool,
    #[serde(default)]
    pub require_verified_source: bool,
}

/// GitHub identities allowed to publish. Empty lists mean no publisher gate.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustedPublishersConfig {
    #[serde(default)]
    pub github_organizations: Vec<String>,
    #[serde(default)]
    pub repositories: Vec<String>,
    #[serde(default)]
    pub workflows: Vec<String>,
}

/// Upper bounds for archive configuration. A `.depvet.toml` arrives with the
/// checkout, so these caps are an attacker's ceiling as much as a user's: a
/// pull request that raises them to gigabytes could make `inspect` allocate
/// until the machine swaps. They stay generous for real packages but far below
/// the previous 1-2 GiB range.
pub const MAX_DOWNLOAD_MB: u64 = 256;
pub const MAX_TOTAL_MB: u64 = 512;
pub const MAX_FILE_MB: u64 = 128;
pub const MAX_DECOMPRESSED_MB: u64 = 256;
pub const MAX_ENTRIES: usize = 200_000;

/// Archive-inspection settings from the same `.depvet.toml`.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InspectConfig {
    #[serde(default)]
    pub max_download_mb: Option<u64>,
    #[serde(default)]
    pub max_total_mb: Option<u64>,
    #[serde(default)]
    pub max_entries: Option<usize>,
    #[serde(default)]
    pub max_file_mb: Option<u64>,
    #[serde(default)]
    pub max_decompressed_mb: Option<u64>,
    #[serde(default)]
    pub disabled_rules: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AllowEntry {
    package: String,
    #[serde(default)]
    finding: Option<String>,
    reason: String,
    /// `YYYY-MM-DD`. The entry matches through the end of that UTC day.
    #[serde(default)]
    expires: Option<String>,
    /// Only this exact audited version may be allowed.
    #[serde(default)]
    version: Option<String>,
    /// `expires` as the exclusive end of that day, parsed once at load.
    #[serde(skip)]
    expires_at: Option<i64>,
}

impl AllowEntry {
    /// An entry without an expiry is permanent; one with an expiry is live
    /// until the end of the named UTC day.
    fn is_live(&self, now: i64) -> bool {
        self.expires_at.is_none_or(|expires_at| now < expires_at)
    }
}

impl InspectConfig {
    /// Documented defaults, with the config file able to tighten or loosen
    /// each cap. Zero is rejected at parse time.
    pub fn limits(&self) -> crate::archive::Limits {
        let defaults = crate::archive::Limits::default();
        let mb = |value: Option<u64>, fallback: u64| {
            value
                .map(|mb| mb.saturating_mul(1024 * 1024))
                .unwrap_or(fallback)
        };
        crate::archive::Limits {
            max_compressed: mb(self.max_download_mb, defaults.max_compressed),
            max_total: mb(self.max_total_mb, defaults.max_total),
            max_entries: self.max_entries.unwrap_or(defaults.max_entries),
            max_file: mb(self.max_file_mb, defaults.max_file),
            max_decompressed: mb(self.max_decompressed_mb, defaults.max_decompressed),
            max_path: defaults.max_path,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum AllowError {
    #[error("could not read {path}: {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("{path} is larger than {limit} bytes; refusing to parse it")]
    TooLarge { path: String, limit: u64 },
    #[error("{path} is not valid TOML: {message}")]
    Toml { path: String, message: String },
    #[error("{path}: allow entry for '{package}' must have a reason")]
    MissingReason { path: String, package: String },
    #[error(
        "{path}: allow entry for '{package}' must name a finding; an unscoped allow silences every rule"
    )]
    UnscopedAllow { path: String, package: String },
    #[error("{path}: '{finding}' is not a finding dep-vet emits")]
    UnknownFinding { path: String, finding: String },
    #[error(
        "{path}: allow entry for '{package}' has an invalid expiry '{value}' (expected YYYY-MM-DD)"
    )]
    InvalidExpiry {
        path: String,
        package: String,
        value: String,
    },
    #[error("{path}: allow entry for '{package}' has an invalid version '{value}'")]
    InvalidAllowVersion {
        path: String,
        package: String,
        value: String,
    },
    #[error("{path}: '{rule}' is not an inspection rule")]
    UnknownRule { path: String, rule: String },
    #[error("{path}: {field} must be greater than zero")]
    ZeroLimit { path: String, field: String },
    #[error("{path}: {field} must be at most {max} (got {value})")]
    LimitTooLarge {
        path: String,
        field: String,
        value: u64,
        max: u64,
    },
    #[error("{path}: {field} contains an empty entry")]
    EmptyPolicyValue { path: String, field: String },
    #[error("{path}: '{license}' is both allowed and denied")]
    PolicyLicenseConflict { path: String, license: String },
    #[error("{path}: {message}")]
    Registry { path: String, message: String },
}

impl Allowlist {
    /// Private-registry routing declared by this file, in priority order. A
    /// file that arrived with the checkout cannot route until it is passed
    /// with `--config` or lives under `~/.config/dep-vet/`.
    pub fn registries(&self) -> &[crate::registries::RegistryEntry] {
        if self.trusted { &self.registries } else { &[] }
    }

    /// Archive limits. A project file may not shrink them: a checkout could
    /// otherwise make `inspect` skip most of a package.
    pub fn inspect_limits(&self) -> crate::archive::Limits {
        if self.trusted {
            self.inspect.limits()
        } else {
            crate::archive::Limits::default()
        }
    }

    /// Rules disabled by `[inspect]`, under the same trust rule as routing.
    pub fn disabled_rules(&self) -> &[String] {
        if self.trusted {
            &self.inspect.disabled_rules
        } else {
            &[]
        }
    }

    /// Explicit path wins; otherwise the nearest `.depvet.toml` walking up.
    /// A hook may ask to ignore the checkout's file entirely.
    pub fn load(explicit: Option<&Path>) -> Result<Self, AllowError> {
        let trusted_explicit = explicit.is_some();
        let ignore_project = std::env::var_os("DEPVET_IGNORE_PROJECT_CONFIG").is_some();
        let path = match explicit {
            Some(path) => path.to_path_buf(),
            None if ignore_project => match user_config_path() {
                Some(path) => path,
                None => return Ok(Self::default()),
            },
            None => match nearest(Path::new(".")) {
                Some(path) => path,
                None => return Ok(Self::default()),
            },
        };
        let metadata = std::fs::metadata(&path).map_err(|source| AllowError::Io {
            path: path.display().to_string(),
            source,
        })?;
        if metadata.len() > MAX_CONFIG_BYTES {
            return Err(AllowError::TooLarge {
                path: path.display().to_string(),
                limit: MAX_CONFIG_BYTES,
            });
        }
        let body = std::fs::read_to_string(&path).map_err(|source| AllowError::Io {
            path: path.display().to_string(),
            source,
        })?;
        let mut list = Self::parse(&path, &body)?;
        list.trusted = trusted_explicit || is_user_level(&path);
        if !list.trusted && (!list.registries.is_empty() || !list.inspect.disabled_rules.is_empty())
        {
            eprintln!(
                "dep-vet: ignoring registry routes and disabled rules in project config {}; pass --config to use them",
                path.display()
            );
        }
        Ok(list)
    }

    pub fn parse(path: &Path, body: &str) -> Result<Self, AllowError> {
        let mut list: Allowlist = toml::from_str(body).map_err(|error| AllowError::Toml {
            path: path.display().to_string(),
            message: error.to_string(),
        })?;

        let allow_insecure =
            std::env::var("DEPVET_ALLOW_INSECURE_BASES").is_ok_and(|value| value == "1");
        crate::registries::validate(&list.registries, allow_insecure, false).map_err(|error| {
            AllowError::Registry {
                path: path.display().to_string(),
                message: error.to_string(),
            }
        })?;

        for entry in &mut list.allow {
            if entry.reason.trim().is_empty() {
                return Err(AllowError::MissingReason {
                    path: path.display().to_string(),
                    package: entry.package.clone(),
                });
            }
            let Some(finding) = &entry.finding else {
                return Err(AllowError::UnscopedAllow {
                    path: path.display().to_string(),
                    package: entry.package.clone(),
                });
            };
            if !KNOWN_FINDINGS.contains(&finding.as_str()) {
                return Err(AllowError::UnknownFinding {
                    path: path.display().to_string(),
                    finding: finding.clone(),
                });
            }
            if let Some(expires) = &entry.expires {
                // Reuse the date parser so 2027-02-30 is rejected, not wrapped.
                entry.expires_at = Some(
                    crate::date::parse_timestamp(&format!("{expires}T00:00:00Z"))
                        .map(|start| start + crate::date::SECONDS_PER_DAY)
                        .ok_or_else(|| AllowError::InvalidExpiry {
                            path: path.display().to_string(),
                            package: entry.package.clone(),
                            value: expires.clone(),
                        })?,
                );
            }
            if let Some(version) = &entry.version
                && (version.trim().is_empty() || version.chars().any(char::is_whitespace))
            {
                return Err(AllowError::InvalidAllowVersion {
                    path: path.display().to_string(),
                    package: entry.package.clone(),
                    value: version.clone(),
                });
            }
        }
        for rule in &list.inspect.disabled_rules {
            if !crate::rules::is_known_rule(rule) {
                return Err(AllowError::UnknownRule {
                    path: path.display().to_string(),
                    rule: rule.clone(),
                });
            }
        }
        for (field, value, maximum) in [
            (
                "max_download_mb",
                list.inspect.max_download_mb,
                MAX_DOWNLOAD_MB,
            ),
            ("max_total_mb", list.inspect.max_total_mb, MAX_TOTAL_MB),
            ("max_file_mb", list.inspect.max_file_mb, MAX_FILE_MB),
            (
                "max_decompressed_mb",
                list.inspect.max_decompressed_mb,
                MAX_DECOMPRESSED_MB,
            ),
        ] {
            if let Some(value) = value {
                if value == 0 {
                    return Err(AllowError::ZeroLimit {
                        path: path.display().to_string(),
                        field: field.to_string(),
                    });
                }
                if value > maximum {
                    return Err(AllowError::LimitTooLarge {
                        path: path.display().to_string(),
                        field: field.to_string(),
                        value,
                        max: maximum,
                    });
                }
            }
        }
        if let Some(entries) = list.inspect.max_entries {
            if entries == 0 {
                return Err(AllowError::ZeroLimit {
                    path: path.display().to_string(),
                    field: "max_entries".to_string(),
                });
            }
            if entries > MAX_ENTRIES {
                return Err(AllowError::LimitTooLarge {
                    path: path.display().to_string(),
                    field: "max_entries".to_string(),
                    value: entries as u64,
                    max: MAX_ENTRIES as u64,
                });
            }
        }
        for (field, values) in [
            (
                "trusted_publishers.github_organizations",
                &list.trusted_publishers.github_organizations,
            ),
            (
                "trusted_publishers.repositories",
                &list.trusted_publishers.repositories,
            ),
            (
                "trusted_publishers.workflows",
                &list.trusted_publishers.workflows,
            ),
            ("policy.allowed_licenses", &list.policy.allowed_licenses),
            ("policy.denied_licenses", &list.policy.denied_licenses),
        ] {
            if values.iter().any(|value| value.trim().is_empty()) {
                return Err(AllowError::EmptyPolicyValue {
                    path: path.display().to_string(),
                    field: field.to_string(),
                });
            }
        }
        for (field, value) in [
            ("policy.min_age_days", list.policy.min_age_days),
            (
                "policy.min_release_age_days",
                list.policy.min_release_age_days,
            ),
            (
                "policy.min_weekly_downloads",
                list.policy.min_weekly_downloads,
            ),
        ] {
            if value == Some(0) {
                return Err(AllowError::ZeroLimit {
                    path: path.display().to_string(),
                    field: field.to_string(),
                });
            }
        }
        for allowed in &list.policy.allowed_licenses {
            if crate::license::any_listed(&list.policy.denied_licenses, allowed) {
                return Err(AllowError::PolicyLicenseConflict {
                    path: path.display().to_string(),
                    license: allowed.clone(),
                });
            }
        }
        list.trusted = true;
        Ok(list)
    }

    pub fn inspect(&self) -> &InspectConfig {
        &self.inspect
    }

    pub fn policy(&self) -> &Policy {
        &self.policy
    }
    /// Combine the two opt-in sections into the policy `inspect` evaluates.
    pub fn trust_policy(&self) -> crate::provenance::TrustPolicy {
        crate::provenance::TrustPolicy {
            require_attestation: self.provenance.require_attestation,
            require_verified_source: self.provenance.require_verified_source,
            github_organizations: self.trusted_publishers.github_organizations.clone(),
            repositories: self.trusted_publishers.repositories.clone(),
            workflows: self.trusted_publishers.workflows.clone(),
        }
    }

    /// Downgrades matching findings to INFO, keeps their evidence, and records
    /// why they were allowed. Uses the system clock; [`Allowlist::apply_at`]
    /// takes the time so expiry is testable.
    pub fn apply(&self, report: &mut PackageReport) {
        self.apply_at(report, unix_now());
    }

    /// Same as [`apply`](Self::apply), with `now` injected: an entry whose
    /// `expires` has passed, or whose `version` does not match the audited one,
    /// simply stops matching, so the original finding resurfaces. An expired
    /// entry that would otherwise have matched is disclosed as an INFO finding.
    pub fn apply_at(&self, report: &mut PackageReport, now: i64) {
        let mut expired: Vec<(String, String)> = Vec::new();
        for finding in &mut report.findings {
            let finding_id = finding.id;
            let applies = |entry: &&AllowEntry| {
                entry.package.eq_ignore_ascii_case(&report.name)
                    && entry.finding.as_deref().is_none_or(|id| id == finding_id)
                    && entry
                        .version
                        .as_deref()
                        .is_none_or(|version| version == report.version)
            };
            match self
                .allow
                .iter()
                .find(|entry| applies(entry) && entry.is_live(now))
            {
                Some(entry) => {
                    if finding.allowed {
                        continue;
                    }
                    finding.allowed = true;
                    finding.severity = Severity::Info;
                    finding.detail = format!(
                        "allowed by {CONFIG_NAME}: {}. {}",
                        entry.reason.trim().trim_end_matches('.'),
                        finding.detail
                    );
                }
                None => {
                    for entry in self
                        .allow
                        .iter()
                        .filter(|entry| applies(entry) && !entry.is_live(now))
                    {
                        let key = (
                            finding_id.to_string(),
                            entry.expires.clone().unwrap_or_default(),
                        );
                        if !expired.contains(&key) {
                            expired.push(key);
                        }
                    }
                }
            }
        }
        for (finding_id, expires) in expired {
            report.findings.push(Finding {
                id: "allow-entry-expired",
                severity: Severity::Info,
                title: "an allow entry expired".to_string(),
                detail: format!(
                    "the {CONFIG_NAME} entry for '{finding_id}' expired on {expires}; it no longer applies and its finding is reported again"
                ),
                allowed: false,
                baselined: false,
                evidence: vec![Evidence {
                    label: "package".to_string(),
                    value: report.name.clone(),
                    url: Some(report.ecosystem.package_url(&report.name, &report.version)),
                }],
            });
        }
        // Severity changed for some findings; keep the worst-first order.
        report
            .findings
            .sort_by_key(|finding| std::cmp::Reverse(finding.severity));
    }
}

/// Seconds since the epoch. A clock before 1970 reads as 0; expiry only needs
/// a wall clock, never monotonicity.
fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs() as i64)
        .unwrap_or(0)
}

fn nearest(start: &Path) -> Option<PathBuf> {
    let start = start.canonicalize().ok()?;
    start
        .ancestors()
        .map(|directory| directory.join(CONFIG_NAME))
        .find(|candidate| candidate.is_file())
}

/// `~/.config/dep-vet/`, where a file belongs to the user rather than to a
/// checkout they may not have written.
fn user_config_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(|home| PathBuf::from(home).join(".config").join("dep-vet"))
}

/// The per-user allowlist, when it exists.
fn user_config_path() -> Option<PathBuf> {
    let path = user_config_dir()?.join(CONFIG_NAME);
    path.is_file().then_some(path)
}

fn is_user_level(path: &Path) -> bool {
    let Some(directory) = user_config_dir() else {
        return false;
    };
    let path = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
    let directory = directory.canonicalize().unwrap_or(directory);
    path.starts_with(directory)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Evidence, Finding, Severity};

    #[test]
    fn an_oversized_config_is_refused_before_parsing() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join(".depvet.toml");
        let file = std::fs::File::create(&path).unwrap();
        file.set_len(MAX_CONFIG_BYTES + 1).unwrap();
        let error = Allowlist::load(Some(&path)).unwrap_err();
        assert!(
            matches!(error, AllowError::TooLarge { .. }),
            "expected TooLarge, got {error:?}"
        );
    }

    fn finding(id: &'static str, severity: Severity) -> Finding {
        Finding {
            id,
            severity,
            title: "title".to_string(),
            detail: "detail".to_string(),
            allowed: false,
            baselined: false,
            evidence: vec![Evidence {
                label: "e".to_string(),
                value: "v".to_string(),
                url: None,
            }],
        }
    }

    fn report(name: &str, findings: Vec<Finding>) -> PackageReport {
        PackageReport {
            ecosystem: crate::model::Ecosystem::Npm,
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
            provenance: crate::model::Provenance::Unavailable,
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
            findings,
            scorecard: None,
            license: None,

            notes: Vec::new(),
            offline: false,
        }
    }

    fn allowlist(body: &str) -> Allowlist {
        Allowlist::parse(Path::new(".depvet.toml"), body).unwrap()
    }

    /// A config that arrived with the checkout may allow scoped findings, but
    /// it may not switch a rule off or send a name to another registry.
    #[test]
    fn an_untrusted_config_cannot_disable_rules_or_route() {
        let mut list = allowlist(
            "[[registries]]\n\
             ecosystem = \"npm\"\n\
             match = \"@deliverect\"\n\
             url = \"https://npm.internal.example/\"\n\
             [inspect]\n\
             disabled_rules = [\"JS-EXEC-001\"]\n",
        );
        list.trusted = false;
        assert!(list.registries().is_empty());
        assert!(list.disabled_rules().is_empty());
        list.trusted = true;
        assert_eq!(list.registries().len(), 1);
        assert_eq!(list.disabled_rules(), ["JS-EXEC-001".to_string()]);
    }

    #[test]
    fn registry_routing_is_read_from_the_project_file() {
        let config = allowlist(
            "[[registries]]\n\
             ecosystem = \"npm\"\n\
             match = \"@deliverect\"\n\
             url = \"https://npm.internal.example/\"\n",
        );
        let entries = config.registries();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].r#match, "@deliverect");
        assert_eq!(entries[0].url, "https://npm.internal.example/");
    }

    #[test]
    fn a_project_file_cannot_attach_a_token() {
        let error = Allowlist::parse(
            Path::new(".depvet.toml"),
            "[[registries]]\n\
             ecosystem = \"npm\"\n\
             match = \"@deliverect\"\n\
             url = \"https://npm.internal.example/\"\n\
             auth = \"env:NPM_TOKEN\"\n",
        )
        .unwrap_err();
        let message = error.to_string();
        assert!(message.contains("registries.toml"), "{message}");
    }

    #[test]
    fn inspect_settings_apply_and_reject_nonsense() {
        let path = Path::new(".depvet.toml");
        let config = Allowlist::parse(
            path,
            "[inspect]\nmax_download_mb = 10\nmax_entries = 500\ndisabled_rules = [\"JS-EXEC-001\"]\n",
        )
        .unwrap();
        let limits = config.inspect().limits();
        assert_eq!(limits.max_compressed, 10 * 1024 * 1024);
        assert_eq!(limits.max_entries, 500);
        assert_eq!(limits.max_decompressed, 200 * 1024 * 1024);

        let configured = Allowlist::parse(path, "[inspect]\nmax_decompressed_mb = 10\n").unwrap();
        assert_eq!(
            configured.inspect().limits().max_decompressed,
            10 * 1024 * 1024
        );
        assert!(matches!(
            Allowlist::parse(path, "[inspect]\nmax_decompressed_mb = 0\n"),
            Err(AllowError::ZeroLimit { .. })
        ));
        assert_eq!(config.inspect().disabled_rules, vec!["JS-EXEC-001"]);

        assert!(matches!(
            Allowlist::parse(path, "[inspect]\nmax_download_mb = 0\n"),
            Err(AllowError::ZeroLimit { .. })
        ));
        assert!(matches!(
            Allowlist::parse(path, "[inspect]\ndisabled_rules = [\"NOPE-000\"]\n"),
            Err(AllowError::UnknownRule { .. })
        ));
    }

    #[test]
    fn provenance_policy_is_opt_in_and_rejects_empty_entries() {
        let path = Path::new(".depvet.toml");
        assert!(!allowlist("").trust_policy().configured());

        let config = allowlist(
            "[provenance]\nrequire_attestation = true\nrequire_verified_source = true\n\n[trusted_publishers]\ngithub_organizations = [\"acme\"]\nrepositories = [\"acme/pkg\"]\nworkflows = [\"acme/pkg/.github/workflows/release.yml\"]\n",
        );
        let policy = config.trust_policy();
        assert!(policy.require_attestation && policy.require_verified_source);
        assert_eq!(policy.github_organizations, vec!["acme"]);
        assert_eq!(policy.repositories, vec!["acme/pkg"]);
        assert_eq!(
            policy.workflows,
            vec!["acme/pkg/.github/workflows/release.yml"]
        );

        assert!(matches!(
            Allowlist::parse(path, "[trusted_publishers]\nrepositories = [\"  \"]\n"),
            Err(AllowError::EmptyPolicyValue { .. })
        ));
        assert!(matches!(
            Allowlist::parse(path, "[provenance]\nrequire_attestations = true\n"),
            Err(AllowError::Toml { .. })
        ));
        assert!(matches!(
            Allowlist::parse(path, "[provenance]\nrequire_attestation = \"yes\"\n"),
            Err(AllowError::Toml { .. })
        ));
    }

    #[test]
    fn archive_limits_reject_overflow_and_excessive_values() {
        let path = Path::new(".depvet.toml");
        let max = format!(
            "[inspect]\nmax_download_mb = {MAX_DOWNLOAD_MB}\nmax_total_mb = {MAX_TOTAL_MB}\nmax_file_mb = {MAX_FILE_MB}\nmax_decompressed_mb = {MAX_DECOMPRESSED_MB}\nmax_entries = {MAX_ENTRIES}\n"
        );
        let limits = Allowlist::parse(path, &max).unwrap().inspect().limits();
        assert_eq!(limits.max_compressed, MAX_DOWNLOAD_MB * 1024 * 1024);
        assert_eq!(limits.max_total, MAX_TOTAL_MB * 1024 * 1024);
        assert_eq!(limits.max_file, MAX_FILE_MB * 1024 * 1024);
        assert_eq!(limits.max_decompressed, MAX_DECOMPRESSED_MB * 1024 * 1024);
        assert_eq!(limits.max_entries, MAX_ENTRIES);

        for (field, body) in [
            (
                "max_download_mb",
                format!("[inspect]\nmax_download_mb = {}\n", MAX_DOWNLOAD_MB + 1),
            ),
            (
                "max_total_mb",
                format!("[inspect]\nmax_total_mb = {}\n", MAX_TOTAL_MB + 1),
            ),
            (
                "max_file_mb",
                format!("[inspect]\nmax_file_mb = {}\n", MAX_FILE_MB + 1),
            ),
            (
                "max_decompressed_mb",
                format!(
                    "[inspect]\nmax_decompressed_mb = {}\n",
                    MAX_DECOMPRESSED_MB + 1
                ),
            ),
            (
                "max_entries",
                format!("[inspect]\nmax_entries = {}\n", MAX_ENTRIES + 1),
            ),
            (
                "max_download_mb",
                format!("[inspect]\nmax_download_mb = {}\n", u64::MAX),
            ),
            (
                "max_decompressed_mb",
                format!(
                    "[inspect]\nmax_decompressed_mb = {}\n",
                    u64::MAX / (1024 * 1024) + 1
                ),
            ),
        ] {
            assert!(
                matches!(
                    Allowlist::parse(path, &body),
                    Err(AllowError::LimitTooLarge { field: ref found, .. }) if found == field
                ),
                "{field}: {body}"
            );
        }

        let minimum = Allowlist::parse(
            path,
            "[inspect]\nmax_download_mb = 1\nmax_total_mb = 1\nmax_file_mb = 1\nmax_decompressed_mb = 1\nmax_entries = 1\n",
        )
        .unwrap()
        .inspect()
        .limits();
        assert_eq!(minimum.max_compressed, 1024 * 1024);
        assert_eq!(minimum.max_entries, 1);

        let defaults = Allowlist::parse(path, "").unwrap().inspect().limits();
        assert_eq!(
            defaults.max_compressed,
            crate::archive::Limits::default().max_compressed
        );
        assert!(matches!(
            Allowlist::parse(
                path,
                "[inspect]\nmax_download_mb = 10\nmax_total_mb = 99999999\n"
            ),
            Err(AllowError::LimitTooLarge {
                field: ref found,
                ..
            }) if found == "max_total_mb"
        ));

        let manually_huge = InspectConfig {
            max_download_mb: Some(u64::MAX),
            ..InspectConfig::default()
        };
        assert_eq!(manually_huge.limits().max_compressed, u64::MAX);
    }

    #[test]
    fn every_finding_id_emitted_by_signals_is_allowlistable() {
        let source = include_str!("signals/mod.rs");
        let production = source.split("#[cfg(test)]").next().unwrap_or(source);
        let mut ids = Vec::new();
        for line in production.lines() {
            let line = line.trim();
            if let Some(rest) = line.strip_prefix("id: \"")
                && let Some(end) = rest.find('"')
            {
                ids.push(&rest[..end]);
            }
        }
        assert!(!ids.is_empty(), "no ids found in signals/mod.rs");
        for id in ids {
            assert!(
                KNOWN_FINDINGS.contains(&id),
                "{id} is emitted by signals but missing from KNOWN_FINDINGS"
            );
        }
    }

    #[test]
    fn policy_section_parses_with_defaults_and_aliases() {
        let list = Allowlist::parse(
            Path::new(".depvet.toml"),
            r#"
[policy]
min_age_days = 30
min_weekly_downloads = 100
require_provenance = true
max_advisory_severity = "medium"
severity = "high"
allowed_licenses = ["MIT", "Apache-2.0"]
"#,
        )
        .unwrap();
        let policy = list.policy();
        assert_eq!(policy.min_age_days, Some(30));
        assert_eq!(policy.max_advisory_severity, Some(Severity::Warn));
        assert_eq!(policy.violation_severity(), Severity::High);

        let empty = Allowlist::parse(Path::new(".depvet.toml"), "").unwrap();
        assert_eq!(empty.policy().violation_severity(), Severity::Warn);
    }

    #[test]
    fn release_age_policy_parses_and_rejects_zero() {
        let list = allowlist("[policy]\nmin_release_age_days = 14\n");
        assert_eq!(list.policy().min_release_age_days, Some(14));
        assert!(matches!(
            Allowlist::parse(
                Path::new(".depvet.toml"),
                "[policy]\nmin_release_age_days = 0\n"
            ),
            Err(AllowError::ZeroLimit { .. })
        ));
        assert!(matches!(
            Allowlist::parse(
                Path::new(".depvet.toml"),
                "[policy]\nmin_release_age_day = 3\n"
            ),
            Err(AllowError::Toml { .. })
        ));
    }

    #[test]
    fn policy_config_errors_are_tool_errors() {
        for body in [
            "[policy]\nmax_age_days = 30\n",
            "[policy]\nseverity = \"nonsense\"\n",
            "[policy]\nmin_age_days = 0\n",
            "[policy]\nmin_weekly_downloads = 0\n",
            "[policy]\nallowed_licenses = [\"\"]\n",
            "[policy]\nallowed_licenses = [\"MIT\"]\ndenied_licenses = [\"mit license\"]\n",
        ] {
            assert!(
                Allowlist::parse(Path::new(".depvet.toml"), body).is_err(),
                "{body}"
            );
        }
    }

    #[test]
    fn allows_one_finding_and_keeps_the_reason() {
        let list = allowlist(
            r#"
[[allow]]
package = "crossenv"
finding = "typosquat"
reason = "internal fork, reviewed 2026-11"
"#,
        );
        let mut report = report("crossenv", vec![finding("typosquat", Severity::High)]);
        list.apply(&mut report);

        let finding = &report.findings[0];
        assert!(finding.allowed);
        assert_eq!(finding.severity, Severity::Info);
        assert!(finding.detail.contains("internal fork, reviewed 2026-11"));
        assert!(
            !finding.detail.contains("2026-11.."),
            "a reason ending in a period must not produce a double period: {}",
            finding.detail
        );
        assert_eq!(report.exit_code(), 0);
    }

    fn epoch(date: &str) -> i64 {
        crate::date::parse_timestamp(&format!("{date}T00:00:00Z")).unwrap()
    }

    #[test]
    fn an_expired_allow_entry_stops_matching() {
        let list = allowlist(
            r#"
[[allow]]
package = "pkg"
finding = "typosquat"
reason = "reviewed"
expires = "2027-01-01"
"#,
        );
        let expiry = epoch("2027-01-01");
        // The named day is still covered: the entry expires at its end.
        let mut on_the_day = report("pkg", vec![finding("typosquat", Severity::High)]);
        list.apply_at(&mut on_the_day, expiry);
        assert!(
            on_the_day
                .findings
                .iter()
                .any(|finding| finding.id == "typosquat" && finding.allowed)
        );

        let mut after = report("pkg", vec![finding("typosquat", Severity::High)]);
        list.apply_at(&mut after, expiry + crate::date::SECONDS_PER_DAY);
        let typosquat = after
            .findings
            .iter()
            .find(|finding| finding.id == "typosquat")
            .unwrap();
        assert!(!typosquat.allowed, "an expired allow must not match");
        assert_eq!(after.exit_code(), 2);
        // The expiry is disclosed instead of the entry silently doing nothing.
        let warning = after
            .findings
            .iter()
            .find(|finding| finding.id == "allow-entry-expired")
            .expect("an expired entry warns");
        assert_eq!(warning.severity, Severity::Info);
        assert!(warning.detail.contains("2027-01-01"), "{}", warning.detail);
        assert!(warning.evidence.iter().any(|evidence| {
            evidence
                .url
                .as_deref()
                .is_some_and(|url| url.starts_with("https://"))
        }));
    }

    #[test]
    fn a_version_pinned_allow_matches_only_that_version() {
        let list = allowlist(
            r#"
[[allow]]
package = "pkg"
finding = "typosquat"
reason = "reviewed"
version = "1.0.0"
"#,
        );
        let mut pinned = report("pkg", vec![finding("typosquat", Severity::High)]);
        pinned.version = "1.0.0".to_string();
        list.apply(&mut pinned);
        assert!(pinned.findings[0].allowed);

        let mut newer = report("pkg", vec![finding("typosquat", Severity::High)]);
        newer.version = "1.0.1".to_string();
        list.apply(&mut newer);
        assert!(!newer.findings[0].allowed);
        assert_eq!(newer.exit_code(), 2);
    }

    #[test]
    fn an_invalid_expiry_or_version_is_a_config_error() {
        let path = Path::new(".depvet.toml");
        for expires in ["2027-13-01", "2027-02-30", "not-a-date", "2027-1-1", ""] {
            let body = format!(
                "[[allow]]\npackage=\"p\"\nfinding=\"typosquat\"\nreason=\"r\"\nexpires=\"{expires}\"\n"
            );
            assert!(
                matches!(
                    Allowlist::parse(path, &body),
                    Err(AllowError::InvalidExpiry { .. })
                ),
                "{expires}"
            );
        }
        for version in ["", "  ", "1.0.0 2.0.0"] {
            let body = format!(
                "[[allow]]\npackage=\"p\"\nfinding=\"typosquat\"\nreason=\"r\"\nversion=\"{version}\"\n"
            );
            assert!(
                matches!(
                    Allowlist::parse(path, &body),
                    Err(AllowError::InvalidAllowVersion { .. })
                ),
                "{version:?}"
            );
        }
    }

    #[test]
    fn a_live_entry_after_an_expired_one_still_matches() {
        // Order must not matter: an expired entry cannot shadow a live one.
        let list = allowlist(
            r#"
[[allow]]
package = "pkg"
finding = "typosquat"
reason = "old"
expires = "2020-01-01"

[[allow]]
package = "pkg"
finding = "typosquat"
reason = "current"
"#,
        );
        let mut subject = report("pkg", vec![finding("typosquat", Severity::High)]);
        list.apply_at(&mut subject, epoch("2027-01-01"));
        assert!(
            subject
                .findings
                .iter()
                .find(|finding| finding.id == "typosquat")
                .unwrap()
                .allowed
        );
    }

    /// An unscoped allow silences every rule for a package, so a checkout an
    /// agent did not write could hide its own HIGH finding.
    #[test]
    fn an_allow_entry_without_a_finding_is_refused() {
        let error = Allowlist::parse(
            Path::new(".depvet.toml"),
            r#"
[[allow]]
package = "legacy"
reason = "accepted risk"
"#,
        )
        .unwrap_err();
        assert!(
            matches!(error, AllowError::UnscopedAllow { ref package, .. } if package == "legacy"),
            "{error}"
        );
    }

    #[test]
    fn package_matching_is_case_insensitive_and_scoped_to_one_package() {
        let list = allowlist(
            r#"
[[allow]]
package = "CrossEnv"
finding = "typosquat"
reason = "reviewed"
"#,
        );
        let mut other = report("cross-env", vec![finding("typosquat", Severity::High)]);
        list.apply(&mut other);
        assert!(!other.findings[0].allowed);
        assert_eq!(other.exit_code(), 2);
    }

    #[test]
    fn a_different_finding_is_not_allowed() {
        let list = allowlist(
            r#"
[[allow]]
package = "pkg"
finding = "typosquat"
reason = "reviewed"
"#,
        );
        let mut report = report("pkg", vec![finding("advisory", Severity::High)]);
        list.apply(&mut report);
        assert!(!report.findings[0].allowed);
        assert_eq!(report.exit_code(), 2);
    }

    #[test]
    fn entries_require_a_reason() {
        let error = Allowlist::parse(
            Path::new(".depvet.toml"),
            "[[allow]]\npackage = \"x\"\nreason = \"  \"\n",
        )
        .unwrap_err();
        assert!(matches!(error, AllowError::MissingReason { .. }));
    }

    #[test]
    fn unknown_finding_ids_are_rejected() {
        let error = Allowlist::parse(
            Path::new(".depvet.toml"),
            "[[allow]]\npackage = \"x\"\nfinding = \"vibes\"\nreason = \"why\"\n",
        )
        .unwrap_err();
        assert!(matches!(error, AllowError::UnknownFinding { .. }));
    }

    #[test]
    fn a_misspelled_key_is_an_error() {
        let error = Allowlist::parse(
            Path::new(".depvet.toml"),
            r#"[[allows]]
package = "x"
reason = "why"
"#,
        )
        .unwrap_err();
        assert!(matches!(error, AllowError::Toml { .. }));

        let error = Allowlist::parse(
            Path::new(".depvet.toml"),
            r#"[[allow]]
packages = "x"
reason = "why"
"#,
        )
        .unwrap_err();
        assert!(matches!(error, AllowError::Toml { .. }));
    }

    #[test]
    fn malformed_toml_is_an_error() {
        let error = Allowlist::parse(Path::new(".depvet.toml"), "[[allow").unwrap_err();
        assert!(matches!(error, AllowError::Toml { .. }));
    }

    #[test]
    fn an_empty_file_allows_nothing() {
        let list = allowlist("");
        let mut report = report("x", vec![finding("typosquat", Severity::High)]);
        list.apply(&mut report);
        assert!(!report.findings[0].allowed);
    }

    #[test]
    fn finds_a_config_in_a_parent_directory() {
        let directory = tempfile::tempdir().unwrap();
        let nested = directory.path().join("packages").join("app");
        std::fs::create_dir_all(&nested).unwrap();
        let config = directory.path().join(CONFIG_NAME);
        std::fs::write(&config, "").unwrap();
        // macOS resolves /var to /private/var and Windows returns long paths.
        let expected = config.canonicalize().unwrap();
        assert_eq!(nearest(&nested).as_deref(), Some(expected.as_path()));
    }
}

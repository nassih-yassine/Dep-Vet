//! Turn audit reports into a fix plan.
//!
//! Pure: a lockfile format and the reports go in, argv and skip reasons come
//! out. Nothing here reads a file, spawns a process, or touches the network.

use std::cmp::Ordering;

use crate::lockfile::Format;
use crate::model::PackageReport;
use crate::version::leading_number;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    pub entries: Vec<PlanEntry>,
    pub skipped: Vec<Skipped>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanEntry {
    pub package: String,
    pub current: String,
    pub target: String,
    pub fixes: Vec<String>,
    pub command: Vec<String>,
    pub major: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Skipped {
    pub package: String,
    pub reason: String,
}

const MAJOR_REASON: &str = "only a major version fixes this (pass --major)";
const NO_FIX_REASON: &str = "no fixed version published";
const UNKNOWN_FIX_REASON: &str = "fix unknown (advisory details unavailable)";

/// Build the plan: one entry per package that has a fix we can run, one skip
/// reason for each package that has findings but no usable fix.
pub fn plan(format: Format, reports: &[PackageReport], allow_major: bool) -> Plan {
    let mut entries = Vec::new();
    let mut skipped = Vec::new();

    for report in reports {
        // A package with no upgrade advice has nothing to fix; it is neither a
        // plan entry nor a "not fixed" line.
        if report.upgrades.is_empty() {
            continue;
        }

        let mut fixed: Vec<&str> = Vec::new();
        let mut fixes: Vec<String> = Vec::new();
        let mut fix_unknown = false;
        for upgrade in &report.upgrades {
            fix_unknown |= upgrade.fix_unknown;
            for version in &upgrade.fixed {
                if !fixed.contains(&version.as_str()) {
                    fixed.push(version);
                }
            }
            for id in &upgrade.fixes {
                if !fixes.contains(id) {
                    fixes.push(id.clone());
                }
            }
        }

        let mut qualifying: Vec<&str> = fixed
            .iter()
            .copied()
            .filter(|version| compare_versions(version, &report.version) == Ordering::Greater)
            .filter(|version| allow_major || !crosses_major(&report.version, version))
            .collect();
        qualifying.sort_by(|left, right| compare_versions(left, right));

        let Some(target) = qualifying.first().copied() else {
            skipped.push(Skipped {
                package: report.name.clone(),
                reason: skip_reason(&fixed, &report.version, fix_unknown, allow_major),
            });
            continue;
        };

        let major = crosses_major(&report.version, target);
        let Some(command) = command_for(format, &report.name, target, major) else {
            skipped.push(Skipped {
                package: report.name.clone(),
                reason: format!(
                    "{} has no lockfile-only update command",
                    format_name(format)
                ),
            });
            continue;
        };

        entries.push(PlanEntry {
            package: report.name.clone(),
            current: report.version.clone(),
            target: target.to_string(),
            fixes,
            command,
            major,
        });
    }

    entries.sort_by(|left, right| {
        left.package
            .cmp(&right.package)
            .then_with(|| compare_versions(&left.target, &right.target))
    });
    entries.dedup_by(|left, right| left.package == right.package);

    skipped.sort_by(|left, right| {
        left.package
            .cmp(&right.package)
            .then_with(|| left.reason.cmp(&right.reason))
    });
    skipped.dedup();

    Plan { entries, skipped }
}

/// The argv for one package under a format that has a lockfile-only update
/// command honouring an exact pin. Everything else returns `None` so the
/// caller prints the command instead of running a resolver that would move
/// more than the one package.
pub fn command_for(
    format: Format,
    package: &str,
    version: &str,
    _major: bool,
) -> Option<Vec<String>> {
    let argv = match format {
        Format::Npm => vec![
            "npm".to_string(),
            "install".to_string(),
            format!("{package}@{version}"),
            "--package-lock-only".to_string(),
            "--ignore-scripts".to_string(),
        ],
        Format::Pnpm => vec![
            "pnpm".to_string(),
            "update".to_string(),
            format!("{package}@{version}"),
            "--lockfile-only".to_string(),
            "--ignore-scripts".to_string(),
        ],
        Format::Yarn => vec![
            "yarn".to_string(),
            "up".to_string(),
            format!("{package}@{version}"),
        ],
        Format::Bun => vec![
            "bun".to_string(),
            "update".to_string(),
            format!("{package}@{version}"),
        ],
        Format::Cargo => vec![
            "cargo".to_string(),
            "update".to_string(),
            "-p".to_string(),
            package.to_string(),
            "--precise".to_string(),
            version.to_string(),
        ],
        Format::Uv => vec![
            "uv".to_string(),
            "lock".to_string(),
            "--upgrade-package".to_string(),
            format!("{package}=={version}"),
        ],
        Format::Go => vec![
            "go".to_string(),
            "get".to_string(),
            format!("{package}@{version}"),
        ],
        Format::Composer => vec![
            "composer".to_string(),
            "update".to_string(),
            format!("{package}:{version}"),
            "--no-scripts".to_string(),
        ],
        // No lockfile-only command honours an exact pin for these. Running
        // their resolver would touch more than the one package.
        Format::Deno
        | Format::Pip
        | Format::Poetry
        | Format::Gemfile
        | Format::NugetLock
        | Format::Gradle
        | Format::MavenTree
        | Format::Pipfile
        | Format::PackagesConfig
        | Format::PubspecLock => return None,
    };
    Some(argv)
}

/// True when `target` has a different leading number than `current`. Compares
/// the numbers, so `1.10.0` is not a major bump over `1.2.3`. When either side
/// has no leading number there is no major to compare, and the answer is false.
pub fn crosses_major(current: &str, target: &str) -> bool {
    match (leading_number(current), leading_number(target)) {
        (Some(current), Some(target)) => current != target,
        _ => false,
    }
}

fn skip_reason(fixed: &[&str], current: &str, fix_unknown: bool, allow_major: bool) -> String {
    if fixed.is_empty() {
        return if fix_unknown {
            UNKNOWN_FIX_REASON.to_string()
        } else {
            NO_FIX_REASON.to_string()
        };
    }
    // Versions at or below `current` cannot fix anything, so only the ones
    // above it decide whether the major gate is what blocked the plan.
    let above: Vec<&str> = fixed
        .iter()
        .copied()
        .filter(|version| compare_versions(version, current) == Ordering::Greater)
        .collect();
    let major_only = !allow_major
        && !above.is_empty()
        && above.iter().all(|version| crosses_major(current, version));
    if major_only {
        MAJOR_REASON.to_string()
    } else {
        NO_FIX_REASON.to_string()
    }
}

fn format_name(format: Format) -> &'static str {
    match format {
        Format::Npm => "npm",
        Format::Bun => "bun",
        Format::Pnpm => "pnpm",
        Format::Yarn => "yarn",
        Format::Deno => "deno",
        Format::Pip => "pip",
        Format::Poetry => "poetry",
        Format::Uv => "uv",
        Format::Cargo => "cargo",
        Format::Go => "go",
        Format::Gemfile => "gemfile",
        Format::NugetLock => "nuget",
        Format::Composer => "composer",
        Format::Gradle => "gradle",
        Format::MavenTree => "maven",
        Format::Pipfile => "pipfile",
        Format::PackagesConfig => "packages.config",
        Format::PubspecLock => "pubspec.lock",
    }
}

/// A version reduced to its leading numeric segments and whatever trailing
/// marker follows (`-rc.1`, `rc1`, `.RELEASE`). Fed only to versions the
/// `semver` crate cannot parse, such as `1.2` or `v1.9.1`.
#[derive(Debug)]
struct VersionKey {
    segments: Vec<u64>,
    prerelease: Option<String>,
}

fn compare_versions(left: &str, right: &str) -> Ordering {
    let left = left.trim();
    let right = right.trim();
    match (semver::Version::parse(left), semver::Version::parse(right)) {
        (Ok(left), Ok(right)) => left.cmp(&right),
        _ => compare_keys(&version_key(left), &version_key(right)),
    }
}

fn version_key(version: &str) -> VersionKey {
    let trimmed = version.trim();
    let without_v = trimmed.strip_prefix(['v', 'V']).unwrap_or(trimmed);
    let after_epoch = without_v
        .rsplit_once('!')
        .map_or(without_v, |(_, rest)| rest);

    let mut segments = Vec::new();
    let mut rest = after_epoch;
    while let Some(length) = numeric_prefix_len(rest) {
        segments.push(rest[..length].parse().unwrap_or(0));
        rest = &rest[length..];
        let Some(tail) = rest.strip_prefix('.') else {
            break;
        };
        if !tail.starts_with(|character: char| character.is_ascii_digit()) {
            break;
        }
        rest = tail;
    }

    let prerelease = if rest.is_empty() {
        None
    } else {
        Some(
            rest.trim_start_matches(['.', '-', '+'])
                .to_ascii_lowercase(),
        )
    };

    VersionKey {
        segments,
        prerelease,
    }
}

fn numeric_prefix_len(input: &str) -> Option<usize> {
    let length = input.chars().take_while(char::is_ascii_digit).count();
    (length > 0).then_some(length)
}

fn compare_keys(left: &VersionKey, right: &VersionKey) -> Ordering {
    let width = left.segments.len().max(right.segments.len());
    for index in 0..width {
        let left = left.segments.get(index).copied().unwrap_or(0);
        let right = right.segments.get(index).copied().unwrap_or(0);
        match left.cmp(&right) {
            Ordering::Equal => {}
            other => return other,
        }
    }
    match (&left.prerelease, &right.prerelease) {
        (None, None) => Ordering::Equal,
        // A release outranks its own prerelease: 2.0.0 > 2.0.0-rc.1.
        (None, Some(_)) => Ordering::Greater,
        (Some(_), None) => Ordering::Less,
        (Some(left), Some(right)) => left.cmp(right),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Ecosystem, Provenance, Upgrade};

    fn report(name: &str, version: &str, upgrades: Vec<Upgrade>) -> PackageReport {
        PackageReport {
            ecosystem: Ecosystem::Npm,
            name: name.to_string(),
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
            upgrades,
            dependency_paths: Vec::new(),
            findings: Vec::new(),
            scorecard: None,
            license: None,
        }
    }

    fn upgrade(fixed: &[&str], fixes: &[&str]) -> Upgrade {
        Upgrade {
            fixed: fixed.iter().map(|version| version.to_string()).collect(),
            fix_unknown: false,
            newest: None,
            fixes: fixes.iter().map(|id| id.to_string()).collect(),
            replace_with: None,
        }
    }

    fn argv(parts: &[&str]) -> Vec<String> {
        parts.iter().map(|part| part.to_string()).collect()
    }

    #[test]
    fn picks_the_lowest_fix_above_current() {
        let planned = plan(
            Format::Npm,
            &[report(
                "left-pad",
                "1.0.0",
                vec![upgrade(&["1.10.0", "1.0.3", "2.0.0"], &["GHSA-1"])],
            )],
            false,
        );
        assert!(planned.skipped.is_empty(), "{:?}", planned.skipped);
        assert_eq!(planned.entries.len(), 1);
        assert_eq!(planned.entries[0].target, "1.0.3");
    }

    #[test]
    fn a_major_only_fix_is_skipped_with_the_major_reason() {
        let planned = plan(
            Format::Npm,
            &[report(
                "left-pad",
                "1.2.3",
                vec![upgrade(&["2.0.0"], &["GHSA-2"])],
            )],
            false,
        );
        assert!(planned.entries.is_empty());
        assert_eq!(planned.skipped.len(), 1);
        assert_eq!(
            planned.skipped[0].reason,
            "only a major version fixes this (pass --major)"
        );
    }

    #[test]
    fn allow_major_includes_the_crossing_fix() {
        let planned = plan(
            Format::Npm,
            &[report(
                "left-pad",
                "1.2.3",
                vec![upgrade(&["2.0.0"], &["GHSA-3"])],
            )],
            true,
        );
        assert_eq!(planned.entries.len(), 1);
        assert_eq!(planned.entries[0].target, "2.0.0");
        assert!(planned.entries[0].major);
        assert!(planned.skipped.is_empty());
    }

    #[test]
    fn major_crossing_is_numeric_not_lexical() {
        assert!(crosses_major("1.2.3", "2.0.0"));
        assert!(!crosses_major("1.2.3", "1.10.0"));
        assert!(!crosses_major("1.2.3", "1.2.4"));
        assert!(!crosses_major("0.9.0", "0.10.0"));
    }

    #[test]
    fn npm_and_composer_never_run_install_scripts() {
        let npm = command_for(Format::Npm, "left-pad", "1.0.3", false).unwrap();
        assert_eq!(
            npm,
            argv(&[
                "npm",
                "install",
                "left-pad@1.0.3",
                "--package-lock-only",
                "--ignore-scripts",
            ])
        );
        assert!(npm.iter().any(|part| part == "--ignore-scripts"));

        let composer = command_for(Format::Composer, "symfony/console", "7.2.1", false).unwrap();
        assert_eq!(
            composer,
            argv(&[
                "composer",
                "update",
                "symfony/console:7.2.1",
                "--no-scripts",
            ])
        );
        assert!(composer.iter().any(|part| part == "--no-scripts"));
    }

    #[test]
    fn every_supported_format_has_the_documented_argv() {
        let cases = [
            (
                Format::Pnpm,
                argv(&[
                    "pnpm",
                    "update",
                    "pkg@1.2.3",
                    "--lockfile-only",
                    "--ignore-scripts",
                ]),
            ),
            (Format::Yarn, argv(&["yarn", "up", "pkg@1.2.3"])),
            (Format::Bun, argv(&["bun", "update", "pkg@1.2.3"])),
            (
                Format::Cargo,
                argv(&["cargo", "update", "-p", "pkg", "--precise", "1.2.3"]),
            ),
            (
                Format::Uv,
                argv(&["uv", "lock", "--upgrade-package", "pkg==1.2.3"]),
            ),
            (Format::Go, argv(&["go", "get", "pkg@1.2.3"])),
        ];
        for (format, expected) in cases {
            assert_eq!(
                command_for(format, "pkg", "1.2.3", false),
                Some(expected),
                "{format:?}"
            );
        }
    }

    #[test]
    fn an_unsupported_format_is_skipped_not_planned() {
        let planned = plan(
            Format::Gemfile,
            &[report(
                "rack",
                "3.2.8",
                vec![upgrade(&["3.2.9"], &["CVE-1"])],
            )],
            false,
        );
        assert!(planned.entries.is_empty());
        assert_eq!(planned.skipped.len(), 1);
        assert_eq!(
            planned.skipped[0].reason,
            "gemfile has no lockfile-only update command"
        );
        assert_eq!(command_for(Format::Gemfile, "rack", "3.2.9", false), None);
    }

    #[test]
    fn entries_are_ordered_by_package_then_target() {
        let planned = plan(
            Format::Npm,
            &[
                report("zeta", "1.0.0", vec![upgrade(&["1.0.1"], &["Z"])]),
                report("alpha", "2.0.0", vec![upgrade(&["2.1.0"], &["A"])]),
            ],
            false,
        );
        let order: Vec<&str> = planned
            .entries
            .iter()
            .map(|entry| entry.package.as_str())
            .collect();
        assert_eq!(order, vec!["alpha", "zeta"]);
    }

    #[test]
    fn a_report_without_upgrades_is_ignored() {
        let planned = plan(Format::Npm, &[report("clean", "1.0.0", Vec::new())], false);
        assert!(planned.entries.is_empty());
        assert!(planned.skipped.is_empty());
    }

    #[test]
    fn one_entry_per_package() {
        let planned = plan(
            Format::Npm,
            &[
                report("dup", "1.0.5", vec![upgrade(&["1.0.6"], &["D"])]),
                report("dup", "1.0.0", vec![upgrade(&["1.0.1"], &["D"])]),
            ],
            false,
        );
        assert_eq!(planned.entries.len(), 1);
        assert_eq!(planned.entries[0].current, "1.0.0");
        assert_eq!(planned.entries[0].target, "1.0.1");
    }

    #[test]
    fn missing_advisory_details_are_not_reported_as_no_fix() {
        let mut unknown = upgrade(&[], &[]);
        unknown.fix_unknown = true;
        let planned = plan(
            Format::Npm,
            &[report("mystery", "1.0.0", vec![unknown])],
            false,
        );
        assert_eq!(planned.skipped.len(), 1);
        assert_eq!(
            planned.skipped[0].reason,
            "fix unknown (advisory details unavailable)"
        );
    }

    #[test]
    fn an_upgrade_without_a_fixed_version_is_skipped() {
        let planned = plan(
            Format::Npm,
            &[report("unfixed", "1.0.0", vec![upgrade(&[], &["GHSA-4"])])],
            false,
        );
        assert!(planned.entries.is_empty());
        assert_eq!(planned.skipped.len(), 1);
        assert_eq!(planned.skipped[0].reason, "no fixed version published");
    }

    #[test]
    fn a_version_already_in_the_lockfile_does_not_hide_the_major_reason() {
        let planned = plan(
            Format::Npm,
            &[report(
                "mixed",
                "1.0.0",
                vec![upgrade(&["1.0.0", "2.0.0"], &["GHSA-5"])],
            )],
            false,
        );
        assert!(planned.entries.is_empty());
        assert_eq!(planned.skipped.len(), 1);
        assert_eq!(
            planned.skipped[0].reason,
            "only a major version fixes this (pass --major)"
        );
    }
}

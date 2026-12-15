//! Turn audit reports into a fix plan.
//!
//! Pure: a lockfile format and the reports go in, argv and skip reasons come
//! out. Nothing here reads a file, spawns a process, or touches the network.

use std::cmp::Ordering;

use crate::lockfile::Format;
use crate::model::Ecosystem;
use crate::model::PackageReport;
use crate::version::{compare_versions, leading_number};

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

const MAJOR_REASON: &str = "a major version closes all advisories (pass --major)";
const NO_FIX_REASON: &str = "no fixed version published";
const UNKNOWN_FIX_REASON: &str = "fix unknown (advisory details unavailable)";
const MALICIOUS_REASON: &str = "known malicious package: remove it, do not upgrade";

/// Build the plan: one entry per package that has a fix we can run, one skip
/// reason for each package that has findings but no usable fix.
pub fn plan(
    format: Format,
    reports: &[PackageReport],
    allow_major: bool,
    yarn: YarnFlavor,
) -> Plan {
    let mut entries = Vec::new();
    let mut skipped = Vec::new();

    for report in reports {
        // Malware is removed, never upgraded. Checked before the upgrade list so
        // a malicious package with nothing to bump still gets the advice.
        if report
            .findings
            .iter()
            .any(|finding| finding.id == "known-malicious")
        {
            skipped.push(Skipped {
                package: report.name.clone(),
                reason: MALICIOUS_REASON.to_string(),
            });
            continue;
        }

        // A package with no upgrade advice has nothing to fix; it is neither a
        // plan entry nor a "not fixed" line.
        if report.upgrades.is_empty() {
            continue;
        }

        let mut fixed: Vec<&str> = Vec::new();
        let mut fixes: Vec<String> = Vec::new();
        let mut fix_unknown = false;
        let mut recommended: Option<&str> = None;
        let mut replace_with: Option<&str> = None;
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
            if let Some(target) = upgrade.recommended.as_deref()
                && recommended.is_none_or(|current| compare_versions(target, current).is_gt())
            {
                recommended = Some(target);
            }
            replace_with = replace_with.or(upgrade.replace_with.as_deref());
        }

        // A lookalike is replaced, never upgraded. Running the update command
        // would keep the imposter installed after the report said to drop it.
        if let Some(replacement) = replace_with {
            skipped.push(Skipped {
                package: report.name.clone(),
                reason: format!("replace with {replacement}"),
            });
            continue;
        }

        // `recommended` closes every advisory at once. Older reports without
        // it fall back to the lowest qualifying version.
        let target = match recommended {
            Some(target)
                if compare_versions(target, &report.version) == Ordering::Greater
                    && (allow_major || !crosses_major(&report.version, target)) =>
            {
                Some(target)
            }
            Some(_) => None,
            None => {
                let mut qualifying: Vec<&str> = fixed
                    .iter()
                    .copied()
                    .filter(|version| {
                        compare_versions(version, &report.version) == Ordering::Greater
                    })
                    .filter(|version| allow_major || !crosses_major(&report.version, version))
                    .collect();
                qualifying.sort_by(|left, right| compare_versions(left, right));
                qualifying.first().copied()
            }
        };

        let Some(target) = target else {
            skipped.push(Skipped {
                package: report.name.clone(),
                reason: skip_reason(
                    &fixed,
                    recommended,
                    &report.version,
                    fix_unknown,
                    allow_major,
                ),
            });
            continue;
        };

        let major = crosses_major(&report.version, target);
        let Some(command) = command_for(format, &report.name, target, major, yarn) else {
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
            .then_with(|| compare_versions(&left.current, &right.current))
            .then_with(|| compare_versions(&left.target, &right.target))
    });
    // Two installed versions of one package are two problems; keep both.
    entries.dedup_by(|left, right| left.package == right.package && left.current == right.current);

    skipped.sort_by(|left, right| {
        left.package
            .cmp(&right.package)
            .then_with(|| left.reason.cmp(&right.reason))
    });
    skipped.dedup();

    Plan { entries, skipped }
}

/// Yarn 1 and Yarn 2+ do not share an update command. Berry always ships a
/// `.yarnrc.yml`, so its presence is the reliable discriminator.
///
/// Classic gets `yarn upgrade --ignore-scripts`; Berry gets `yarn up` with
/// `--mode=skip-build`, the only supported way to keep dependency build scripts
/// from running during its install.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum YarnFlavor {
    Classic,
    Berry,
}

impl YarnFlavor {
    pub fn detect(workspace: &std::path::Path) -> Self {
        if workspace.join(".yarnrc.yml").is_file() {
            Self::Berry
        } else {
            Self::Classic
        }
    }
}

/// Lockfile values are untrusted input. A package name may carry a scope
/// (`@scope/name`), but never a leading `-`, whitespace or control characters.
fn safe_package(value: &str) -> bool {
    !value.is_empty()
        && !value.starts_with('-')
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '/' | '@' | '+'))
}

/// A version must look like a version. Requiring a leading digit also rejects
/// the sentinel words some advisory feeds use (`none`, `unspecified`), which
/// would otherwise become `go get pkg@none`.
fn safe_version(value: &str) -> bool {
    let mut characters = value.chars();
    characters
        .next()
        .is_some_and(|first| first.is_ascii_digit())
        && characters.all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+' | '~'))
}

/// The lockfile format whose update command applies to a package from this
/// registry. `None` where no lockfile-only command honours an exact pin, so a
/// caller prints advice instead of inventing one.
pub fn format_for(ecosystem: Ecosystem) -> Option<Format> {
    match ecosystem {
        Ecosystem::Npm => Some(Format::Npm),
        Ecosystem::CratesIo => Some(Format::Cargo),
        Ecosystem::Go => Some(Format::Go),
        Ecosystem::Composer => Some(Format::Composer),
        _ => None,
    }
}

/// The argv for one package under a format that has an exact-pin update
/// command which does not install into the project. Everything else returns
/// `None` so the caller prints the command instead of running a resolver that
/// would move more than the one package.
///
/// Two exceptions are deliberate and documented: `go get` rewrites `go.mod`
/// and downloads modules rather than touching a lockfile only, and Yarn Berry
/// still performs the project install (with build scripts skipped) because it
/// has no lockfile-only update mode.
pub fn command_for(
    format: Format,
    package: &str,
    version: &str,
    _major: bool,
    yarn: YarnFlavor,
) -> Option<Vec<String>> {
    // A lockfile value reaches argv, so reject anything option-shaped or
    // shell-adjacent instead of trusting the registry data that produced it.
    if !safe_package(package) || !safe_version(version) {
        return None;
    }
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
        // Classic has no `up` (Yarn 1 treats it as `yarn run up`, which could
        // execute a project script of that name). Berry has `up` but runs
        // dependency build scripts unless told not to.
        Format::Yarn => match yarn {
            YarnFlavor::Classic => vec![
                "yarn".to_string(),
                "upgrade".to_string(),
                format!("{package}@{version}"),
                "--ignore-scripts".to_string(),
            ],
            YarnFlavor::Berry => vec![
                "yarn".to_string(),
                "up".to_string(),
                format!("{package}@{version}"),
                "--mode=skip-build".to_string(),
            ],
        },
        Format::Bun => vec![
            "bun".to_string(),
            "update".to_string(),
            format!("{package}@{version}"),
            "--lockfile-only".to_string(),
            "--ignore-scripts".to_string(),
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
        // Go module versions carry a `v` prefix; the advisory data does not.
        Format::Go => vec![
            "go".to_string(),
            "get".to_string(),
            format!("{package}@v{version}"),
        ],
        Format::Composer => vec![
            "composer".to_string(),
            "update".to_string(),
            format!("{package}:{version}"),
            "--no-scripts".to_string(),
            "--no-plugins".to_string(),
            "--no-install".to_string(),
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
        (Some(current_major), Some(target_major)) => {
            if current_major != target_major {
                return true;
            }
            // Semver treats the minor as breaking while the major is 0, so
            // 0.9 -> 0.10 is a major-level jump even though the number grew.
            if current_major == 0 {
                return match (leading_minor(current), leading_minor(target)) {
                    (Some(current), Some(target)) => current != target,
                    _ => false,
                };
            }
            false
        }
        _ => false,
    }
}

fn leading_minor(version: &str) -> Option<u64> {
    version.split(['.', '-', '+']).nth(1)?.parse().ok()
}

fn skip_reason(
    fixed: &[&str],
    recommended: Option<&str>,
    current: &str,
    fix_unknown: bool,
    allow_major: bool,
) -> String {
    if let Some(target) = recommended {
        if !allow_major && crosses_major(current, target) {
            return MAJOR_REASON.to_string();
        }
        return NO_FIX_REASON.to_string();
    }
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
        Format::PubspecLock => "pub",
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

            notes: Vec::new(),
        }
    }

    fn upgrade(fixed: &[&str], fixes: &[&str]) -> Upgrade {
        Upgrade {
            fixed: fixed.iter().map(|version| version.to_string()).collect(),
            fix_unknown: false,
            newest: None,
            fixes: fixes.iter().map(|id| id.to_string()).collect(),
            replace_with: None,
            recommended: None,
        }
    }

    fn argv(parts: &[&str]) -> Vec<String> {
        parts.iter().map(|part| part.to_string()).collect()
    }

    #[test]
    fn a_malicious_package_is_removed_never_upgraded() {
        let mut subject = report("evil", "1.0.0", vec![upgrade(&["1.0.1"], &["MAL-2024-1"])]);
        subject.findings.push(crate::model::Finding {
            id: "known-malicious",
            severity: crate::model::Severity::High,
            title: "known malicious package".to_string(),
            detail: "remove it".to_string(),
            allowed: false,
            baselined: false,
            evidence: Vec::new(),
        });
        let planned = plan(Format::Npm, &[subject], true, YarnFlavor::Classic);
        assert!(planned.entries.is_empty(), "{:?}", planned.entries);
        assert_eq!(
            planned.skipped[0].reason,
            "known malicious package: remove it, do not upgrade"
        );
    }

    #[test]
    fn a_malicious_package_without_an_upgrade_is_still_reported() {
        let mut subject = report("evil", "1.0.0", Vec::new());
        subject.findings.push(crate::model::Finding {
            id: "known-malicious",
            severity: crate::model::Severity::High,
            title: "known malicious package".to_string(),
            detail: "remove it".to_string(),
            allowed: false,
            baselined: false,
            evidence: Vec::new(),
        });
        let planned = plan(Format::Npm, &[subject], false, YarnFlavor::Classic);
        assert!(planned.entries.is_empty());
        assert_eq!(planned.skipped.len(), 1, "removal advice must not vanish");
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
            YarnFlavor::Classic,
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
            YarnFlavor::Classic,
        );
        assert!(planned.entries.is_empty());
        assert_eq!(planned.skipped.len(), 1);
        assert_eq!(
            planned.skipped[0].reason,
            "a major version closes all advisories (pass --major)"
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
            YarnFlavor::Classic,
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
        // Semver treats the minor as breaking while the major is 0.
        assert!(crosses_major("0.9.0", "0.10.0"));
        assert!(!crosses_major("0.9.0", "0.9.5"));
    }

    #[test]
    fn npm_and_composer_never_run_install_scripts() {
        let npm =
            command_for(Format::Npm, "left-pad", "1.0.3", false, YarnFlavor::Classic).unwrap();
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

        let composer = command_for(
            Format::Composer,
            "symfony/console",
            "7.2.1",
            false,
            YarnFlavor::Classic,
        )
        .unwrap();
        assert_eq!(
            composer,
            argv(&[
                "composer",
                "update",
                "symfony/console:7.2.1",
                "--no-scripts",
                "--no-plugins",
                "--no-install",
            ])
        );
        assert!(composer.iter().any(|part| part == "--no-scripts"));
        assert!(composer.iter().any(|part| part == "--no-plugins"));
        assert!(composer.iter().any(|part| part == "--no-install"));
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
            (
                Format::Yarn,
                argv(&["yarn", "upgrade", "pkg@1.2.3", "--ignore-scripts"]),
            ),
            (
                Format::Bun,
                argv(&[
                    "bun",
                    "update",
                    "pkg@1.2.3",
                    "--lockfile-only",
                    "--ignore-scripts",
                ]),
            ),
            (
                Format::Cargo,
                argv(&["cargo", "update", "-p", "pkg", "--precise", "1.2.3"]),
            ),
            (
                Format::Uv,
                argv(&["uv", "lock", "--upgrade-package", "pkg==1.2.3"]),
            ),
            (Format::Go, argv(&["go", "get", "pkg@v1.2.3"])),
        ];
        for (format, expected) in cases {
            assert_eq!(
                command_for(format, "pkg", "1.2.3", false, YarnFlavor::Classic),
                Some(expected),
                "{format:?}"
            );
        }
    }

    #[test]
    fn yarn_classic_never_treats_up_as_a_project_script() {
        // Yarn 1 has no `up`; it would fall through to `yarn run up` and
        // execute a script of that name.
        let classic = command_for(
            Format::Yarn,
            "left-pad",
            "1.0.3",
            false,
            YarnFlavor::Classic,
        )
        .unwrap();
        assert_eq!(classic[1], "upgrade");
        assert!(classic.iter().any(|part| part == "--ignore-scripts"));
        assert!(!classic.iter().any(|part| part == "up"));

        let berry =
            command_for(Format::Yarn, "left-pad", "1.0.3", false, YarnFlavor::Berry).unwrap();
        assert_eq!(berry[1], "up");
        assert!(berry.iter().any(|part| part == "--mode=skip-build"));
    }

    #[test]
    fn yarn_flavor_detection_uses_the_berry_config_file() {
        let dir = std::env::temp_dir().join(format!("depvet-yarn-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let _ = std::fs::remove_file(dir.join(".yarnrc.yml"));
        assert_eq!(YarnFlavor::detect(&dir), YarnFlavor::Classic);
        std::fs::write(dir.join(".yarnrc.yml"), "nodeLinker: node-modules\n").unwrap();
        assert_eq!(YarnFlavor::detect(&dir), YarnFlavor::Berry);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn bun_stays_lockfile_only() {
        let bun =
            command_for(Format::Bun, "left-pad", "1.0.3", false, YarnFlavor::Classic).unwrap();
        assert!(bun.iter().any(|part| part == "--lockfile-only"));
        assert!(bun.iter().any(|part| part == "--ignore-scripts"));
    }

    #[test]
    fn option_shaped_lockfile_values_never_reach_argv() {
        for package in ["-g", "--prefix", "left pad", "left\npad", ""] {
            assert_eq!(
                command_for(Format::Npm, package, "1.0.0", false, YarnFlavor::Classic),
                None,
                "{package:?} must be rejected"
            );
        }
        for version in ["--force", "-1.0.0", "1.0.0 2.0.0", "none", ""] {
            assert_eq!(
                command_for(Format::Npm, "left-pad", version, false, YarnFlavor::Classic),
                None,
                "{version:?} must be rejected"
            );
        }
        assert!(
            command_for(
                Format::Npm,
                "@scope/pkg",
                "1.0.0",
                false,
                YarnFlavor::Classic
            )
            .is_some()
        );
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
            YarnFlavor::Classic,
        );
        assert!(planned.entries.is_empty());
        assert_eq!(planned.skipped.len(), 1);
        assert_eq!(
            planned.skipped[0].reason,
            "gemfile has no lockfile-only update command"
        );
        assert_eq!(
            command_for(Format::Gemfile, "rack", "3.2.9", false, YarnFlavor::Classic),
            None
        );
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
            YarnFlavor::Classic,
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
        let planned = plan(
            Format::Npm,
            &[report("clean", "1.0.0", Vec::new())],
            false,
            YarnFlavor::Classic,
        );
        assert!(planned.entries.is_empty());
        assert!(planned.skipped.is_empty());
    }

    #[test]
    fn one_entry_per_installed_version() {
        // A lockfile can hold two copies of one package; collapsing them would
        // leave the second copy unfixed.
        let planned = plan(
            Format::Npm,
            &[
                report("dup", "1.0.5", vec![upgrade(&["1.0.6"], &["D"])]),
                report("dup", "1.0.0", vec![upgrade(&["1.0.1"], &["D"])]),
            ],
            false,
            YarnFlavor::Classic,
        );
        assert_eq!(planned.entries.len(), 2);
        assert_eq!(planned.entries[0].current, "1.0.0");
        assert_eq!(planned.entries[0].target, "1.0.1");
        assert_eq!(planned.entries[1].current, "1.0.5");
        assert_eq!(planned.entries[1].target, "1.0.6");
    }

    #[test]
    fn the_recommended_version_wins_over_the_lowest_fix() {
        let mut item = upgrade(&["4.17.19", "4.17.21", "4.18.0"], &["GHSA-a", "GHSA-b"]);
        item.recommended = Some("4.18.0".to_string());
        let planned = plan(
            Format::Npm,
            &[report("lodash", "4.17.15", vec![item])],
            false,
            YarnFlavor::Classic,
        );
        assert_eq!(planned.entries.len(), 1);
        assert_eq!(planned.entries[0].target, "4.18.0");
    }

    #[test]
    fn a_typosquat_is_replaced_never_upgraded() {
        let mut item = upgrade(&["2.0.0"], &["GHSA-a"]);
        item.replace_with = Some("cross-env".to_string());
        let planned = plan(
            Format::Npm,
            &[report("crossenv", "0.0.2-security", vec![item])],
            true,
            YarnFlavor::Classic,
        );
        assert!(planned.entries.is_empty(), "{:?}", planned.entries);
        assert_eq!(planned.skipped[0].reason, "replace with cross-env");
    }

    #[test]
    fn missing_advisory_details_are_not_reported_as_no_fix() {
        let mut unknown = upgrade(&[], &[]);
        unknown.fix_unknown = true;
        let planned = plan(
            Format::Npm,
            &[report("mystery", "1.0.0", vec![unknown])],
            false,
            YarnFlavor::Classic,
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
            YarnFlavor::Classic,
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
            YarnFlavor::Classic,
        );
        assert!(planned.entries.is_empty());
        assert_eq!(planned.skipped.len(), 1);
        assert_eq!(
            planned.skipped[0].reason,
            "a major version closes all advisories (pass --major)"
        );
    }
}

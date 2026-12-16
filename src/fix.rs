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
        // Malware is removed, never upgraded. Checked before the upgrade list
        // so a malicious package with nothing to bump still gets the advice;
        // the routed private-name cross-reference does not block a real fix.
        if report
            .findings
            .iter()
            .any(crate::model::Finding::is_confirmed_malicious)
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
            let reason = if format == Format::Yarn && yarn == YarnFlavor::Unknown {
                "yarn version could not be determined safely; run the update manually".to_string()
            } else {
                format!(
                    "{} has no lockfile-only update command",
                    format_name(format)
                )
            };
            skipped.push(Skipped {
                package: report.name.clone(),
                reason,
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

/// Yarn 1 and Yarn 2+ do not share an update command.
///
/// Classic has no `up`: `yarn up` falls through to `yarn run up` and runs a
/// project script of that name. Berry has `up` but runs dependency build
/// scripts unless told not to. A wrong guess is therefore code execution, so
/// detection is conservative and returns `Unknown` when the metadata disagrees
/// or is absent where it matters. `.yarnrc.yml` alone is not proof: a Classic
/// checkout can inherit one from a template.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum YarnFlavor {
    Classic,
    Berry,
    /// Signals conflict or are too thin to run either dialect safely.
    Unknown,
}

impl YarnFlavor {
    pub fn detect(workspace: &std::path::Path) -> Self {
        let Ok(manifest) = manifest_yarn_major(workspace) else {
            return Self::Unknown;
        };
        let Ok(pinned) = yarn_path_major(workspace) else {
            return Self::Unknown;
        };
        let has_config = workspace.join(".yarnrc.yml").is_file();
        if let (Some(from_manifest), Some(from_path)) = (manifest, pinned)
            && from_manifest != from_path
        {
            return Self::Unknown;
        }
        match (manifest.or(pinned), has_config) {
            (Some(1), false) => Self::Classic,
            // Yarn 1 does not write `.yarnrc.yml`; the pair is contradictory.
            (Some(1), true) => Self::Unknown,
            (Some(major), _) if major >= 2 => Self::Berry,
            // Nothing declares a version: yarn's historical default is Classic.
            (None, false) => Self::Classic,
            // `.yarnrc.yml` with no version metadata is ambiguous.
            _ => Self::Unknown,
        }
    }
}

/// The major from `packageManager: "yarn@X.Y.Z"`.
///
/// `Ok(None)` means no yarn declaration; `Err(())` means the field exists but
/// is malformed or names another manager, which is untrustworthy metadata.
fn manifest_yarn_major(workspace: &std::path::Path) -> Result<Option<u32>, ()> {
    let Ok(body) = std::fs::read_to_string(workspace.join("package.json")) else {
        return Ok(None);
    };
    let manifest: serde_json::Value = serde_json::from_str(&body).map_err(|_| ())?;
    let Some(spec) = manifest
        .get("packageManager")
        .and_then(|value| value.as_str())
    else {
        return Ok(None);
    };
    let Some(version) = spec.strip_prefix("yarn@") else {
        return Err(());
    };
    let Some(major) = version
        .split(['.', '-'])
        .next()
        .and_then(|m| m.parse().ok())
    else {
        return Err(());
    };
    Ok(Some(major))
}

/// The major encoded in `.yarnrc.yml`'s `yarnPath`, e.g. `yarn-4.1.0.cjs`.
fn yarn_path_major(workspace: &std::path::Path) -> Result<Option<u32>, ()> {
    let Ok(body) = std::fs::read_to_string(workspace.join(".yarnrc.yml")) else {
        return Ok(None);
    };
    for line in body.lines() {
        let line = line.trim();
        let Some(rest) = line.strip_prefix("yarnPath:") else {
            continue;
        };
        let path = rest.trim().trim_matches(['"', '\'']);
        let file = path.rsplit(['/', '\\']).next().unwrap_or(path);
        let Some(version) = file.strip_prefix("yarn-") else {
            return Err(());
        };
        let Some(major) = version
            .split(['.', '-'])
            .next()
            .and_then(|m| m.parse().ok())
        else {
            return Err(());
        };
        return Ok(Some(major));
    }
    Ok(None)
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
            // Either dialect could run a project script; print manual advice.
            YarnFlavor::Unknown => return None,
        },
        // `--exact` pins package.json; `--lockfile-only` skips node_modules
        // and `--ignore-scripts` skips lifecycle scripts.
        Format::Bun => vec![
            "bun".to_string(),
            "update".to_string(),
            format!("{package}@{version}"),
            "--lockfile-only".to_string(),
            "--ignore-scripts".to_string(),
            "--exact".to_string(),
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
            aliases: Vec::new(),
            findings: Vec::new(),
            scorecard: None,
            license: None,

            notes: Vec::new(),
            offline: false,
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
                    "--exact",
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

    /// A wrong guess between Yarn dialects is project-script execution, so
    /// every ambiguous metadata combination must stay Unknown.
    #[test]
    fn yarn_flavor_detection_is_conservative() {
        let root = std::env::temp_dir().join(format!("depvet-yarn-{}", std::process::id()));
        let case = |name: &str, manifest: Option<&str>, yarnrc: Option<&str>| {
            let dir = root.join(name);
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            if let Some(body) = manifest {
                std::fs::write(dir.join("package.json"), body).unwrap();
            }
            if let Some(body) = yarnrc {
                std::fs::write(dir.join(".yarnrc.yml"), body).unwrap();
            }
            YarnFlavor::detect(&dir)
        };

        // Classic with no configuration file.
        assert_eq!(case("classic", None, None), YarnFlavor::Classic);
        // Classic with a stray .yarnrc.yml is ambiguous, never Berry.
        assert_eq!(
            case("classic-yml", None, Some("nodeLinker: node-modules\n")),
            YarnFlavor::Unknown
        );
        // Berry with .yarnrc.yml and packageManager.
        assert_eq!(
            case(
                "berry",
                Some(r#"{"packageManager":"yarn@4.1.0"}"#),
                Some("nodeLinker: node-modules\n")
            ),
            YarnFlavor::Berry
        );
        // Berry identified through packageManager alone.
        assert_eq!(
            case("berry-pm", Some(r#"{"packageManager":"yarn@4.0.0"}"#), None),
            YarnFlavor::Berry
        );
        // yarnPath pins the major too.
        assert_eq!(
            case(
                "berry-path",
                Some(r#"{"packageManager":"yarn@4.1.0"}"#),
                Some("yarnPath: .yarn/releases/yarn-4.1.0.cjs\n")
            ),
            YarnFlavor::Berry
        );
        // Conflicting packageManager and yarnPath.
        assert_eq!(
            case(
                "conflict",
                Some(r#"{"packageManager":"yarn@1.22.19"}"#),
                Some("yarnPath: .yarn/releases/yarn-4.1.0.cjs\n")
            ),
            YarnFlavor::Unknown
        );
        // Classic metadata with a Berry config file.
        assert_eq!(
            case(
                "conflict-yml",
                Some(r#"{"packageManager":"yarn@1.22.19"}"#),
                Some("nodeLinker: pnp\n")
            ),
            YarnFlavor::Unknown
        );
        // Malformed packageManager, malformed JSON, wrong manager.
        assert_eq!(
            case(
                "malformed",
                Some(r#"{"packageManager":"yarn@latest"}"#),
                Some("yarnPath: .yarn/releases/yarn-4.1.0.cjs\n")
            ),
            YarnFlavor::Unknown
        );
        assert_eq!(
            case(
                "malformed-json",
                Some("not json"),
                Some("nodeLinker: pnp\n")
            ),
            YarnFlavor::Unknown
        );
        assert_eq!(
            case(
                "other-manager",
                Some(r#"{"packageManager":"pnpm@9.0.0"}"#),
                None
            ),
            YarnFlavor::Unknown
        );
        // Missing metadata and no config: Classic is the historical default.
        assert_eq!(case("missing", Some("{}"), None), YarnFlavor::Classic);

        let _ = std::fs::remove_dir_all(&root);
    }

    /// Unknown never yields a command, so `fix --apply` cannot run either
    /// dialect (and Classic cannot treat `up` as a project script).
    #[test]
    fn unknown_yarn_flavor_refuses_to_run_and_explains() {
        assert_eq!(
            command_for(
                Format::Yarn,
                "left-pad",
                "1.0.3",
                false,
                YarnFlavor::Unknown
            ),
            None
        );
        let planned = plan(
            Format::Yarn,
            &[report(
                "left-pad",
                "1.0.0",
                vec![upgrade(&["1.0.3"], &["GHSA-x"])],
            )],
            false,
            YarnFlavor::Unknown,
        );
        assert!(planned.entries.is_empty());
        assert!(
            planned
                .skipped
                .iter()
                .any(|entry| entry.reason.contains("could not be determined safely")),
            "{:?}",
            planned.skipped
        );
    }

    #[test]
    fn bun_stays_lockfile_only() {
        let bun =
            command_for(Format::Bun, "left-pad", "1.0.3", false, YarnFlavor::Classic).unwrap();
        assert!(bun.iter().any(|part| part == "--lockfile-only"));
        assert!(bun.iter().any(|part| part == "--ignore-scripts"));
        assert!(bun.iter().any(|part| part == "--exact"));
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
    fn shell_metacharacters_and_whitespace_never_reach_argv_in_any_format() {
        let formats = [
            Format::Npm,
            Format::Bun,
            Format::Pnpm,
            Format::Yarn,
            Format::Deno,
            Format::Pip,
            Format::Poetry,
            Format::Uv,
            Format::Cargo,
            Format::Go,
            Format::Gemfile,
            Format::NugetLock,
            Format::Composer,
            Format::PubspecLock,
            Format::Gradle,
            Format::MavenTree,
            Format::Pipfile,
            Format::PackagesConfig,
        ];
        let packages = [
            "-g", "--prefix", "left pad", "pkg;rm", "pkg$(x)", "pkg`x`", "pkg|cat", "pkg&",
            "pkg\nx", "pkg'x", "pkg\"x",
        ];
        let versions = [
            "-1.0.0",
            "1.0.0 2.0.0",
            "1.0.0;rm",
            "1.0.0$(x)",
            "1.0.0`x`",
            "1.0.0|cat",
            "1.0.0&",
            "1.0.0\nx",
            "1.0.0'x",
            "1.0.0\"x",
        ];
        for format in formats {
            for package in packages {
                assert_eq!(
                    command_for(format, package, "1.0.0", false, YarnFlavor::Berry),
                    None,
                    "{format:?} accepted package {package:?}"
                );
            }
            for version in versions {
                assert_eq!(
                    command_for(format, "pkg", version, false, YarnFlavor::Berry),
                    None,
                    "{format:?} accepted version {version:?}"
                );
            }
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

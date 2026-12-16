//! `dep-vet outdated`: compare every locked version with the latest release
//! its registry publishes.
//!
//! A report, never a finding: nothing here feeds a signal or a verdict. Each
//! package's metadata is fetched once, and the latest version comes out of that
//! same response, so there is no second lookup.
//!
//! Missing data is `not checked`, never `current`: an unreadable registry, a
//! registry that reports no latest tag, or an OSV outage is printed as such.

use std::cmp::Ordering;
use std::io::IsTerminal as _;
use std::path::Path;
use std::sync::Arc;

use dep_vet::composer::ComposerClient;
use dep_vet::crates::CratesClient;
use dep_vet::go::GoClient;
use dep_vet::http::HttpClient;
use dep_vet::jsr::JsrClient;
use dep_vet::lockfile::{self, LockContents, LockedPackage};
use dep_vet::maven::MavenClient;
use dep_vet::model::{Ecosystem, LockFetchError, PackageSpec, TOOL_ERROR_EXIT_CODE};
use dep_vet::nuget::NugetClient;
use dep_vet::osv::{AdvisoryList, OsvClient, OsvQuery};
use dep_vet::pubdev::PubDevClient;
use dep_vet::pypi::PypiClient;
use dep_vet::registries::Router;
use dep_vet::registry::{PackageMeta, RegistryClient};
use dep_vet::rubygems::GemClient;
use dep_vet::version::compare_versions;

use crate::commands::audit::{AUDIT_BUDGET, skipped_errors, spec_for};
use crate::commands::output::{emit, human};

/// How far behind the latest release a locked version is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Bump {
    Patch,
    Minor,
    Major,
}

impl Bump {
    pub fn label(self) -> &'static str {
        match self {
            Self::Patch => "patch",
            Self::Minor => "minor",
            Self::Major => "major",
        }
    }
}

/// One lockfile entry, as the table shows it.
#[derive(Debug, Clone, serde::Serialize)]
pub struct Row {
    pub ecosystem: Ecosystem,
    pub name: String,
    pub current: String,
    /// `None` means not checked, never current.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latest: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bump: Option<Bump>,
    pub outdated: bool,
    pub vulnerable: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub advisories: Vec<String>,
    /// The version that closes every advisory, kept separate from `latest`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub advisory_fix: Option<String>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub fix_unknown: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deprecated: Option<String>,
    /// Why a column is empty. Empty means every column was checked.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub not_checked: Vec<String>,
}

pub struct OutdatedReport {
    pub lockfile: String,
    pub rows: Vec<Row>,
    pub errors: Vec<LockFetchError>,
    pub notes: Vec<String>,
}

impl OutdatedReport {
    pub fn outdated(&self) -> usize {
        self.rows.iter().filter(|row| row.outdated).count()
    }

    pub fn vulnerable(&self) -> usize {
        self.rows.iter().filter(|row| row.vulnerable).count()
    }

    pub fn not_checked(&self) -> usize {
        self.rows
            .iter()
            .filter(|row| !row.not_checked.is_empty())
            .count()
    }

    /// `--check` is the only mode with a freshness verdict: 1 when something
    /// is behind, 3 when the answer cannot be known. Without it the report
    /// succeeds unless the lockfile or a package could not be read.
    pub fn exit_code(&self, check: bool) -> u8 {
        if !self.errors.is_empty() {
            return TOOL_ERROR_EXIT_CODE;
        }
        if dep_vet::http::offline_from_env()
            && self.rows.iter().any(|row| {
                row.not_checked
                    .iter()
                    .any(|note| note == "advisories: source unavailable")
            })
        {
            return TOOL_ERROR_EXIT_CODE;
        }
        if !check {
            return 0;
        }
        // "Could not check" outranks "outdated": one unknown package makes
        // the verdict incomplete even when another row is behind.
        if self.rows.iter().any(|row| row.latest.is_none()) {
            return TOOL_ERROR_EXIT_CODE;
        }
        if self.rows.iter().any(|row| row.outdated) {
            return 1;
        }
        0
    }
}

/// The major/minor/patch class of a move forward, or `None` when `latest` is
/// not above `current` (or has no numbers to compare).
pub fn bump_class(current: &str, latest: &str) -> Option<Bump> {
    if compare_versions(latest, current) != Ordering::Greater {
        return None;
    }
    let current = segments(current);
    let latest = segments(latest);
    match (current.first(), latest.first()) {
        (Some(left), Some(right)) if left != right => Some(Bump::Major),
        (Some(_), Some(_)) => match (current.get(1), latest.get(1)) {
            (Some(left), Some(right)) if left != right => Some(Bump::Minor),
            _ => Some(Bump::Patch),
        },
        _ => None,
    }
}

/// Leading numeric segments, ignoring a `v` prefix, a PyPI epoch and any
/// prerelease tail.
fn segments(version: &str) -> Vec<u64> {
    let trimmed = version.trim();
    let without_v = trimmed.strip_prefix(['v', 'V']).unwrap_or(trimmed);
    let after_epoch = without_v
        .rsplit_once('!')
        .map(|(_, rest)| rest)
        .unwrap_or(without_v);
    after_epoch
        .split(|character: char| !character.is_ascii_digit())
        .filter(|part| !part.is_empty())
        .take(3)
        .map(|part| part.parse().unwrap_or(0))
        .collect()
}

/// The one version that closes every advisory: the highest of each advisory's
/// own lowest fixed version above `current`, exactly as the audit's upgrade
/// advice computes it. `fix_unknown` means an advisory could not be read, so
/// its fix is unknown rather than absent.
fn advisory_fix(current: &str, list: &AdvisoryList, routed: bool) -> (Option<String>, bool) {
    let mut recommended: Option<String> = None;
    let mut fix_unknown = false;
    let mut every_fixed = true;
    for advisory in &list.advisories {
        // Malware is removed, never upgraded: its "fix" is the same package.
        // On a routed private name it is only a public-name cross-reference.
        if advisory.is_malicious() {
            if !routed {
                every_fixed = false;
            }
            continue;
        }
        if advisory.details_missing {
            fix_unknown = true;
            every_fixed = false;
            continue;
        }
        let mut above: Vec<&String> = advisory
            .fixed_versions
            .iter()
            .filter(|version| compare_versions(version, current).is_gt())
            .collect();
        above.sort_by(|left, right| compare_versions(left, right));
        let Some(first) = above.first() else {
            // An advisory with no usable fix means no single version closes
            // every advisory; a partial fix must not be reported as combined.
            every_fixed = false;
            continue;
        };
        if recommended
            .as_ref()
            .is_none_or(|known| compare_versions(first, known).is_gt())
        {
            recommended = Some((*first).clone());
        }
    }
    (if every_fixed { recommended } else { None }, fix_unknown)
}

/// Advisory ids that count as this package's own vulnerabilities, and whether
/// a routed private name only cross-referenced a public MAL record.
fn confirmed_advisory_ids(list: &AdvisoryList, routed: bool) -> (Vec<String>, bool) {
    let mut ids = Vec::new();
    let mut cross_referenced = false;
    for item in &list.advisories {
        if item.is_malicious() && routed {
            cross_referenced = true;
            continue;
        }
        ids.push(item.id.clone());
    }
    (ids, cross_referenced)
}

fn comparison_version(ecosystem: Ecosystem, current: &str) -> String {
    if ecosystem == Ecosystem::RubyGems {
        // Gemfile.lock records `number-platform`; compare the registry number.
        dep_vet::rubygems::osv_version(current).to_string()
    } else {
        current.to_string()
    }
}

impl Row {
    fn build(
        ecosystem: Ecosystem,
        package: &LockedPackage,
        meta: Option<&PackageMeta>,
        advisories: Option<&AdvisoryList>,
        advisory_note: Option<&str>,
    ) -> Self {
        let latest = meta.and_then(|meta| meta.latest_version.clone());
        let compared_current = comparison_version(ecosystem, &package.version);
        let bump = latest
            .as_deref()
            .and_then(|latest| bump_class(&compared_current, latest));
        let outdated = latest
            .as_deref()
            .is_some_and(|latest| compare_versions(latest, &compared_current).is_gt());
        let deprecated = meta.and_then(|meta| meta.deprecated.clone());
        let routed = meta.is_some_and(|meta| meta.routed);

        let mut not_checked = Vec::new();
        if meta.is_none() {
            not_checked.push("latest: metadata could not be read".to_string());
        } else if latest.is_none() {
            not_checked.push("latest: the registry did not report it".to_string());
        }

        let mut advisory_ids = Vec::new();
        let mut fix = None;
        let mut fix_unknown = false;
        match advisories {
            Some(list) => {
                let (ids, cross_referenced) = confirmed_advisory_ids(list, routed);
                advisory_ids = ids;
                if cross_referenced {
                    not_checked.push(
                        "advisories: a public MAL record matches this private name but may \
                         describe a different package"
                            .to_string(),
                    );
                }
                let (recommended, unknown) = advisory_fix(&compared_current, list, routed);
                fix = recommended;
                fix_unknown = unknown;
                if fix_unknown {
                    not_checked.push("advisory fix: advisory details unavailable".to_string());
                }
                if list.hidden > 0 {
                    not_checked.push(format!("advisories: {} past the per-run cap", list.hidden));
                }
                if let Some(age) = list.stale_seconds {
                    not_checked.push(format!("advisories: served from a {age}s old cache"));
                }
            }
            None => {
                if let Some(note) = advisory_note {
                    not_checked.push(note.to_string());
                }
            }
        }

        Self {
            ecosystem,
            name: package.name.clone(),
            current: package.version.clone(),
            latest,
            bump,
            outdated,
            vulnerable: !advisory_ids.is_empty(),
            advisories: advisory_ids,
            advisory_fix: fix,
            fix_unknown,
            deprecated,
            not_checked,
        }
    }
}

/// Vulnerable first, then simply outdated, then by name: the row that needs a
/// decision leads.
fn sort_rows(rows: &mut [Row]) {
    rows.sort_by(|left, right| {
        right
            .vulnerable
            .cmp(&left.vulnerable)
            .then_with(|| right.outdated.cmp(&left.outdated))
            .then_with(|| left.name.cmp(&right.name))
            .then_with(|| compare_versions(&left.current, &right.current))
    });
}

/// One fetch per locked package, through the registry clients the audit uses.
struct Clients {
    registry: RegistryClient,
    pypi: PypiClient,
    crates: CratesClient,
    go: GoClient,
    jsr: JsrClient,
    gems: GemClient,
    nuget: NugetClient,
    maven: MavenClient,
    composer: ComposerClient,
    pubdev: PubDevClient,
}

impl Clients {
    fn new(
        http: &Arc<HttpClient>,
        router: &Router,
        npm_default: Option<String>,
        pypi_simple: Vec<String>,
    ) -> Self {
        Self {
            registry: RegistryClient::from_env_with_default(Arc::clone(http), npm_default)
                .with_router(router.clone()),
            pypi: PypiClient::from_env(Arc::clone(http))
                .with_router(router.clone())
                .with_simple_bases(pypi_simple),
            crates: CratesClient::from_env(Arc::clone(http)),
            go: GoClient::from_env(Arc::clone(http)),
            jsr: JsrClient::from_env(Arc::clone(http)),
            gems: GemClient::from_env(Arc::clone(http)),
            nuget: NugetClient::from_env(Arc::clone(http)),
            maven: MavenClient::from_env(Arc::clone(http)),
            composer: ComposerClient::from_env(Arc::clone(http)),
            pubdev: PubDevClient::from_env(Arc::clone(http)),
        }
    }

    fn fetch(&self, ecosystem: Ecosystem, spec: &PackageSpec) -> Result<PackageMeta, String> {
        match ecosystem {
            Ecosystem::Npm => self.registry.fetch(spec).map_err(|error| error.to_string()),
            Ecosystem::Pypi => self.pypi.fetch(spec).map_err(|error| error.to_string()),
            Ecosystem::CratesIo => self.crates.fetch(spec).map_err(|error| error.to_string()),
            Ecosystem::Go => self.go.fetch(spec).map_err(|error| error.to_string()),
            Ecosystem::Jsr => self.jsr.fetch(spec).map_err(|error| error.to_string()),
            Ecosystem::RubyGems => self.gems.fetch(spec).map_err(|error| error.to_string()),
            Ecosystem::NuGet => self.nuget.fetch(spec).map_err(|error| error.to_string()),
            Ecosystem::Maven => self.maven.fetch(spec).map_err(|error| error.to_string()),
            Ecosystem::Composer => self.composer.fetch(spec).map_err(|error| error.to_string()),
            Ecosystem::Pub => self.pubdev.fetch(spec).map_err(|error| error.to_string()),
        }
    }
}

/// One lockfile entry and where its advisory answer comes from.
struct Entry {
    ecosystem: Ecosystem,
    package: LockedPackage,
    spec: Result<PackageSpec, String>,
    /// Index into the OSV batch, when this entry has an advisory source.
    query: Option<usize>,
}

fn entries(ecosystem: Ecosystem, contents: &LockContents) -> (Vec<Entry>, Vec<OsvQuery>) {
    let mut entries = Vec::new();
    let mut queries = Vec::new();
    let mut push = |ecosystem: Ecosystem, package: &LockedPackage| {
        let spec =
            spec_for(ecosystem, &package.name, &package.version).map_err(|error| error.to_string());
        let query = match &spec {
            // JSR has no advisory source; `audit` does not ask OSV for it either.
            Ok(item) if ecosystem != Ecosystem::Jsr => {
                queries.push(OsvQuery {
                    ecosystem,
                    name: item.name.clone(),
                    version: if ecosystem == Ecosystem::RubyGems {
                        // Gemfile.lock records `number-platform`; OSV keys
                        // gems by the registry number.
                        dep_vet::rubygems::osv_version(&package.version).to_string()
                    } else {
                        package.version.clone()
                    },
                });
                Some(queries.len() - 1)
            }
            _ => None,
        };
        entries.push(Entry {
            ecosystem,
            package: package.clone(),
            spec,
            query,
        });
    };
    for package in &contents.packages {
        push(ecosystem, package);
    }
    for package in &contents.jsr {
        push(Ecosystem::Jsr, package);
    }
    (entries, queries)
}

fn compare(
    clients: &Clients,
    osv: &OsvClient,
    ecosystem: Ecosystem,
    contents: &LockContents,
    allow_progress: bool,
    jobs: usize,
) -> OutdatedReport {
    let (entries, queries) = entries(ecosystem, contents);
    let draw = allow_progress
        && dep_vet::progress::should_draw(
            std::io::stderr().is_terminal(),
            std::env::var_os("CI").is_some(),
            std::env::var("TERM").is_ok_and(|term| term == "dumb"),
        );
    let mut progress = dep_vet::progress::Progress::new(entries.len(), draw);

    // The advisory batch and the metadata fetches are independent, so they run
    // together, exactly as the audit runs its pre-phases.
    let (outcomes, lists) = std::thread::scope(|scope| {
        let advisories = scope.spawn(|| osv.query_batch(&queries));
        let outcomes = dep_vet::pool::run(
            entries.len(),
            jobs,
            |index| {
                let entry = &entries[index];
                match &entry.spec {
                    Ok(spec) => clients.fetch(entry.ecosystem, spec),
                    Err(error) => Err(error.clone()),
                }
            },
            || progress.advance(),
        );
        drop(progress);
        (outcomes, advisories.join().unwrap_or_default())
    });

    let mut errors = skipped_errors(contents);
    let mut rows = Vec::with_capacity(entries.len());
    for (index, outcome) in outcomes.into_iter().enumerate() {
        let entry = &entries[index];
        let meta = match outcome {
            Some(Ok(meta)) => Some(meta),
            Some(Err(message)) => {
                errors.push(LockFetchError {
                    package: entry.package.spec(),
                    message,
                });
                None
            }
            None => {
                errors.push(LockFetchError {
                    package: entry.package.spec(),
                    message: "outdated worker panicked".to_string(),
                });
                None
            }
        };
        let advisories = entry
            .query
            .and_then(|index| lists.get(index))
            .and_then(Option::as_ref);
        let advisory_note = match (entry.ecosystem, entry.query, advisories) {
            // No source covers JSR; that is coverage, not an outage.
            (Ecosystem::Jsr, _, _) => None,
            (_, Some(_), None) => Some("advisories: source unavailable"),
            _ => None,
        };
        rows.push(Row::build(
            entry.ecosystem,
            &entry.package,
            meta.as_ref(),
            advisories,
            advisory_note,
        ));
    }
    sort_rows(&mut rows);
    OutdatedReport {
        lockfile: String::new(),
        rows,
        errors,
        notes: contents.notes.clone(),
    }
}

/// The network wiring `main` already built: the shared agent, the registry
/// routing, and the two discovered defaults the audit clients also use.
pub struct Environment<'a> {
    pub http: &'a Arc<HttpClient>,
    pub router: &'a Router,
    pub npm_default: Option<String>,
    pub pypi_simple: Vec<String>,
}

pub fn run(
    environment: Environment<'_>,
    path: &Path,
    check: bool,
    json: bool,
    jobs: usize,
    cli: &dep_vet::cli::Cli,
) -> anyhow::Result<u8> {
    let clients = Clients::new(
        environment.http,
        environment.router,
        environment.npm_default,
        environment.pypi_simple,
    );
    let osv = OsvClient::from_env(Arc::clone(environment.http));
    environment.http.start_deadline(AUDIT_BUDGET);
    let format = lockfile::detect_existing(path)?;
    let contents = lockfile::read(path)?;
    let mut report = compare(&clients, &osv, format.ecosystem(), &contents, !json, jobs);
    report.lockfile = path.display().to_string();
    let output = if json {
        render_json(&report, check)?
    } else {
        human(cli, render_human(&report))
    };
    emit(&output, report.exit_code(check))
}

pub fn render_json(report: &OutdatedReport, check: bool) -> anyhow::Result<String> {
    Ok(serde_json::to_string_pretty(&serde_json::json!({
        "kind": "outdated",
        "lockfile": report.lockfile,
        "packages": report.rows,
        "errors": report.errors,
        "notes": report.notes,
        "counts": {
            "packages": report.rows.len(),
            "outdated": report.outdated(),
            "vulnerable": report.vulnerable(),
            "not_checked": report.not_checked(),
        },
        "exit_code": report.exit_code(check),
    }))?)
}

fn row_line(row: &Row) -> String {
    let marker = if row.vulnerable {
        "!"
    } else if row.not_checked.is_empty() {
        " "
    } else {
        "?"
    };
    let latest = row.latest.as_deref().unwrap_or("not checked");
    let bump = row.bump.map(Bump::label).unwrap_or("-");
    let fix = match (&row.advisory_fix, row.fix_unknown) {
        (Some(version), _) => version.as_str(),
        (None, true) => "unknown",
        (None, false) => "",
    };
    format!(
        "  {marker} {:<28} {:<14} -> {:<14} {:<6} {fix}\n",
        row.name, row.current, latest, bump
    )
}

pub fn render_human(report: &OutdatedReport) -> String {
    let mut out = format!("{} (outdated)\n", report.lockfile);
    if !report.rows.is_empty() {
        out.push_str(&format!(
            "\n  {} {:<28} {:<14}    {:<14} {:<6} {}\n",
            " ", "PACKAGE", "CURRENT", "LATEST", "BUMP", "FIXED"
        ));
        for row in &report.rows {
            out.push_str(&row_line(row));
            if let Some(reason) = &row.deprecated {
                out.push_str(&format!("      deprecated: {reason}\n"));
            }
            for note in &row.not_checked {
                out.push_str(&format!("      not checked: {note}\n"));
            }
        }
    }
    out.push('\n');
    if !report.rows.is_empty() {
        out.push_str(&format!(
            "  {} package(s): {} outdated, {} vulnerable, {} not checked\n",
            report.rows.len(),
            report.outdated(),
            report.vulnerable(),
            report.not_checked()
        ));
    }
    if !report.errors.is_empty() {
        out.push_str("  could not check:\n");
        for error in &report.errors {
            out.push_str(&format!("    {}: {}\n", error.package, error.message));
        }
    }
    for note in &report.notes {
        out.push_str(&format!("  note: {note}\n"));
    }
    if report.rows.is_empty() && report.errors.is_empty() {
        out.push_str("  the lockfile has no packages\n");
    } else if report.outdated() == 0 && report.not_checked() == 0 && report.errors.is_empty() {
        out.push_str("  everything is up to date\n");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use dep_vet::model::Severity;
    use dep_vet::osv::Advisory;

    fn advisory(id: &str, fixed: &[&str], details_missing: bool) -> Advisory {
        Advisory {
            id: id.to_string(),
            summary: String::new(),
            severity: Severity::Warn,
            aliases: Vec::new(),
            url: format!("https://osv.dev/vulnerability/{id}"),
            fixed_versions: fixed.iter().map(|version| version.to_string()).collect(),
            details_missing,
            epss: None,
            kev: None,
        }
    }

    fn row(name: &str, current: &str, latest: Option<&str>, vulnerable: bool) -> Row {
        Row {
            ecosystem: Ecosystem::Npm,
            name: name.to_string(),
            current: current.to_string(),
            latest: latest.map(str::to_string),
            bump: latest.and_then(|latest| bump_class(current, latest)),
            outdated: latest.is_some_and(|latest| compare_versions(latest, current).is_gt()),
            vulnerable,
            advisories: Vec::new(),
            advisory_fix: None,
            fix_unknown: false,
            deprecated: None,
            not_checked: Vec::new(),
        }
    }

    fn report(rows: Vec<Row>, errors: Vec<LockFetchError>) -> OutdatedReport {
        OutdatedReport {
            lockfile: "package-lock.json".to_string(),
            rows,
            errors,
            notes: Vec::new(),
        }
    }

    #[test]
    fn bump_classes_follow_the_numbers_not_the_string_length() {
        assert_eq!(bump_class("1.2.3", "1.2.4"), Some(Bump::Patch));
        assert_eq!(bump_class("1.9.0", "1.10.0"), Some(Bump::Minor));
        assert_eq!(bump_class("1.2.3", "2.0.0"), Some(Bump::Major));
        assert_eq!(bump_class("v1.9.1", "v2.0.0"), Some(Bump::Major));
        assert_eq!(bump_class("0.9.0", "0.10.0"), Some(Bump::Minor));
        // Downhill or equal is not a bump, and neither is a version with no
        // numbers to compare.
        assert_eq!(bump_class("1.2.3", "1.2.3"), None);
        assert_eq!(bump_class("2.0.0", "1.9.0"), None);
        assert_eq!(bump_class("1.0.0", "next"), None);
    }

    #[test]
    fn the_advisory_fix_is_the_version_that_closes_every_advisory() {
        let list = AdvisoryList {
            advisories: vec![
                advisory("GHSA-a", &["1.0.5", "2.0.0"], false),
                advisory("GHSA-b", &["1.0.7"], false),
            ],
            ..AdvisoryList::default()
        };
        let (fix, unknown) = advisory_fix("1.0.0", &list, false);
        assert_eq!(fix.as_deref(), Some("1.0.7"));
        assert!(!unknown);
    }

    #[test]
    fn a_partial_fix_is_not_reported_as_a_combined_fix() {
        let list = AdvisoryList {
            advisories: vec![
                advisory("GHSA-a", &["1.0.5"], false),
                advisory("GHSA-b", &[], false),
            ],
            ..AdvisoryList::default()
        };
        assert_eq!(advisory_fix("1.0.0", &list, false), (None, false));
        let unknown = AdvisoryList {
            advisories: vec![
                advisory("GHSA-a", &["1.0.5"], false),
                advisory("GHSA-b", &[], true),
            ],
            ..AdvisoryList::default()
        };
        assert_eq!(advisory_fix("1.0.0", &unknown, false), (None, true));
    }

    #[test]
    fn a_malicious_companion_suppresses_a_combined_fix_except_on_a_routed_name() {
        let list = AdvisoryList {
            advisories: vec![
                advisory("MAL-2024-1", &["9.9.9"], false),
                advisory("GHSA-a", &["1.0.5"], false),
            ],
            ..AdvisoryList::default()
        };
        assert_eq!(advisory_fix("1.0.0", &list, false), (None, false));
        assert_eq!(
            advisory_fix("1.0.0", &list, true),
            (Some("1.0.5".to_string()), false)
        );
    }

    #[test]
    fn an_unreadable_advisory_is_unknown_never_no_fix() {
        let list = AdvisoryList {
            advisories: vec![advisory("GHSA-a", &[], true)],
            ..AdvisoryList::default()
        };
        let (fix, unknown) = advisory_fix("1.0.0", &list, false);
        assert_eq!(fix, None);
        assert!(unknown);
    }

    #[test]
    fn malware_gets_no_upgrade() {
        let list = AdvisoryList {
            advisories: vec![advisory("MAL-2024-1", &["9.9.9"], false)],
            ..AdvisoryList::default()
        };
        assert_eq!(advisory_fix("1.0.0", &list, false), (None, false));
        assert_eq!(
            advisory_fix("1.0.0", &list, true),
            (None, false),
            "a routed MAL-only record is ignored"
        );
    }

    #[test]
    fn rows_sort_vulnerable_then_outdated_then_by_name() {
        let mut rows = vec![
            row("current", "1.0.0", Some("1.0.0"), false),
            row("outdated", "1.0.0", Some("1.1.0"), false),
            row("vulnerable", "1.0.0", Some("1.0.0"), true),
            row("unchecked", "1.0.0", None, false),
        ];
        sort_rows(&mut rows);
        let names: Vec<&str> = rows.iter().map(|row| row.name.as_str()).collect();
        assert_eq!(
            names,
            vec!["vulnerable", "outdated", "current", "unchecked"]
        );
    }

    #[test]
    fn check_exits_one_only_when_something_is_behind() {
        let behind = report(vec![row("a", "1.0.0", Some("1.1.0"), false)], Vec::new());
        assert_eq!(behind.exit_code(true), 1);
        assert_eq!(behind.exit_code(false), 0);

        let current = report(vec![row("a", "1.0.0", Some("1.0.0"), false)], Vec::new());
        assert_eq!(current.exit_code(true), 0);
    }

    #[test]
    fn an_unknown_latest_is_not_an_up_to_date_answer() {
        let unknown = report(vec![row("a", "1.0.0", None, false)], Vec::new());
        assert_eq!(unknown.exit_code(true), TOOL_ERROR_EXIT_CODE);
        assert_eq!(unknown.exit_code(false), 0);
    }

    #[test]
    fn an_unknown_latest_outranks_an_outdated_row() {
        let mixed = report(
            vec![
                row("behind", "1.0.0", Some("1.1.0"), false),
                row("unknown", "1.0.0", None, false),
            ],
            Vec::new(),
        );
        assert_eq!(mixed.exit_code(true), TOOL_ERROR_EXIT_CODE);
    }

    #[test]
    fn a_platform_gem_version_compares_its_release_number() {
        assert_eq!(
            comparison_version(Ecosystem::RubyGems, "1.2.3-x86_64-linux"),
            "1.2.3"
        );
        assert_eq!(bump_class("1.2.3", "1.2.3"), None);
    }

    #[test]
    fn a_public_mal_record_does_not_mark_a_routed_name_vulnerable() {
        let list = AdvisoryList {
            advisories: vec![advisory("MAL-2024-1", &[], false)],
            ..AdvisoryList::default()
        };
        let (ids, cross) = confirmed_advisory_ids(&list, true);
        assert!(ids.is_empty(), "{ids:?}");
        assert!(cross);
        let (ids, cross) = confirmed_advisory_ids(&list, false);
        assert_eq!(ids, vec!["MAL-2024-1".to_string()]);
        assert!(!cross);
    }

    #[test]
    fn a_stale_advisory_cache_is_reported_as_not_checked() {
        let package = LockedPackage::new("demo", "1.0.0");
        let list = AdvisoryList {
            stale_seconds: Some(900),
            ..AdvisoryList::default()
        };
        let row = Row::build(Ecosystem::Npm, &package, None, Some(&list), None);
        assert!(
            row.not_checked
                .iter()
                .any(|note| note.contains("old cache")),
            "{:?}",
            row.not_checked
        );
    }

    #[test]
    fn a_fetch_failure_is_exit_three_even_without_check() {
        let failed = report(
            Vec::new(),
            vec![LockFetchError {
                package: "a@1.0.0".to_string(),
                message: "registry 404".to_string(),
            }],
        );
        assert_eq!(failed.exit_code(false), TOOL_ERROR_EXIT_CODE);
        assert_eq!(failed.exit_code(true), TOOL_ERROR_EXIT_CODE);
    }

    #[test]
    fn the_table_says_not_checked_instead_of_quietly_reading_current() {
        let mut unchecked = row("mystery", "1.0.0", None, false);
        unchecked
            .not_checked
            .push("latest: the registry did not report it".to_string());
        let text = render_human(&report(vec![unchecked], Vec::new()));
        assert!(text.contains("not checked"), "{text}");
        assert!(!text.contains("up to date"), "{text}");
        assert!(text.contains("mystery"), "{text}");
        assert!(text.contains("-> not checked"), "{text}");
    }

    #[test]
    fn an_old_latest_is_not_a_bump() {
        let text = render_human(&report(
            vec![row("pinned", "2.0.0", Some("1.9.0"), false)],
            Vec::new(),
        ));
        assert!(text.contains("2.0.0"), "{text}");
        assert!(!text.contains("major"), "{text}");
    }
}

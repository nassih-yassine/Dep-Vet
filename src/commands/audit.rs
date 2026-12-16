//! The audit pipeline: per-package intent, the ordered worker pool, and the
//! differential lockfile report shared by `lock`, `watch`, and MCP.

use std::io::{self, IsTerminal as _};

use anyhow::Context as _;

use crate::commands::output::{emit, human, now_seconds, use_color};
use dep_vet::auditor::{Auditor, Pre};
use dep_vet::cli::Cli;
use dep_vet::cli::OutputFormat;
use dep_vet::lockfile;
use dep_vet::model::{
    AuditReport, Ecosystem, LockFetchError, LockReport, PackageReport, PackageSpec, WorkspaceReport,
};
use dep_vet::report::{
    render_audit_human_full, render_audit_json_with, render_manifest_human_full,
    render_manifest_json_with, render_workspace_human_full, render_workspace_json_with,
};

pub fn audit_intent(
    auditor: &Auditor,
    ecosystem: Ecosystem,
    spec: &PackageSpec,
    now: i64,
) -> Result<PackageReport, String> {
    let result: Result<PackageReport, String> = match ecosystem {
        Ecosystem::Npm => auditor
            .audit_npm(spec, &[], now, None)
            .map_err(|error| error.to_string()),
        Ecosystem::Pypi => auditor
            .audit_pypi(spec, now, None)
            .map_err(|error| error.to_string()),
        Ecosystem::CratesIo => auditor
            .audit_crates(spec, now, None)
            .map_err(|error| error.to_string()),
        Ecosystem::Go => auditor
            .audit_go(spec, now, None)
            .map_err(|error| error.to_string()),
        Ecosystem::Jsr => auditor
            .audit_jsr(spec, now, None)
            .map_err(|error| error.to_string()),
        Ecosystem::RubyGems => auditor
            .audit_gem(spec, now, None)
            .map_err(|error| error.to_string()),
        Ecosystem::NuGet => auditor
            .audit_nuget(spec, now, None)
            .map_err(|error| error.to_string()),
        Ecosystem::Maven => auditor
            .audit_maven(spec, now, None)
            .map_err(|error| error.to_string()),
        Ecosystem::Composer => auditor
            .audit_composer(spec, now, None)
            .map_err(|error| error.to_string()),
        Ecosystem::Pub => auditor
            .audit_pub(spec, now, None)
            .map_err(|error| error.to_string()),
    };
    result
}

pub fn audit_specs(
    auditor: &Auditor,
    allowlist: &dep_vet::allowlist::Allowlist,
    parsed: &dep_vet::intent::ParseOutcome,
    jobs: usize,
) -> (Vec<PackageReport>, Vec<String>) {
    auditor.start_deadline(AUDIT_BUDGET);
    let specs: Vec<(Ecosystem, PackageSpec)> = parsed
        .intents
        .iter()
        .flat_map(|intent| {
            intent
                .specs
                .iter()
                .cloned()
                .map(move |spec| (intent.ecosystem, spec))
        })
        .collect();
    let now = now_seconds();
    let mut packages = Vec::new();
    let mut errors = Vec::new();
    let outcomes = dep_vet::pool::run(
        specs.len(),
        jobs,
        |index| {
            let (ecosystem, spec) = &specs[index];
            audit_intent(auditor, *ecosystem, spec, now)
        },
        || {},
    );
    for outcome in outcomes {
        match outcome {
            Some(Ok(report)) => packages.push(report),
            Some(Err(error)) => errors.push(error),
            None => errors.push("audit worker panicked".to_string()),
        }
    }
    for report in &mut packages {
        allowlist.apply_at(report, now);
    }
    (packages, errors)
}

/// Where the report goes and in what shape.
pub struct Output<'a> {
    pub format: OutputFormat,
    pub destination: Option<&'a std::path::Path>,
}

/// Which baseline to read, and which to write.
pub struct BaselineArgs<'a> {
    pub read: Option<&'a std::path::Path>,
    pub write: Option<&'a std::path::Path>,
}

/// One end-to-end budget for network work in an audit. A complete run on a
/// large lockfile normally finishes well inside it; the cap is there so a
/// hanging registry becomes "could not check" instead of an indefinite wait.
pub const AUDIT_BUDGET: std::time::Duration = std::time::Duration::from_secs(120);

#[allow(clippy::too_many_arguments)]
pub fn run_audit(
    auditor: &Auditor,
    allowlist: &dep_vet::allowlist::Allowlist,
    path: &std::path::Path,
    output_options: Output<'_>,
    baseline_args: BaselineArgs<'_>,
    cli: &Cli,
    jobs: usize,
    include_vendored: bool,
) -> anyhow::Result<u8> {
    if path.is_dir() {
        return run_workspace_audit(
            auditor,
            allowlist,
            path,
            output_options,
            baseline_args,
            cli,
            jobs,
            include_vendored,
        );
    }
    run_single_file_audit(
        auditor,
        allowlist,
        path,
        output_options,
        baseline_args,
        cli,
        jobs,
    )
}

/// Audit one lockfile or manifest without ever dispatching to workspace
/// discovery. `watch` uses this explicitly so a path replaced by a directory
/// cannot expand its scope.
pub fn run_single_file_audit(
    auditor: &Auditor,
    allowlist: &dep_vet::allowlist::Allowlist,
    path: &std::path::Path,
    output_options: Output<'_>,
    baseline_args: BaselineArgs<'_>,
    cli: &Cli,
    jobs: usize,
) -> anyhow::Result<u8> {
    let format = output_options.format;
    let destination = output_options.destination;
    let baseline_path = baseline_args.read;
    let write_baseline = baseline_args.write;
    let manifest = is_manifest_path(path)?;
    let mut report = if manifest {
        audit_manifest_report(auditor, allowlist, path, jobs)?
    } else {
        audit_report(auditor, allowlist, path, jobs)?
    };
    let now = now_seconds();
    if let Some(destination) = destination {
        crate::commands::output::validate_report_destination(path, destination)?;
    }
    if let Some(record) = write_baseline {
        let snapshot = dep_vet::baseline::Baseline::from_reports(&report.packages, now);
        let target = dep_vet::baseline::resolve(path, record);
        crate::commands::output::ensure_distinct(path, &target)?;
        std::fs::write(&target, format!("{}\n", snapshot.to_json()))
            .with_context(|| format!("writing {}", target.display()))?;
        report.notes.push(format!(
            "baseline written to {} ({} finding(s))",
            target.display(),
            snapshot.entries.len()
        ));
    }
    if let Some(known) = baseline_path {
        let target = dep_vet::baseline::resolve(path, known);
        let baseline = dep_vet::baseline::Baseline::load(&target)?;
        if let Some(note) = baseline_review_note(baseline.created, now, &target) {
            report.notes.push(note);
        }
        let mut suppressed = 0;
        for package in &mut report.packages {
            suppressed += baseline.apply(package);
        }
        if suppressed > 0 {
            report.notes.push(format!(
                "{suppressed} finding(s) accepted by {}",
                target.display()
            ));
        }
    }
    let fail_on = cli.fail_threshold();
    let output = match format {
        OutputFormat::Human => {
            // A report written to a file outlives the terminal; ANSI escapes
            // there corrupt grep/less and archived output.
            let color = use_color(cli) && destination.is_none();
            let rendered = if manifest {
                render_manifest_human_full(&report, color, fail_on, cli.verbose)
            } else {
                render_audit_human_full(&report, color, fail_on, cli.verbose)
            };
            human(cli, rendered)
        }
        OutputFormat::Json => {
            if manifest {
                render_manifest_json_with(&report, fail_on)?
            } else {
                render_audit_json_with(&report, fail_on)?
            }
        }
        OutputFormat::Sarif => dep_vet::sarif::render_with(&report, fail_on)?,
    };
    if let Some(destination) = destination {
        crate::commands::output::write_report(destination, &output)
            .with_context(|| format!("writing {}", destination.display()))?;
        return Ok(report.exit_code_with(fail_on));
    }
    emit(&output, report.exit_code_with(fail_on))
}

/// Audit every supported lockfile under one directory, keeping each file's
/// report separate. The exit code is the worst file's code, so an incomplete
/// file cannot be hidden by a later clean one.
#[allow(clippy::too_many_arguments)]
fn run_workspace_audit(
    auditor: &Auditor,
    allowlist: &dep_vet::allowlist::Allowlist,
    root: &std::path::Path,
    output_options: Output<'_>,
    baseline_args: BaselineArgs<'_>,
    cli: &Cli,
    jobs: usize,
    include_vendored: bool,
) -> anyhow::Result<u8> {
    let Output {
        format,
        destination,
    } = output_options;
    let BaselineArgs {
        read: baseline_path,
        write: write_baseline,
    } = baseline_args;
    if baseline_path.is_some() || write_baseline.is_some() {
        anyhow::bail!(
            "baseline files apply to one lockfile; pass the lockfile path instead of a workspace directory"
        );
    }
    if matches!(format, OutputFormat::Sarif) {
        anyhow::bail!(
            "SARIF output needs one lockfile; pass the lockfile path or use --format json for a workspace"
        );
    }
    let discovery = dep_vet::workspace::discover_with_options(root, include_vendored)?;
    if destination.is_some() && !discovery.errors.is_empty() {
        anyhow::bail!(
            "refusing to write a workspace report when discovery is incomplete ({} error(s)); fix the errors or remove -o",
            discovery.errors.len()
        );
    }
    auditor.start_deadline(AUDIT_BUDGET);
    let mut files = Vec::with_capacity(discovery.files.len());
    for discovered in &discovery.files {
        let report = match dep_vet::workspace::open_discovered_file(root, discovered) {
            Ok(opened) => audit_parsed_lockfile(
                auditor,
                allowlist,
                &discovered.relative,
                opened.format,
                opened.contents,
                opened.body,
                jobs,
            ),
            Err(error) => AuditReport {
                lockfile: discovered.relative.clone(),
                packages: Vec::new(),
                errors: vec![LockFetchError {
                    package: "lockfile".to_string(),
                    message: error,
                }],
                notes: Vec::new(),
            },
        };
        files.push(report);
    }
    let mut notes = Vec::new();
    if discovery.skipped_symlinks > 0 {
        notes.push(format!(
            "{} symlinked entr{} skipped",
            discovery.skipped_symlinks,
            if discovery.skipped_symlinks == 1 {
                "y was"
            } else {
                "ies were"
            }
        ));
    }
    if discovery.skipped_directories_omitted > 0 {
        notes.push(format!(
            "{} more skipped director{} contained lockfiles (not all shown)",
            discovery.skipped_directories_omitted,
            if discovery.skipped_directories_omitted == 1 {
                "y"
            } else {
                "ies"
            }
        ));
    }
    if discovery.skipped_probe_truncated {
        notes.push(
            "skipped-directory check was incomplete (entry budget or unreadable paths); some skipped directories may contain lockfiles"
                .to_string(),
        );
    }
    if discovery.skipped_directories_ambiguous {
        notes.push(
            "some skipped directories have non-UTF-8 names that cannot be displayed distinctly"
                .to_string(),
        );
    }
    let errors = discovery
        .errors
        .into_iter()
        .map(|message| LockFetchError {
            package: "workspace".to_string(),
            message,
        })
        .collect();
    let report = WorkspaceReport {
        root: root.display().to_string(),
        files,
        skipped_directories: discovery.skipped_directories,
        notes,
        errors,
    };
    let fail_on = cli.fail_threshold();
    let output = match format {
        OutputFormat::Human => {
            let color = use_color(cli) && destination.is_none();
            human(
                cli,
                render_workspace_human_full(&report, color, fail_on, cli.verbose),
            )
        }
        OutputFormat::Json => render_workspace_json_with(&report, fail_on)?,
        OutputFormat::Sarif => unreachable!("SARIF was refused for a workspace"),
    };
    if let Some(destination) = destination {
        for discovered in &discovery.files {
            crate::commands::output::ensure_distinct(&discovered.path, destination)?;
        }
        crate::commands::output::ensure_no_symlinked_ancestors_below(root, destination)
            .with_context(|| format!("checking {}", destination.display()))?;
        crate::commands::output::write_report(destination, &output)
            .with_context(|| format!("writing {}", destination.display()))?;
        return Ok(report.exit_code_with(fail_on));
    }
    emit(&output, report.exit_code_with(fail_on))
}

/// A baseline is a snapshot, not a policy: its entries never expire on their
/// own, so an old one quietly keeps accepting findings that may no longer be
/// acceptable. A year is long enough to be rare, short enough to be seen.
pub const BASELINE_REVIEW_DAYS: i64 = 365;

/// The note for a baseline older than [`BASELINE_REVIEW_DAYS`], if any. A
/// future `created` (clock skew) is never old.
pub fn baseline_review_note(created: i64, now: i64, path: &std::path::Path) -> Option<String> {
    let days = dep_vet::date::days_between(created, now);
    (days >= BASELINE_REVIEW_DAYS).then(|| {
        format!(
            "baseline {} was written {days} days ago; its entries never expire, so re-review them",
            path.display()
        )
    })
}

/// The report `run_audit` renders, without baselines or output. The MCP
/// `vet_lockfile` tool reuses it so the CLI and the agent agree.
pub fn audit_report(
    auditor: &Auditor,
    allowlist: &dep_vet::allowlist::Allowlist,
    path: &std::path::Path,
    jobs: usize,
) -> anyhow::Result<AuditReport> {
    auditor.start_deadline(AUDIT_BUDGET);
    audit_report_within_budget(auditor, allowlist, path, jobs)
}

/// Same as [`audit_report`] without restarting the audit deadline; workspace
/// runs start one deadline for the whole workspace.
fn audit_report_within_budget(
    auditor: &Auditor,
    allowlist: &dep_vet::allowlist::Allowlist,
    path: &std::path::Path,
    jobs: usize,
) -> anyhow::Result<AuditReport> {
    let lock_format = lockfile::detect_existing(path)?;
    let (contents, body) = lockfile::read_with_body(path)?;
    Ok(audit_parsed_lockfile(
        auditor,
        allowlist,
        &path.display().to_string(),
        lock_format,
        contents,
        body,
        jobs,
    ))
}

fn audit_parsed_lockfile(
    auditor: &Auditor,
    allowlist: &dep_vet::allowlist::Allowlist,
    lockfile_label: &str,
    lock_format: lockfile::Format,
    contents: lockfile::LockContents,
    body: String,
    jobs: usize,
) -> AuditReport {
    // No tree context: every package would otherwise look suspicious
    // to every other one. The seed list is the comparison set.
    let now = now_seconds();
    let (mut reports, mut errors) = audit_packages(
        auditor,
        lock_format.ecosystem(),
        &contents.packages,
        &[],
        now,
        true,
        jobs,
    );
    let (jsr_reports, jsr_errors) =
        audit_packages(auditor, Ecosystem::Jsr, &contents.jsr, &[], now, true, jobs);
    reports.extend(jsr_reports);
    errors.extend(jsr_errors);
    errors.extend(skipped_errors(&contents));
    attach_dependency_paths(lock_format, &body, &mut reports);
    for package in &mut reports {
        allowlist.apply_at(package, now);
    }
    AuditReport {
        lockfile: lockfile_label.to_string(),
        packages: reports,
        errors,
        notes: contents.notes,
    }
}

/// Whether `path` is an npm `package.json` manifest rather than a lockfile.
/// Missing paths and directories keep their normal lockfile errors.
pub fn is_manifest_path(path: &std::path::Path) -> Result<bool, lockfile::LockError> {
    match lockfile::detect_existing(path) {
        Ok(_) => Ok(false),
        Err(lockfile::LockError::Manifest(_)) => Ok(true),
        Err(error) => Err(error),
    }
}

/// Vet every dependency a `package.json` declares: resolve the ranges and the
/// transitive tree through the planner, then audit every resolved version.
/// Unresolved specs stay in `errors` (not checked, never clean).
pub fn audit_manifest_report(
    auditor: &Auditor,
    allowlist: &dep_vet::allowlist::Allowlist,
    path: &std::path::Path,
    jobs: usize,
) -> anyhow::Result<AuditReport> {
    auditor.start_deadline(AUDIT_BUDGET);
    let manifest = dep_vet::manifest::read_npm(path)?;
    let plan = auditor.resolve_manifest(&manifest, jobs);
    let packages: Vec<lockfile::LockedPackage> = plan
        .nodes
        .iter()
        .map(|node| lockfile::LockedPackage::new(node.name.clone(), node.version.clone()))
        .collect();
    let now = now_seconds();
    let (mut reports, mut errors) =
        audit_packages(auditor, Ecosystem::Npm, &packages, &[], now, true, jobs);
    for entry in &plan.unresolved {
        let package = format!("{}@{}", entry.name, entry.range);
        let message = if entry.from == "package.json" {
            entry.reason.clone()
        } else {
            format!("required by {}: {}", entry.from, entry.reason)
        };
        errors.push(LockFetchError { package, message });
    }
    if plan.truncated {
        errors.push(LockFetchError {
            package: "dependency tree".to_string(),
            message: format!(
                "resolution was truncated at {} packages or {} levels; the report is incomplete",
                dep_vet::plan::MAX_NODES,
                dep_vet::plan::MAX_DEPTH
            ),
        });
    }
    let names: std::collections::HashMap<&str, &str> = plan
        .nodes
        .iter()
        .map(|node| (node.id.as_str(), node.name.as_str()))
        .collect();
    let graph = dep_vet::graph::DependencyGraph {
        nodes: plan
            .nodes
            .iter()
            .map(|node| dep_vet::graph::DependencyNode {
                name: node.name.clone(),
                version: node.version.clone(),
                path: node.id.clone(),
                direct: node.direct,
                dev: false,
                optional: node.optional,
            })
            .collect(),
        edges: plan
            .edges
            .iter()
            .filter_map(|edge| {
                let name = edge
                    .alias
                    .clone()
                    .or_else(|| names.get(edge.to.as_str()).map(|name| (*name).to_string()))?;
                Some(dep_vet::graph::DependencyEdge {
                    from: edge.from.clone(),
                    to: edge.to.clone(),
                    name,
                    kind: match edge.kind {
                        dep_vet::plan::PlanEdgeKind::Normal => dep_vet::graph::EdgeKind::Normal,
                        dep_vet::plan::PlanEdgeKind::Optional => dep_vet::graph::EdgeKind::Optional,
                        dep_vet::plan::PlanEdgeKind::Peer => dep_vet::graph::EdgeKind::Peer,
                    },
                })
            })
            .collect(),
        roots: plan
            .nodes
            .iter()
            .filter(|node| node.direct)
            .map(|node| node.id.clone())
            .collect(),
        unresolved: Vec::new(),
    };
    dep_vet::graph::attach_dependency_paths(&graph, &mut reports);
    let aliases: std::collections::HashMap<(&str, &str), &[String]> = plan
        .nodes
        .iter()
        .filter(|node| !node.aliases.is_empty())
        .map(|node| {
            (
                (node.name.as_str(), node.version.as_str()),
                node.aliases.as_slice(),
            )
        })
        .collect();
    for package in &mut reports {
        if let Some(found) = aliases.get(&(package.name.as_str(), package.version.as_str())) {
            package.aliases = found.to_vec();
        }
        allowlist.apply_at(package, now);
    }
    Ok(AuditReport {
        lockfile: path.display().to_string(),
        packages: reports,
        errors,
        notes: vec![
            "versions were resolved from package.json ranges, not from a lockfile; nothing was installed"
                .to_string(),
        ],
    })
}

/// Add the root-to-package chains the lockfile already encodes. A format with
/// no graph, or a graph that cannot be read, leaves reports without paths
/// rather than inventing one.
pub fn attach_dependency_paths(
    format: lockfile::Format,
    body: &str,
    reports: &mut [PackageReport],
) {
    if format != lockfile::Format::Npm || reports.is_empty() {
        return;
    }
    let Ok(graph) = dep_vet::graph::npm_from_package_lock(body) else {
        return;
    };
    dep_vet::graph::attach_dependency_paths(&graph, reports);
}

/// Shared differential lockfile audit for the CLI and MCP. Keeping one
/// implementation is what makes JSR entries, notes, skipped entries, and
/// dependency paths identical on both surfaces.
pub fn diff_lockfile(
    auditor: &Auditor,
    allowlist: &dep_vet::allowlist::Allowlist,
    path: &std::path::Path,
    base: &str,
    allow_progress: bool,
    jobs: usize,
) -> anyhow::Result<LockReport> {
    auditor.start_deadline(AUDIT_BUDGET);
    let format = lockfile::detect_existing(path)?;
    let ecosystem = format.ecosystem();
    let (current, body) = lockfile::read_with_body(path)?;
    let base_contents = lockfile::at_ref(path, base)?;
    let added = lockfile::added_with_sources(
        &current.packages,
        &current.sources,
        &base_contents.packages,
        &base_contents.sources,
    );
    let local: Vec<String> = if ecosystem == Ecosystem::Npm {
        base_contents
            .packages
            .iter()
            .map(|package| package.name.to_ascii_lowercase())
            .collect()
    } else {
        Vec::new()
    };

    let now = now_seconds();
    let (mut new_packages, mut errors) = audit_packages(
        auditor,
        ecosystem,
        &added,
        &local,
        now,
        allow_progress,
        jobs,
    );
    let added_jsr = lockfile::added(&current.jsr, &base_contents.jsr);
    let (jsr_reports, jsr_errors) = audit_packages(
        auditor,
        Ecosystem::Jsr,
        &added_jsr,
        &[],
        now,
        allow_progress,
        jobs,
    );
    new_packages.extend(jsr_reports);
    errors.extend(jsr_errors);
    attach_dependency_paths(format, &body, &mut new_packages);
    // Only a skip the change introduces is this run's problem. A git or path
    // dependency already on the base would otherwise fail every `lock` run.
    errors.extend(new_skips(&current, &base_contents));
    for report in &mut new_packages {
        allowlist.apply_at(report, now);
    }

    let mut notes: Vec<String> = base_contents
        .notes
        .iter()
        .map(|note| format!("base: {note}"))
        .collect();
    notes.extend(current.notes);

    Ok(LockReport {
        lockfile: path.display().to_string(),
        base: base.to_string(),
        new_packages,
        errors,
        notes,
    })
}

fn new_skips(
    current: &lockfile::LockContents,
    base: &lockfile::LockContents,
) -> Vec<LockFetchError> {
    let known: std::collections::BTreeSet<&str> = base
        .skipped
        .iter()
        .map(|(entry, _)| entry.as_str())
        .collect();
    skipped_errors(current)
        .into_iter()
        .filter(|error| !known.contains(error.package.as_str()))
        .collect()
}

pub fn skipped_errors(contents: &lockfile::LockContents) -> Vec<LockFetchError> {
    contents
        .skipped
        .iter()
        .map(|(entry, reason)| LockFetchError {
            package: entry.clone(),
            message: reason.clone(),
        })
        .collect()
}

pub fn inspect_ecosystem(value: &str) -> anyhow::Result<Ecosystem> {
    Ok(match value.to_ascii_lowercase().as_str() {
        "npm" => Ecosystem::Npm,
        "pypi" => Ecosystem::Pypi,
        "crates" => Ecosystem::CratesIo,
        "go" => Ecosystem::Go,
        "jsr" => Ecosystem::Jsr,
        "gem" | "rubygems" => Ecosystem::RubyGems,
        "nuget" => Ecosystem::NuGet,
        "maven" => Ecosystem::Maven,
        "composer" => Ecosystem::Composer,
        "pub" | "dart" | "flutter" => Ecosystem::Pub,
        other => anyhow::bail!(
            "unknown ecosystem '{other}'; use npm, pypi, crates, go, jsr, gem, nuget, maven, composer, or pub"
        ),
    })
}

pub fn inspect_spec(ecosystem: Ecosystem, input: &str) -> anyhow::Result<PackageSpec> {
    Ok(match ecosystem {
        Ecosystem::Npm => PackageSpec::parse(input)?,
        Ecosystem::Pypi => PackageSpec::parse_pypi(input)?,
        Ecosystem::CratesIo => PackageSpec::parse_crates(input)?,
        Ecosystem::Go => PackageSpec::parse_go(input)?,
        Ecosystem::Jsr => PackageSpec::parse_jsr(input)?,
        Ecosystem::RubyGems => PackageSpec::parse_gem(input)?,
        Ecosystem::NuGet => PackageSpec::parse_nuget(input)?,
        Ecosystem::Maven => PackageSpec::parse_maven(input)?,
        Ecosystem::Composer => PackageSpec::parse_composer(input)?,
        Ecosystem::Pub => PackageSpec::parse_pub(input)?,
    })
}

pub fn spec_for(
    ecosystem: Ecosystem,
    name: &str,
    version: &str,
) -> Result<PackageSpec, dep_vet::model::SpecError> {
    match ecosystem {
        Ecosystem::Npm => PackageSpec::parse(&format!("{name}@{version}")),
        Ecosystem::Pypi => PackageSpec::parse_pypi(&format!("{name}=={version}")),
        Ecosystem::CratesIo => PackageSpec::parse_crates(&format!("{name}@{version}")),
        Ecosystem::Go => PackageSpec::parse_go(&format!("{name}@{version}")),
        Ecosystem::Jsr => PackageSpec::parse_jsr(&format!("{name}@{version}")),
        Ecosystem::RubyGems => PackageSpec::parse_gem(&format!("{name}@{version}")),
        Ecosystem::NuGet => PackageSpec::parse_nuget(&format!("{name}@{version}")),
        Ecosystem::Maven => PackageSpec::parse_maven(&format!("{name}@{version}")),
        Ecosystem::Composer => PackageSpec::parse_composer(&format!("{name}@{version}")),
        Ecosystem::Pub => PackageSpec::parse_pub(&format!("{name}@{version}")),
    }
}

pub fn audit_packages(
    auditor: &Auditor,
    ecosystem: Ecosystem,
    packages: &[lockfile::LockedPackage],
    local: &[String],
    now: i64,
    allow_progress: bool,
    jobs: usize,
) -> (Vec<PackageReport>, Vec<LockFetchError>) {
    let mut reports = Vec::new();
    let mut errors = Vec::new();
    // A long tree audit looks frozen without this; pipes and CI stay silent,
    // including CI runners that allocate a pseudo-TTY.
    let draw = allow_progress
        && dep_vet::progress::should_draw(
            io::stderr().is_terminal(),
            std::env::var_os("CI").is_some(),
            std::env::var("TERM").is_ok_and(|term| term == "dumb"),
        );
    let mut progress = dep_vet::progress::Progress::new(packages.len(), draw);

    // One OSV batch and one downloads batch for the whole tree. Only names
    // that pass the same validation as the per-package path may become URLs.
    let mut validated: Vec<(usize, lockfile::LockedPackage)> = Vec::new();
    for (index, package) in packages.iter().enumerate() {
        if spec_for(ecosystem, &package.name, &package.version).is_ok() {
            validated.push((index, package.clone()));
        }
    }
    let valid_packages: Vec<lockfile::LockedPackage> = validated
        .iter()
        .map(|(_, package)| package.clone())
        .collect();
    // The two phases are independent: advisories come from OSV, downloads from
    // npm. Running them back to back paid both round trips before any package
    // work started (measured ~10 s of dead time on a large lockfile).
    let (lists, counts) = std::thread::scope(|scope| {
        let advisories = scope.spawn(|| auditor.advisories_for(ecosystem, &valid_packages));
        let downloads = scope.spawn(|| auditor.downloads_for(ecosystem, &valid_packages));
        (
            advisories.join().unwrap_or_default(),
            downloads.join().unwrap_or_default(),
        )
    });
    let mut advisories = vec![None; packages.len()];
    let mut downloads = vec![None; packages.len()];
    for ((index, _), list) in validated.iter().zip(lists) {
        advisories[*index] = list;
    }
    for ((index, _), count) in validated.iter().zip(counts) {
        downloads[*index] = count;
    }

    // Maven Central rate-limits bursts, so its trees stay serial. Everything
    // else uses the caller's jobs; `jobs::resolve` already capped it.
    let concurrency = if ecosystem == Ecosystem::Maven {
        MAVEN_CONCURRENCY.min(jobs)
    } else {
        jobs
    };
    let outcomes = dep_vet::pool::run(
        packages.len(),
        concurrency,
        |index| {
            let package = &packages[index];
            let pre = Pre {
                downloads: downloads.get(index).copied().flatten(),
                advisories: advisories.get(index).and_then(Option::as_ref),
            };
            // Lockfile contents are still input: validate before they become a URL.
            let spec = spec_for(ecosystem, &package.name, &package.version).map_err(|error| {
                LockFetchError {
                    package: package.spec(),
                    message: error.to_string(),
                }
            })?;
            let audited = match ecosystem {
                Ecosystem::Npm => auditor
                    .audit_npm(&spec, local, now, Some(pre))
                    .map_err(|e| e.to_string()),
                Ecosystem::Pypi => auditor
                    .audit_pypi(&spec, now, Some(pre))
                    .map_err(|e| e.to_string()),
                Ecosystem::CratesIo => auditor
                    .audit_crates(&spec, now, Some(pre))
                    .map_err(|e| e.to_string()),
                Ecosystem::Go => auditor
                    .audit_go(&spec, now, Some(pre))
                    .map_err(|e| e.to_string()),
                Ecosystem::Jsr => auditor
                    .audit_jsr(&spec, now, Some(pre))
                    .map_err(|e| e.to_string()),
                Ecosystem::RubyGems => auditor
                    .audit_gem(&spec, now, Some(pre))
                    .map_err(|e| e.to_string()),
                Ecosystem::NuGet => auditor
                    .audit_nuget(&spec, now, Some(pre))
                    .map_err(|e| e.to_string()),
                Ecosystem::Maven => auditor
                    .audit_maven(&spec, now, Some(pre))
                    .map_err(|e| e.to_string()),
                Ecosystem::Composer => auditor
                    .audit_composer(&spec, now, Some(pre))
                    .map_err(|e| e.to_string()),
                Ecosystem::Pub => auditor
                    .audit_pub(&spec, now, Some(pre))
                    .map_err(|e| e.to_string()),
            };
            audited.map_err(|message| LockFetchError {
                package: package.spec(),
                message,
            })
        },
        || progress.advance(),
    );
    drop(progress);

    // A panicking worker is reported per package, not as a lost slot.
    for (index, outcome) in outcomes.into_iter().enumerate() {
        match outcome {
            Some(Ok(report)) => reports.push(report),
            Some(Err(error)) => errors.push(error),
            None => errors.push(LockFetchError {
                package: packages[index].spec(),
                message: "audit worker panicked".to_string(),
            }),
        }
    }

    (reports, errors)
}

/// Maven Central answers 403 when it sees a burst of search requests, so tree
/// audits go one coordinate at a time. Google Maven is unaffected.
pub const MAVEN_CONCURRENCY: usize = 1;

#[cfg(test)]
mod tests {
    use super::*;

    fn contents(skipped: &[(&str, &str)]) -> lockfile::LockContents {
        lockfile::LockContents {
            packages: Vec::new(),
            jsr: Vec::new(),
            skipped: skipped
                .iter()
                .map(|(entry, reason)| (entry.to_string(), reason.to_string()))
                .collect(),
            notes: Vec::new(),
            sources: Default::default(),
        }
    }

    #[test]
    fn a_skip_already_on_the_base_is_not_a_new_error() {
        let base = contents(&[("git-dep@1.0.0", "git dependency")]);
        let current = contents(&[
            ("git-dep@1.0.0", "git dependency"),
            ("new@2.0.0", "private registry"),
        ]);
        let errors = new_skips(&current, &base);
        assert_eq!(errors.len(), 1);
        assert_eq!(errors[0].package, "new@2.0.0");
    }

    #[test]
    fn a_new_skip_still_fails_the_run() {
        let base = contents(&[]);
        let current = contents(&[("git-dep@1.0.0", "git dependency")]);
        assert_eq!(new_skips(&current, &base).len(), 1);
    }

    #[test]
    fn an_old_baseline_is_warned_about() {
        let path = std::path::Path::new(".depvet-baseline.json");
        assert!(baseline_review_note(0, 100, path).is_none());
        let note = baseline_review_note(0, BASELINE_REVIEW_DAYS * 86_400, path).unwrap();
        assert!(note.contains("365 days"), "{note}");
        assert!(note.contains("never expire"), "{note}");
    }

    #[test]
    fn a_future_baseline_timestamp_is_not_old() {
        let path = std::path::Path::new("b.json");
        assert!(baseline_review_note(1_000, 0, path).is_none());
    }
}

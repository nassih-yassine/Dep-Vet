use std::io::{self, IsTerminal as _};
use std::process::ExitCode;
use std::sync::Arc;

use clap::Parser;
use commands::output::{emit, emit_package, human, now_seconds, use_color};
use dep_vet::auditor::Auditor;
use dep_vet::cli::{Cli, Command, OutputFormat, SbomFormat};
use dep_vet::http::HttpClient;
use dep_vet::lockfile;
use dep_vet::model::Ecosystem;
use dep_vet::model::{PackageSpec, TOOL_ERROR_EXIT_CODE as TOOL_ERROR};
use dep_vet::osv::OsvClient;
use dep_vet::registry::RegistryClient;
use dep_vet::report::{render_lock_human_with, render_lock_json_with};

/// `dep-vet --help` is a hand-grouped index: clap lists subcommands in one
/// flat section, which hides the difference between an ecosystem, a lockfile
/// command, and an agent integration.
fn wants_grouped_help() -> bool {
    let args: Vec<std::ffi::OsString> = std::env::args_os().collect();
    args.len() == 2 && matches!(args[1].to_str(), Some("-h" | "--help" | "help"))
}

fn grouped_help() -> String {
    let command = dep_vet::cli::command();
    let groups: [(&str, &[&str]); 4] = [
        (
            "Ecosystems",
            &[
                "npm", "pypi", "crates", "go", "jsr", "gem", "nuget", "maven", "composer", "pub",
            ],
        ),
        (
            "Lockfiles",
            &[
                "audit", "lock", "outdated", "fix", "sbom", "tree", "plan", "diff",
            ],
        ),
        (
            "Automation",
            &[
                "guard",
                "hook",
                "mcp",
                "mcp-config",
                "instructions",
                "workflows",
                "init",
                "inspect",
                "watch",
            ],
        ),
        ("Maintenance", &["cache", "completions", "man", "update"]),
    ];
    let mut out = String::from(
        "Check a package's risk before it enters your lockfile

Usage: dep-vet [OPTIONS] <COMMAND>

",
    );
    for (heading, names) in groups {
        out.push_str(heading);
        out.push_str(":\n");
        for name in names {
            let Some(sub) = command
                .get_subcommands()
                .find(|sub| sub.get_name() == *name)
            else {
                continue;
            };
            let about = sub.get_about().map(ToString::to_string).unwrap_or_default();
            out.push_str(&format!("  {name:<12} {about}\n"));
        }
        out.push('\n');
    }
    out.push_str(
        "Examples:\n  dep-vet npm express@5.1.0\n  dep-vet audit package-lock.json\n  dep-vet guard --check -- npm install lodash\n\n",
    );
    out.push_str("Options:\n");
    for argument in command.get_arguments() {
        if matches!(argument.get_id().as_str(), "help" | "version" | "command")
            || argument.is_hide_set()
        {
            continue;
        }
        let mut flag = String::new();
        if let Some(short) = argument.get_short() {
            flag.push_str(&format!("-{short}, "));
        }
        if let Some(long) = argument.get_long() {
            flag.push_str(&format!("--{long}"));
        }
        if let Some(values) = argument.get_value_names()
            && let Some(value) = values.first()
        {
            flag.push_str(&format!(" <{value}>"));
        }
        if flag.is_empty() {
            continue;
        }
        let mut help = argument
            .get_help()
            .map(ToString::to_string)
            .unwrap_or_default();
        let possible: Vec<String> = argument
            .get_possible_values()
            .iter()
            .filter(|value| !value.is_hide_set())
            .map(|value| value.get_name().to_string())
            .collect();
        if !possible.is_empty() {
            help.push_str(&format!(" [possible values: {}]", possible.join(", ")));
        }
        out.push_str(&format!("  {flag:<26} {help}\n"));
    }
    out.push_str("  -h, --help                 Print help\n");
    out.push_str("  -V, --version              Print version\n");
    out
}

fn main() -> ExitCode {
    // Clap's generated command tree is stack-heavy in debug builds (over the
    // 1 MB Windows main-thread default). Run on an explicit stack instead of
    // relying on the platform default.
    const STACK_BYTES: usize = 16 * 1024 * 1024;
    match std::thread::Builder::new()
        .name("dep-vet".to_string())
        .stack_size(STACK_BYTES)
        .spawn(run)
    {
        Ok(handle) => handle.join().unwrap_or(ExitCode::FAILURE),
        Err(_) => run(),
    }
}

fn run() -> ExitCode {
    if wants_grouped_help() {
        print!("{}", grouped_help());
        return ExitCode::from(0);
    }
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(error) => return usage_exit(error),
    };
    let mut settings = dep_vet::settings::Settings::from_env();
    settings.apply_cli(&cli);
    if !dep_vet::settings::install(settings) {
        eprintln!(
            "dep-vet: process settings were already initialized; refusing to ignore the requested policy (exit {TOOL_ERROR})."
        );
        return ExitCode::from(TOOL_ERROR);
    }
    // The hook runtime runs on every shell tool call. It must read stdin and
    // emit a decision even when a config or override check would fail,
    // otherwise the agent sees a tool failure with no verdict. install and
    // uninstall stay below.
    if let Command::Hook { action } = &cli.command {
        let runtime = match action {
            dep_vet::cli::HookAction::Claude { strict } => {
                Some((commands::hooks::Agent::Claude, *strict))
            }
            dep_vet::cli::HookAction::Codex { strict } => {
                Some((commands::hooks::Agent::Codex, *strict))
            }
            dep_vet::cli::HookAction::Cursor { strict } => {
                Some((commands::hooks::Agent::Cursor, *strict))
            }
            _ => None,
        };
        if let Some((agent, strict)) = runtime {
            let _ = commands::hooks::run_agent(agent, strict);
            return ExitCode::SUCCESS;
        }
    }
    if cli.fail_on.is_some() && !cli.honours_fail_on() {
        eprintln!(
            "dep-vet: --fail-on applies to audit, lock, and the single-package checks; \
             this command keeps its own exit codes"
        );
        eprintln!("dep-vet: nothing was checked (this is not a verdict, exit {TOOL_ERROR}).");
        return ExitCode::from(TOOL_ERROR);
    }
    if let Err(error) = dep_vet::netpolicy::check_overrides_env() {
        eprintln!("dep-vet: {error:#}");
        eprintln!("dep-vet could not start the check; this is not a verdict (exit {TOOL_ERROR}).");
        return ExitCode::from(TOOL_ERROR);
    }
    match execute(&cli) {
        Ok(code) => {
            dep_vet::update::maybe_hint(&cli, code);
            ExitCode::from(code)
        }
        Err(error) => {
            eprintln!("dep-vet: {error:#}");
            eprintln!(
                "dep-vet could not finish the check; this is not a verdict (exit {TOOL_ERROR})."
            );
            ExitCode::from(TOOL_ERROR)
        }
    }
}

/// clap exits with 2 on usage errors, but 2 is reserved for "high risk".
/// Remap parse failures to the tool-error code; `--help` and `--version`
/// stay successful output.
fn usage_exit(error: clap::Error) -> ExitCode {
    let informational = matches!(
        error.kind(),
        clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion
    );
    if error.kind() == clap::error::ErrorKind::DisplayHelp
        && let Some(help) = subcommand_help()
    {
        print!("{help}");
        return ExitCode::SUCCESS;
    }
    if matches!(
        error.kind(),
        clap::error::ErrorKind::MissingSubcommand
            | clap::error::ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand
    ) {
        // First contact: three commands, not forty. The full list is one
        // `--help` away.
        if io::stdout().is_terminal() {
            let _ = commands::output::write_stdout(&dep_vet::branding::banner(true));
        }
        eprintln!("Start with one of:");
        eprintln!("  dep-vet npm express@5.3.0        vet one package");
        eprintln!("  dep-vet audit package-lock.json  audit a whole tree");
        eprintln!("  dep-vet guard --check -- npm install x   vet an install command");
        eprintln!();
        eprintln!("All commands: dep-vet --help");
        eprintln!(
            "dep-vet: usage error; nothing was checked (this is not a verdict, exit {TOOL_ERROR})."
        );
        return ExitCode::from(TOOL_ERROR);
    }
    let _ = error.print();
    if informational {
        ExitCode::SUCCESS
    } else {
        eprintln!(
            "dep-vet: usage error; nothing was checked (this is not a verdict, exit {TOOL_ERROR})."
        );
        ExitCode::from(TOOL_ERROR)
    }
}

/// Render `dep-vet <subcommand> --help` from the scoped command tree, so a
/// flag the subcommand rejects is not advertised in its own help.
fn subcommand_help() -> Option<String> {
    let args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    let long_help = args.iter().any(|arg| arg == "--help");
    let short_help = args.iter().any(|arg| arg == "-h");
    if !long_help && !short_help {
        return None;
    }
    let mut command = dep_vet::cli::command();
    let mut found = false;
    let mut index = 0;
    while index < args.len() {
        let Some(token) = args[index].to_str() else {
            break;
        };
        if token == "--help" || token == "-h" {
            break;
        }
        if matches!(token, "--config" | "--jobs" | "--fail-on") {
            index += 2;
            continue;
        }
        if token.starts_with("--config=")
            || token.starts_with("--jobs=")
            || token.starts_with("--fail-on=")
            || token.starts_with('-')
        {
            index += 1;
            continue;
        }
        let Some(next) = command
            .get_subcommands()
            .find(|sub| sub.get_name() == token)
            .cloned()
        else {
            break;
        };
        command = next;
        found = true;
        index += 1;
    }
    if !found {
        return None;
    }
    Some(if short_help {
        command.render_help().to_string()
    } else {
        command.render_long_help().to_string()
    })
}

mod commands;

fn execute(cli: &Cli) -> anyhow::Result<u8> {
    // Hooks run on every Bash tool call and must never fail before they read
    // stdin; the guard child owns config and network errors.
    if let Command::Hook { action } = &cli.command {
        return match action {
            dep_vet::cli::HookAction::Claude { strict } => commands::hooks::run(*strict),
            dep_vet::cli::HookAction::Codex { strict } => {
                commands::hooks::run_agent(commands::hooks::Agent::Codex, *strict)
            }
            dep_vet::cli::HookAction::Cursor { strict } => {
                commands::hooks::run_agent(commands::hooks::Agent::Cursor, *strict)
            }
            dep_vet::cli::HookAction::Install {
                target,
                project,
                user,
                strict,
                write,
            } => commands::hooks::install(target, *project, *user, *strict, *write),
            dep_vet::cli::HookAction::Uninstall {
                target,
                project,
                user,
                write,
            } => commands::hooks::uninstall(target, *project, *user, *write),
        };
    }
    // Only the commands that fan out read the environment; an explicit
    // `--jobs` is still validated everywhere, because the user typed it.
    let requested = if cli.runs_audits() {
        dep_vet::settings::get().var("DEPVET_JOBS")
    } else {
        None
    };
    let available = std::thread::available_parallelism()
        .map(std::num::NonZero::get)
        .unwrap_or(1);
    let jobs = dep_vet::jobs::resolve(cli.jobs, requested.as_deref(), available)
        .map_err(|error| anyhow::anyhow!(error))?;
    let allowlist = dep_vet::allowlist::Allowlist::load(cli.config.as_deref())?;
    // Routing may come from the repository; credentials only from the user's
    // own file. The router is built once and shared by every client.
    let user_registries =
        dep_vet::registries::load_user_config().map_err(|error| anyhow::anyhow!(error))?;
    let mut npm_default: Option<String> = None;
    let mut pypi_simple: Vec<String> = Vec::new();
    // pip's index replaces PyPI, the same way `pip install` uses it. Only read
    // when no DEPVET_PYPI_BASE override exists.
    if dep_vet::pip_config::enabled()
        && dep_vet::settings::get()
            .var_os("DEPVET_PYPI_BASE")
            .is_none()
    {
        let home = std::env::var_os("HOME").map(std::path::PathBuf::from);
        let discovery =
            dep_vet::pip_config::discover(|key| dep_vet::settings::get().var(key), home.as_deref())
                .map_err(|error| anyhow::anyhow!(error))?;
        let default = "https://pypi.org/simple";
        let bases: Vec<String> = dep_vet::pip_config::indexes(&discovery, default)
            .into_iter()
            .filter(|base| base != default)
            .collect();
        if !bases.is_empty() {
            let probes: Vec<dep_vet::registries::RegistryEntry> = bases
                .iter()
                .enumerate()
                .map(|(index, url)| dep_vet::registries::RegistryEntry {
                    ecosystem: dep_vet::model::Ecosystem::Pypi,
                    r#match: format!("@pip-default-{index}"),
                    url: url.clone(),
                    auth: None,
                    probe_public: true,
                })
                .collect();
            dep_vet::registries::validate(
                &probes,
                dep_vet::settings::get().allow_insecure_bases,
                true,
            )
            .map_err(|error| anyhow::anyhow!("pip config: {error}"))?;
            pypi_simple = bases;
        }
    }
    let mut router = dep_vet::registries::Router::new(allowlist.registries(), &user_registries);
    let mut trusted_discovered: Vec<dep_vet::registries::RegistryEntry> = Vec::new();
    if dep_vet::npmrc::enabled() {
        let home = std::env::var_os("HOME").map(std::path::PathBuf::from);
        let cwd = std::env::current_dir().ok();
        let (user_npmrc, project_npmrc) =
            dep_vet::npmrc::discover_split(home.as_deref(), cwd.as_deref(), |key| {
                dep_vet::settings::get().var(key)
            });
        // The project's routes are honoured but never trusted: they cannot
        // expand the environment, reach a private address, or switch the
        // confusion probe off.
        let user_entries =
            dep_vet::npmrc::as_entries(&user_npmrc).map_err(|error| anyhow::anyhow!(error))?;
        let project_entries =
            dep_vet::npmrc::as_entries(&project_npmrc).map_err(|error| anyhow::anyhow!(error))?;
        router = router
            .extend_discovered(&user_entries, true)
            .extend_discovered(&project_entries, false);
        trusted_discovered = user_entries;
        if let Some(base) = user_npmrc.default_registry.clone() {
            let probe = dep_vet::registries::RegistryEntry {
                ecosystem: dep_vet::model::Ecosystem::Npm,
                r#match: "@npmrc-default".to_string(),
                url: base.clone(),
                auth: None,
                probe_public: true,
            };
            dep_vet::registries::validate(
                std::slice::from_ref(&probe),
                dep_vet::settings::get().allow_insecure_bases,
                true,
            )
            .map_err(|error| anyhow::anyhow!("npmrc: {error}"))?;
            npm_default = Some(base);
        }
    }
    // Only what the user configured or their own files discovered may resolve
    // to a private address. A repository file can route to public hosts; an
    // internal address needs an explicit user-level opt-in.
    let trusted: Vec<dep_vet::registries::RegistryEntry> = user_registries
        .iter()
        .chain(trusted_discovered.iter())
        .cloned()
        .collect();
    let registry_bases =
        dep_vet::registries::netpolicy_exemptions(&trusted, &pypi_simple, npm_default.as_deref());
    let http = Arc::new(HttpClient::from_env_with_registries(
        cli.no_cache,
        &registry_bases,
    ));
    let mut auditor = Auditor::new(
        &http,
        allowlist.policy(),
        &router,
        npm_default.clone(),
        pypi_simple.clone(),
    );

    match &cli.command {
        Command::Hook { .. } => unreachable!("handled before config and network"),

        Command::Mcp { print_config } => {
            commands::mcp::run(&auditor, &allowlist, *print_config, jobs)
        }

        Command::Guard {
            check,
            json,
            stdin,
            command,
        } => {
            let command = if *stdin {
                use std::io::Read as _;
                let mut body = String::new();
                let mut reader = io::stdin().take(dep_vet::intent::MAX_COMMAND_BYTES as u64 + 1);
                let _ = reader.read_to_string(&mut body);
                body
            } else {
                command.join(" ")
            };
            if command.is_empty() {
                anyhow::bail!("pass a command after `--`, or use --stdin");
            }
            auditor.skip_scorecard();
            run_guard(&auditor, &allowlist, *check, *json, &command, jobs, cli)
        }

        Command::Npm { package, json } => {
            let spec = PackageSpec::parse(package)?;
            // A lockfile in the current project is the same trusted-name list
            // the lock command uses; without one, the seed list stands alone.
            let local = local_candidates(cli);
            let mut report = auditor.audit(Ecosystem::Npm, &spec, &local, now_seconds(), None)?;
            allowlist.apply(&mut report);
            emit_package(cli, *json, &report)
        }

        Command::Diff {
            ecosystem,
            from,
            to,
            json,
        } => {
            let ecosystem = commands::audit::inspect_ecosystem(ecosystem)?;
            let from_spec = commands::audit::inspect_spec(ecosystem, from)?;
            let to_spec = commands::audit::inspect_spec(ecosystem, to)?;
            if !from_spec.name.eq_ignore_ascii_case(&to_spec.name) {
                anyhow::bail!("diff needs two versions of the same package");
            }
            if from_spec.version.is_none() || to_spec.version.is_none() {
                anyhow::bail!("diff needs exact versions on both sides");
            }
            let http = Arc::new(HttpClient::from_env(cli.no_cache));
            let limits = allowlist.inspect_limits();
            let old = dep_vet::inspect::inspect_archive(
                &http,
                &router,
                ecosystem,
                &from_spec,
                limits,
                !cli.no_cache,
            )?;
            let new = dep_vet::inspect::inspect_archive(
                &http,
                &router,
                ecosystem,
                &to_spec,
                limits,
                !cli.no_cache,
            )?;
            let osv = OsvClient::from_env(Arc::clone(&http));
            let from_version = from_spec.version.clone().unwrap_or_default();
            let to_version = to_spec.version.clone().unwrap_or_default();
            let old_advisories = osv.query(ecosystem, &from_spec.name, &from_version).ok();
            let new_advisories = osv.query(ecosystem, &from_spec.name, &to_version).ok();
            let report = dep_vet::inspect::build_diff(
                ecosystem,
                &from_spec.name,
                &from_spec,
                &to_spec,
                &old,
                &new,
                allowlist.disabled_rules(),
                old_advisories.as_ref(),
                new_advisories.as_ref(),
            );
            let output = if *json {
                dep_vet::report::render_diff_json(&report)?
            } else {
                human(
                    cli,
                    dep_vet::report::render_diff_human(&report, use_color(cli)),
                )
            };
            emit(&output, report.exit_code())
        }

        Command::Plan {
            ecosystem,
            package,
            json,
            profiles,
            defines,
        } => {
            let ecosystem = commands::audit::inspect_ecosystem(ecosystem)?;
            let mut system_properties = std::collections::BTreeMap::new();
            for define in defines {
                match define.split_once('=') {
                    Some((name, value)) if !name.is_empty() => {
                        system_properties.insert(name.to_string(), value.to_string());
                    }
                    _ => anyhow::bail!("-D expects NAME=VALUE, got '{define}'"),
                }
            }
            let report = match ecosystem {
                Ecosystem::Npm => {
                    let http = Arc::new(HttpClient::from_env(cli.no_cache));
                    let registry = RegistryClient::from_env(http);
                    dep_vet::plan::plan_with_jobs(&registry, package, jobs)
                        .map_err(|error| anyhow::anyhow!(error))?
                }
                Ecosystem::Maven => {
                    let http = HttpClient::from_env(cli.no_cache);
                    if package.ends_with("pom.xml") || std::path::Path::new(package).is_file() {
                        dep_vet::maven_plan::plan_pom_with(
                            &http,
                            std::path::Path::new(package),
                            profiles,
                            &system_properties,
                        )
                        .map_err(|error| anyhow::anyhow!(error))?
                    } else {
                        dep_vet::maven_plan::plan_with(&http, package, profiles, &system_properties)
                            .map_err(|error| anyhow::anyhow!(error))?
                    }
                }
                _ => anyhow::bail!("plan supports npm and maven"),
            };
            let output = if *json {
                dep_vet::plan::render_json(&report)?
            } else {
                human(cli, dep_vet::plan::render(&report))
            };
            emit(&output, report.exit_code())
        }

        Command::McpConfig { path, user, json } => {
            let report = dep_vet::mcp_config::scan_with(dep_vet::mcp_config::ScanOptions {
                path: path.clone(),
                user: *user,
            })?;
            let output = if *json {
                dep_vet::report::render_mcp_config_json(&report)?
            } else {
                human(
                    cli,
                    dep_vet::report::render_mcp_config_human(&report, use_color(cli)),
                )
            };
            emit(&output, report.exit_code())
        }

        Command::Instructions { path, json } => {
            let report =
                dep_vet::mcp_config::scan_instructions(dep_vet::mcp_config::InstructionOptions {
                    path: path.clone(),
                })?;
            let output = if *json {
                report.render_json()?
            } else {
                human(cli, report.render_human())
            };
            emit(&output, report.exit_code())
        }

        Command::Workflows {
            path,
            allow_unsafe_pr_checkout,
            json,
        } => {
            let default = std::path::Path::new(".github/workflows");
            let options = dep_vet::workflows::WorkflowOptions {
                allow_unsafe_pr_checkout: *allow_unsafe_pr_checkout,
            };
            let report = if path.is_none() && !default.is_dir() {
                // A missing default directory is "nothing to scan", not an
                // error; an explicit missing path is still exit 3.
                dep_vet::workflows::WorkflowReport::empty()
            } else {
                dep_vet::workflows::scan_with_options(path.as_deref().unwrap_or(default), options)?
            };
            let output = if *json {
                dep_vet::report::render_workflows_json(&report)?
            } else {
                human(
                    cli,
                    dep_vet::report::render_workflows_human(&report, use_color(cli)),
                )
            };
            emit(&output, report.exit_code())
        }

        Command::Inspect {
            ecosystem,
            package,
            json,
        } => {
            let ecosystem = commands::audit::inspect_ecosystem(ecosystem)?;
            let spec = commands::audit::inspect_spec(ecosystem, package)?;
            let http = Arc::new(HttpClient::from_env(cli.no_cache));
            let limits = allowlist.inspect_limits();
            let prepared = dep_vet::inspect::inspect_archive(
                &http,
                &router,
                ecosystem,
                &spec,
                limits,
                !cli.no_cache,
            )?;
            let mut report = dep_vet::inspect::build_report(
                ecosystem,
                &spec,
                prepared,
                allowlist.disabled_rules(),
            );
            dep_vet::inspect::apply_trust_policy(&mut report, &allowlist.trust_policy());
            let output = if *json {
                dep_vet::report::render_inspection_json(&report)?
            } else {
                human(
                    cli,
                    dep_vet::report::render_inspection_human(&report, use_color(cli)),
                )
            };
            emit(&output, report.exit_code())
        }

        Command::Composer { package, json } => {
            let spec = PackageSpec::parse_composer(package)?;
            let mut report = auditor.audit(Ecosystem::Composer, &spec, &[], now_seconds(), None)?;
            allowlist.apply(&mut report);
            emit_package(cli, *json, &report)
        }

        Command::Maven { package, json } => {
            let spec = PackageSpec::parse_maven(package)?;
            let mut report = auditor.audit(Ecosystem::Maven, &spec, &[], now_seconds(), None)?;
            allowlist.apply(&mut report);
            emit_package(cli, *json, &report)
        }

        Command::Nuget { package, json } => {
            let spec = PackageSpec::parse_nuget(package)?;
            let mut report = auditor.audit(Ecosystem::NuGet, &spec, &[], now_seconds(), None)?;
            allowlist.apply(&mut report);
            emit_package(cli, *json, &report)
        }

        Command::Pub { package, json } => {
            let spec = PackageSpec::parse_pub(package)?;
            let mut report = auditor.audit(Ecosystem::Pub, &spec, &[], now_seconds(), None)?;
            allowlist.apply(&mut report);
            emit_package(cli, *json, &report)
        }

        Command::Gem { package, json } => {
            let spec = PackageSpec::parse_gem(package)?;
            let mut report = auditor.audit(Ecosystem::RubyGems, &spec, &[], now_seconds(), None)?;
            allowlist.apply(&mut report);
            emit_package(cli, *json, &report)
        }

        Command::Jsr { package, json } => {
            let spec = PackageSpec::parse_jsr(package)?;
            let mut report = auditor.audit(Ecosystem::Jsr, &spec, &[], now_seconds(), None)?;
            allowlist.apply(&mut report);
            emit_package(cli, *json, &report)
        }

        Command::Go { package, json } => {
            let spec = PackageSpec::parse_go(package)?;
            let mut report = auditor.audit(Ecosystem::Go, &spec, &[], now_seconds(), None)?;
            allowlist.apply(&mut report);
            emit_package(cli, *json, &report)
        }

        Command::Crates { package, json } => {
            let spec = PackageSpec::parse_crates(package)?;
            let mut report = auditor.audit(Ecosystem::CratesIo, &spec, &[], now_seconds(), None)?;
            allowlist.apply(&mut report);
            emit_package(cli, *json, &report)
        }

        Command::Pypi { package, json } => {
            let spec = PackageSpec::parse_pypi(package)?;
            // PyPI has no lockfile parser yet, so only the seed list applies.
            let mut report = auditor.audit(Ecosystem::Pypi, &spec, &[], now_seconds(), None)?;
            allowlist.apply(&mut report);
            emit_package(cli, *json, &report)
        }

        Command::Audit {
            lockfile: path,
            json,
            format,
            output,
            baseline,
            write_baseline,
            include_vendored,
        } => {
            let format = format.unwrap_or(if *json {
                OutputFormat::Json
            } else {
                OutputFormat::Human
            });
            commands::audit::run_audit(
                &auditor,
                &allowlist,
                path,
                commands::audit::Output {
                    format,
                    destination: output.as_deref(),
                },
                commands::audit::BaselineArgs {
                    read: baseline.as_deref(),
                    write: write_baseline.as_deref(),
                },
                cli,
                jobs,
                *include_vendored,
            )
        }

        Command::Fix {
            lockfile: path,
            apply,
            major,
            json,
        } => commands::fix::run_fix(
            &auditor,
            &allowlist,
            path,
            commands::fix::Options {
                apply: *apply,
                major: *major,
                json: *json,
            },
            cli,
            jobs,
        ),

        Command::Completions { shell } => {
            let mut command = dep_vet::cli::command();
            // Generate into memory first: clap_complete panics when stdout is a
            // pipe that closed early, and bash/fish/PowerShell output exceeds a
            // pipe buffer.
            let mut buffer = Vec::new();
            clap_complete::generate(*shell, &mut command, "dep-vet", &mut buffer);
            let text = String::from_utf8_lossy(&buffer);
            match commands::output::write_stdout(&text) {
                Ok(()) => Ok(0),
                Err(error) if error.kind() == io::ErrorKind::BrokenPipe => Ok(0),
                Err(error) => Err(error.into()),
            }
        }
        Command::Man { roff } => {
            let mut source = Vec::new();
            clap_mangen::Man::new(dep_vet::cli::command()).render(&mut source)?;
            if *roff || !io::stdout().is_terminal() {
                // roff is the machine form: pipes and `man -l -` get it.
                let text = String::from_utf8_lossy(&source);
                return match commands::output::write_stdout(&text) {
                    Ok(()) => Ok(0),
                    Err(error) if error.kind() == io::ErrorKind::BrokenPipe => Ok(0),
                    Err(error) => Err(error.into()),
                };
            }
            // A terminal gets the readable form, not `.TH` and escape codes.
            let text = format!(
                "dep-vet manual\n\nThe roff page is printed when this output is piped:\n  dep-vet man | man -l -\nUse --roff to print the source here.\n\n{}",
                dep_vet::cli::command().render_long_help()
            );
            emit(&text, 0)
        }
        Command::Cache { action } => commands::cache::run(action.clone()),
        Command::Init {
            write,
            force,
            cooldown_days,
        } => commands::init::run(*write, *force, *cooldown_days).map_err(anyhow::Error::from),
        Command::Update { check, json } => Ok(dep_vet::update::run(&http, *check, *json)),
        Command::Sbom {
            lockfile,
            format,
            output,
        } => {
            let path = match lockfile {
                Some(path) => path.clone(),
                None => lockfile::nearest(std::path::Path::new(".")).ok_or_else(|| {
                    anyhow::anyhow!("no supported lockfile found; pass a lockfile path")
                })?,
            };
            let lock_format = lockfile::detect_existing(&path)?;
            let contents = lockfile::read(&path)?;
            let body = std::fs::read_to_string(&path)?;
            let project = if lock_format == lockfile::Format::Npm {
                dep_vet::sbom::npm_project(&body)
            } else {
                None
            };
            let mut inventory =
                dep_vet::sbom::inventory_for(lock_format, &body, &contents, project);
            if lock_format == lockfile::Format::Npm && inventory.edges.is_empty() {
                inventory
                    .notes
                    .push("no dependency relationships were readable".to_string());
            }
            let text = match format {
                SbomFormat::Cyclonedx => dep_vet::sbom::cyclonedx(
                    &inventory,
                    &path.display().to_string(),
                    now_seconds(),
                )?,
                SbomFormat::Spdx => {
                    dep_vet::sbom::spdx(&inventory, &path.display().to_string(), now_seconds())?
                }
            };
            if let Some(destination) = output {
                commands::output::ensure_distinct(&path, destination)?;
                std::fs::write(destination, format!("{text}\n")).map_err(|error| {
                    anyhow::anyhow!("writing {}: {error}", destination.display())
                })?;
                Ok(0)
            } else {
                emit(&text, 0)
            }
        }

        Command::Watch { lockfile } => {
            let path = match lockfile {
                Some(path) => path.clone(),
                None => lockfile::nearest(std::path::Path::new(".")).ok_or_else(|| {
                    anyhow::anyhow!("no supported lockfile found; pass a lockfile path")
                })?,
            };
            // A bad path must fail before the banner and the watcher: a typo
            // used to print "watching" and then loop forever on every event.
            lockfile::detect_existing(&path)?;
            let report = |path: &std::path::Path| {
                dep_vet::watch::ensure_file_target(path).map_err(anyhow::Error::msg)?;
                commands::audit::run_single_file_audit(
                    &auditor,
                    &allowlist,
                    path,
                    commands::audit::Output {
                        format: OutputFormat::Human,
                        destination: None,
                    },
                    commands::audit::BaselineArgs {
                        read: None,
                        write: None,
                    },
                    cli,
                    jobs,
                )
            };
            dep_vet::watch::watch(
                &path,
                || {
                    report(&path).map_err(|error| format!("{error:#}"))?;
                    let _ = commands::output::write_stdout(&human(
                        cli,
                        format!("watching {} (Ctrl-C to stop)", path.display()),
                    ));
                    Ok(())
                },
                || {
                    let _ = commands::output::write_stdout(&human(
                        cli,
                        "\n── change detected ──".to_string(),
                    ));
                    if let Err(error) = report(&path) {
                        eprintln!("dep-vet: audit failed: {error:#}; still watching");
                    }
                },
            )?;
            unreachable!("watch only returns on error")
        }

        Command::Tree {
            lockfile: path,
            json,
            depth,
            all,
        } => {
            if *all && depth.is_some() {
                anyhow::bail!("use either --all or --depth, not both");
            }
            let depth = if *all {
                None
            } else {
                match depth.as_deref().unwrap_or("1") {
                    value if value.eq_ignore_ascii_case("all") => None,
                    value => {
                        let Some(parsed) = value.parse::<usize>().ok().filter(|n| *n > 0) else {
                            anyhow::bail!(
                                "--depth must be a positive integer or 'all', got '{value}'"
                            );
                        };
                        Some(parsed)
                    }
                }
            };
            let path = match path {
                Some(path) => path.clone(),
                None => lockfile::nearest(std::path::Path::new(".")).ok_or_else(|| {
                    anyhow::anyhow!("no supported lockfile found; pass a lockfile path")
                })?,
            };
            let format = lockfile::detect_existing(&path)?;
            let body = std::fs::read_to_string(&path)?;
            let graph = dep_vet::graph::tree_from_lock(&format, &body)
                .map_err(|error| anyhow::anyhow!("{error}"))?;
            let text = if *json {
                serde_json::to_string_pretty(&graph)?
            } else {
                human(
                    cli,
                    dep_vet::graph::render_tree_with_depth(
                        &graph,
                        &path.display().to_string(),
                        depth,
                    ),
                )
            };
            // A dropped package is an incomplete graph, not a clean one.
            let code = if graph.has_missing_versions() {
                TOOL_ERROR
            } else {
                0
            };
            emit(&text, code)
        }

        Command::Lock {
            lockfile: path,
            base,
            json,
        } => {
            let base = match base {
                Some(base) => base.clone(),
                None => lockfile::default_base(path),
            };
            let report =
                commands::audit::diff_lockfile(&auditor, &allowlist, path, &base, true, jobs)?;
            let fail_on = cli.fail_threshold();
            let output = if *json {
                render_lock_json_with(&report, fail_on)?
            } else {
                human(
                    cli,
                    render_lock_human_with(&report, use_color(cli), fail_on),
                )
            };
            emit(&output, report.exit_code_with(fail_on))
        }

        Command::Outdated {
            lockfile,
            check,
            json,
        } => commands::outdated::run(
            commands::outdated::Environment {
                http: &http,
                router: &router,
                npm_default: npm_default.clone(),
                pypi_simple: pypi_simple.clone(),
            },
            lockfile,
            *check,
            *json,
            jobs,
            cli,
        ),
    }
}

fn local_candidates(cli: &Cli) -> Vec<String> {
    if cli.no_local {
        return Vec::new();
    }
    lockfile::nearest(std::path::Path::new("."))
        .and_then(|path| lockfile::read(&path).ok())
        .map(|contents| {
            contents
                .packages
                .iter()
                .map(|package| package.name.to_ascii_lowercase())
                .collect()
        })
        .unwrap_or_default()
}

fn run_guard(
    auditor: &Auditor,
    allowlist: &dep_vet::allowlist::Allowlist,
    check: bool,
    json: bool,
    command: &str,
    jobs: usize,
    cli: &Cli,
) -> anyhow::Result<u8> {
    let parsed = dep_vet::intent::parse(command);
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

    let mut packages = Vec::new();
    let mut errors = Vec::new();
    if check {
        let now = now_seconds();
        let outcomes = dep_vet::pool::run(
            specs.len(),
            jobs,
            |index| {
                let (ecosystem, spec) = &specs[index];
                commands::audit::audit_intent(auditor, *ecosystem, spec, now)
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
            allowlist.apply(report);
        }
    }

    let report = dep_vet::guard::GuardReport {
        command: command.to_string(),
        parse: parsed,
        packages,
        errors,
        checked: check,
    };
    let output = if json {
        report.to_json()
    } else {
        human(cli, report.to_human())
    };
    emit(&output, report.exit_code())
}

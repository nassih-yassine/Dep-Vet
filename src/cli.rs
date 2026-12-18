//! Command-line surface. Kept separate from `main` so it can be parsed in
//! tests without launching a binary.

use clap::{Parser, Subcommand};

#[derive(Debug, Parser)]
#[command(
    name = "dep-vet",
    version,
    about = "Check a package's risk before it enters your lockfile",
    after_help = "Examples:\n  dep-vet npm express@5.3.0\n  dep-vet audit package-lock.json\n  dep-vet guard --check -- npm install lodash@4.17.15\n  dep-vet fix package-lock.json --apply",
    long_about = None
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,

    /// Never emit ANSI colors
    #[arg(long, global = true, help_heading = "Global options")]
    pub no_color: bool,

    /// Use ASCII-only symbols in human output (env: DEPVET_ASCII=1)
    #[arg(long, global = true, help_heading = "Global options")]
    pub ascii: bool,

    /// Show every package's detail block and full evidence
    #[arg(long, global = true, help_heading = "Global options")]
    pub verbose: bool,

    /// Bypass the on-disk HTTP cache
    #[arg(long, global = true, help_heading = "Global options")]
    pub no_cache: bool,

    /// Never use the network; serve cached data only (missing data exits 3; fix --apply refused)
    #[arg(
        long,
        global = true,
        help_heading = "Global options",
        conflicts_with = "no_cache"
    )]
    pub offline: bool,

    /// Ignore the nearest package-lock.json when checking one package
    #[arg(long, global = true, help_heading = "Global options")]
    pub no_local: bool,

    /// Path to a dep-vet config file (default: nearest .depvet.toml, walking up)
    #[arg(
        long,
        global = true,
        help_heading = "Global options",
        value_name = "PATH"
    )]
    pub config: Option<std::path::PathBuf>,

    /// Allow DEPVET_*_BASE overrides (development only)
    #[arg(long, global = true, help_heading = "Global options")]
    pub dev_registry: bool,

    /// Lowest severity that fails the run (audit, lock, and single-package checks; default: warn)
    #[arg(long, global = true, help_heading = "Global options", value_enum)]
    pub fail_on: Option<FailOn>,

    /// Packages to audit at once (default: cores, at most 16; cap 32; env DEPVET_JOBS)
    #[arg(long, global = true, help_heading = "Global options", value_name = "N")]
    pub jobs: Option<usize>,
}

/// The severity threshold behind `--fail-on`. `warn` is the historical
/// behaviour: 0 clean, 1 warnings, 2 high risk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum FailOn {
    Info,
    Warn,
    High,
}

impl FailOn {
    pub fn threshold(self) -> crate::model::Severity {
        match self {
            Self::Info => crate::model::Severity::Info,
            Self::Warn => crate::model::Severity::Warn,
            Self::High => crate::model::Severity::High,
        }
    }
}

/// Report serialization. `--json` remains an alias for `--format json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum OutputFormat {
    Human,
    Json,
    Sarif,
}

/// SBOM serialization.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum SbomFormat {
    Cyclonedx,
    Spdx,
}

#[derive(Debug, Subcommand)]
pub enum HookAction {
    /// Serve a Claude Code PreToolUse hook on stdin
    Claude {
        /// Deny warnings and unchecked installs instead of asking/allowing
        #[arg(long)]
        strict: bool,
    },

    /// Serve a Codex PreToolUse hook on stdin
    Codex {
        /// Deny warnings and unchecked installs instead of warning/allowing
        #[arg(long)]
        strict: bool,
    },

    /// Serve a Cursor shell-execution hook on stdin
    Cursor {
        /// Deny warnings and unchecked commands instead of asking/allowing
        #[arg(long)]
        strict: bool,
    },

    /// Merge the hook into an agent's settings
    Install {
        /// Hook target (claude, codex, cursor, git, opencode)
        target: String,

        /// Project settings (for example .claude/settings.json)
        #[arg(long)]
        project: bool,

        /// User settings (for example ~/.claude/settings.json)
        #[arg(long)]
        user: bool,

        /// Deny warnings and unchecked installs
        #[arg(long)]
        strict: bool,

        /// Actually write; without this only the diff is printed
        #[arg(long)]
        write: bool,
    },

    /// Remove the hook from an agent's settings
    Uninstall {
        /// Hook target (claude, codex, cursor, git, opencode)
        target: String,

        /// Project settings (for example .claude/settings.json)
        #[arg(long)]
        project: bool,

        /// User settings (for example ~/.claude/settings.json)
        #[arg(long)]
        user: bool,

        /// Actually write; without this only the diff is printed
        #[arg(long)]
        write: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Vet an npm package before adding it
    Npm {
        /// Package name with optional exact version or dist-tag: express@5.1.0
        package: String,

        /// Print machine-readable JSON instead of a human report
        #[arg(long)]
        json: bool,
    },

    /// Vet a PyPI package before adding it
    Pypi {
        /// Package name with optional exact version: requests==2.31.0
        package: String,

        /// Print machine-readable JSON instead of a human report
        #[arg(long)]
        json: bool,
    },

    /// Vet a crates.io crate before adding it
    Crates {
        /// Crate name with optional exact version: serde@1.0.229
        package: String,

        /// Print machine-readable JSON instead of a human report
        #[arg(long)]
        json: bool,
    },

    /// Vet a Go module before adding it
    Go {
        /// Module path with optional version: github.com/gin-gonic/gin@v1.9.1
        package: String,

        /// Print machine-readable JSON instead of a human report
        #[arg(long)]
        json: bool,
    },

    /// AI agent hooks
    Hook {
        #[command(subcommand)]
        action: HookAction,
    },

    /// Serve the Model Context Protocol over stdio
    Mcp {
        /// Print a ready .mcp.json snippet and the `claude mcp add` line
        #[arg(long)]
        print_config: bool,
    },

    /// Vet the packages an install command would fetch
    Guard {
        /// Audit the packages (otherwise only parse the command)
        #[arg(long)]
        check: bool,

        /// Print machine-readable JSON instead of a human report
        #[arg(long)]
        json: bool,

        /// Read the command from stdin instead of argv
        #[arg(long)]
        stdin: bool,

        /// The command to inspect, after `--`
        #[arg(last = true)]
        command: Vec<String>,
    },

    /// Audit every package installed by a lockfile, a package.json's declared dependencies, or every lockfile under a directory
    Audit {
        /// Lockfile, package.json, or a workspace directory (for example .) to audit every lockfile inside it
        lockfile: std::path::PathBuf,

        /// Print machine-readable JSON instead of a human report
        #[arg(long)]
        json: bool,

        /// Report format (--json is an alias for --format json)
        #[arg(long, value_enum, conflicts_with = "json")]
        format: Option<OutputFormat>,

        /// Write the report to a file instead of stdout
        #[arg(short = 'o', long, value_name = "PATH")]
        output: Option<std::path::PathBuf>,

        /// Accept findings recorded in this baseline file, resolved next to the lockfile
        #[arg(long, value_name = "PATH")]
        baseline: Option<std::path::PathBuf>,

        /// Write the current findings to this baseline file
        #[arg(long, value_name = "PATH")]
        write_baseline: Option<std::path::PathBuf>,

        /// Include vendor and target trees in workspace discovery; .git and node_modules stay skipped (normal workspace limits still apply)
        #[arg(long)]
        include_vendored: bool,
    },

    /// Print the update each finding needs, and optionally run it
    Fix {
        /// Path to the lockfile to fix
        lockfile: std::path::PathBuf,

        /// Run the commands instead of printing them
        #[arg(long)]
        apply: bool,

        /// Allow a fix that crosses a major version
        #[arg(long)]
        major: bool,

        /// Print machine-readable JSON instead of a human plan
        #[arg(long)]
        json: bool,
    },

    /// Resolve a dependency tree without installing it
    Plan {
        /// Ecosystem: npm or maven
        ecosystem: String,

        /// Package with optional version or range (express@5), or a pom.xml path
        package: String,

        /// Print machine-readable JSON instead of a human tree
        #[arg(long)]
        json: bool,

        /// Activate a Maven profile (repeatable)
        #[arg(long = "profiles", short = 'P', value_name = "NAME")]
        profiles: Vec<String>,

        /// Maven system property name=value (repeatable)
        #[arg(long = "define", short = 'D', value_name = "NAME=VALUE")]
        defines: Vec<String>,
    },

    /// Write a CycloneDX or SPDX inventory from a lockfile
    Sbom {
        /// Lockfile to read: npm, Cargo, yarn, Composer, Poetry, uv, NuGet, or Gemfile (default: nearest)
        lockfile: Option<std::path::PathBuf>,

        /// SBOM format
        #[arg(long, value_enum, default_value = "cyclonedx")]
        format: SbomFormat,

        /// Write the SBOM to a file instead of stdout
        #[arg(short = 'o', long, value_name = "PATH")]
        output: Option<std::path::PathBuf>,
    },

    /// Re-audit a lockfile every time it changes on disk
    Watch {
        /// Lockfile to watch (default: nearest supported lockfile)
        lockfile: Option<std::path::PathBuf>,
    },

    /// Show the dependency graph a lockfile already resolved
    Tree {
        /// Lockfile to read: npm, Cargo, yarn, Composer, Poetry, uv, NuGet, or Gemfile (default: nearest)
        lockfile: Option<std::path::PathBuf>,

        /// Print machine-readable JSON instead of a human tree
        #[arg(long)]
        json: bool,

        /// Levels of dependencies to show (default: 1; use "all" for the full tree)
        #[arg(long, alias = "level", value_name = "N|all")]
        depth: Option<String>,

        /// Show every dependency level (same as --depth all)
        #[arg(long)]
        all: bool,
    },

    /// Vet a JSR package before adding it
    Jsr {
        /// Scoped package with optional exact version: @std/assert@1.0.19
        package: String,

        /// Print machine-readable JSON instead of a human report
        #[arg(long)]
        json: bool,
    },

    /// Vet a RubyGems gem before adding it
    Gem {
        /// Gem name with optional exact version: rack@3.2.9
        package: String,

        /// Print machine-readable JSON instead of a human report
        #[arg(long)]
        json: bool,
    },

    /// Vet a NuGet package before adding it
    Nuget {
        /// Package id with optional exact version: Newtonsoft.Json@13.0.3
        package: String,

        /// Print machine-readable JSON instead of a human report
        #[arg(long)]
        json: bool,
    },

    /// Vet a Maven artifact before adding it
    Maven {
        /// group:artifact with optional exact version: org.slf4j:slf4j-api@2.0.17
        package: String,

        /// Print machine-readable JSON instead of a human report
        #[arg(long)]
        json: bool,
    },

    /// Vet a Composer package before adding it
    Composer {
        /// vendor/package with optional exact version: monolog/monolog@3.13.0
        package: String,

        /// Print machine-readable JSON instead of a human report
        #[arg(long)]
        json: bool,
    },

    /// Vet a Dart or Flutter package before adding it
    Pub {
        /// Package name with optional exact version: http@1.2.2
        package: String,

        /// Print machine-readable JSON instead of a human report
        #[arg(long)]
        json: bool,
    },

    /// Scan MCP server configs without starting the servers
    McpConfig {
        /// Config file or directory (default: the known names in this directory)
        path: Option<std::path::PathBuf>,

        /// Also scan the per-user Claude, Cursor, Windsurf, VS Code, Cline, Gemini, and Codex configs
        #[arg(long)]
        user: bool,

        /// Print machine-readable JSON instead of a human report
        #[arg(long)]
        json: bool,
    },

    /// Scan agent instruction files for hidden or injected text
    Instructions {
        /// File or directory (default: AGENTS.md, CLAUDE.md, GEMINI.md, and .cursor/rules here)
        path: Option<std::path::PathBuf>,

        /// Print machine-readable JSON instead of a human report
        #[arg(long)]
        json: bool,
    },

    /// Scan GitHub Actions workflows for supply-chain risks
    Workflows {
        /// Workflow file or directory (default: .github/workflows)
        path: Option<std::path::PathBuf>,

        /// Do not report local actions that run after a pull request checkout
        #[arg(long)]
        allow_unsafe_pr_checkout: bool,

        /// Print machine-readable JSON instead of a human report
        #[arg(long)]
        json: bool,
    },

    /// Inspect a release archive without installing it
    Inspect {
        /// Ecosystem: npm, pypi, crates, go, jsr, gem, nuget, maven, composer, pub
        ecosystem: String,

        /// Package with an exact version: lodash@4.17.20
        package: String,

        /// Print machine-readable JSON instead of a human report
        #[arg(long)]
        json: bool,
    },

    /// Print a shell completion script to stdout
    Completions {
        /// Shell to generate for
        #[arg(value_enum)]
        shell: clap_complete::Shell,
    },

    /// Print the manual: readable text on a terminal, roff when piped
    Man {
        /// Print the roff source even on a terminal
        #[arg(long)]
        roff: bool,
    },

    /// Inspect or clear the on-disk HTTP cache
    Cache {
        #[command(subcommand)]
        action: CacheAction,
    },

    /// Adopt dep-vet here: config, CI caller, and agent instructions
    Init {
        /// Create the files; without this, everything is printed
        #[arg(long)]
        write: bool,

        /// Overwrite files that already exist
        #[arg(long)]
        force: bool,

        /// Also emit native package-manager cooldown configs for this many days (1-365)
        #[arg(long, value_name = "DAYS")]
        cooldown_days: Option<u32>,
    },

    /// Report the latest release and how to update this install
    Update {
        /// Exit 1 when a newer release exists, 0 when current, 3 on failure
        #[arg(long)]
        check: bool,

        /// Print machine-readable JSON instead of a human report
        #[arg(long)]
        json: bool,
    },

    /// Compare two releases of the same package by archive contents
    Diff {
        /// Ecosystem: npm, pypi, crates, go, jsr, gem, nuget, maven, composer, pub
        ecosystem: String,

        /// Older release, with an exact version
        from: String,

        /// Newer release, with an exact version
        to: String,

        /// Print machine-readable JSON instead of a human report
        #[arg(long)]
        json: bool,
    },

    /// Audit every dependency a lockfile change adds
    Lock {
        /// Lockfile to read: package-lock.json, Cargo.lock, uv.lock, pnpm-lock.yaml, …
        lockfile: std::path::PathBuf,

        /// Git revision to compare against (default: origin's default branch, else HEAD)
        #[arg(long)]
        base: Option<String>,

        /// Print machine-readable JSON instead of a human report
        #[arg(long)]
        json: bool,
    },

    /// List lockfile packages whose version is behind the latest release
    Outdated {
        /// Lockfile to read: package-lock.json, Cargo.lock, uv.lock, pnpm-lock.yaml, …
        lockfile: std::path::PathBuf,

        /// Exit 1 when anything is outdated, 0 when current, 3 when incomplete
        #[arg(long)]
        check: bool,

        /// Print machine-readable JSON instead of a human table
        #[arg(long)]
        json: bool,
    },
}

/// The clap command tree with help scoped to what each subcommand honours.
/// Global flags stay parseable everywhere (main rejects them where they would
/// be ignored); they are hidden from the help of commands that do not use
/// them, so a copied `--help` line cannot fail.
pub fn command() -> clap::Command {
    let mut command = <Cli as clap::CommandFactory>::command();
    command.build();
    let names: Vec<String> = command
        .get_subcommands()
        .filter(|sub| {
            sub.get_arguments()
                .any(|arg| arg.get_id().as_str() == "fail_on")
        })
        .map(|sub| sub.get_name().to_string())
        .collect();
    for name in names {
        let honours_fail_on = matches!(
            name.as_str(),
            "audit"
                | "lock"
                | "npm"
                | "pypi"
                | "crates"
                | "go"
                | "jsr"
                | "gem"
                | "nuget"
                | "maven"
                | "composer"
                | "pub"
        );
        let uses_jobs = matches!(
            name.as_str(),
            "audit" | "lock" | "watch" | "guard" | "mcp" | "fix" | "outdated"
        );
        let uses_local = name == "npm";
        let mut hide: Vec<&str> = Vec::new();
        if !honours_fail_on {
            hide.push("fail_on");
        }
        if !uses_jobs {
            hide.push("jobs");
        }
        if !uses_local {
            hide.push("no_local");
        }
        if hide.is_empty() {
            continue;
        }
        command = command.mut_subcommand(&name, move |sub| {
            let mut sub = sub;
            for id in &hide {
                sub = sub.mut_arg(*id, |arg| arg.hide(true));
            }
            sub
        });
    }
    command
}

impl Cli {
    /// `--fail-on` resolved against its default. `None` in the parsed struct is
    /// what lets an explicit `--fail-on warn` be told apart from no flag.
    pub fn fail_threshold(&self) -> crate::model::Severity {
        self.fail_on.unwrap_or(FailOn::Warn).threshold()
    }

    /// The commands that fan out over packages. Only they read `DEPVET_JOBS`:
    /// an environment variable must not disable the hook (which reads stdin
    /// before it can argue) or an offline command that ignores concurrency.
    pub fn runs_audits(&self) -> bool {
        matches!(
            &self.command,
            Command::Audit { .. }
                | Command::Lock { .. }
                | Command::Watch { .. }
                | Command::Guard { .. }
                | Command::Mcp { .. }
                | Command::Outdated { .. }
        )
    }

    /// The commands whose exit code comes from findings. Everything else owns
    /// its exit code (`guard` has the hook contract, `update` means "newer",
    /// `plan`/`tree`/`sbom` report structure), so `--fail-on` is rejected
    /// instead of silently ignored.
    pub fn honours_fail_on(&self) -> bool {
        matches!(
            &self.command,
            Command::Audit { .. }
                | Command::Lock { .. }
                | Command::Npm { .. }
                | Command::Pypi { .. }
                | Command::Crates { .. }
                | Command::Go { .. }
                | Command::Jsr { .. }
                | Command::Gem { .. }
                | Command::Nuget { .. }
                | Command::Maven { .. }
                | Command::Composer { .. }
                | Command::Pub { .. }
        )
    }

    /// True when this invocation prints a human report a hint may follow.
    /// Machine formats, hooks, MCP, watch and update are excluded.
    pub fn human_report(&self) -> bool {
        match &self.command {
            Command::Npm { json, .. }
            | Command::Pypi { json, .. }
            | Command::Crates { json, .. }
            | Command::Go { json, .. }
            | Command::Plan { json, .. }
            | Command::Tree { json, .. }
            | Command::Jsr { json, .. }
            | Command::Gem { json, .. }
            | Command::Nuget { json, .. }
            | Command::Maven { json, .. }
            | Command::Composer { json, .. }
            | Command::Pub { json, .. }
            | Command::Workflows { json, .. }
            | Command::McpConfig { json, .. }
            | Command::Instructions { json, .. }
            | Command::Inspect { json, .. }
            | Command::Diff { json, .. }
            | Command::Lock { json, .. }
            | Command::Outdated { json, .. } => !*json,
            Command::Fix { json, .. } => !*json,
            Command::Audit {
                json,
                format,
                output,
                ..
            } => !*json && format.is_none() && output.is_none(),
            Command::Hook { .. }
            | Command::Mcp { .. }
            | Command::Guard { .. }
            | Command::Sbom { .. }
            | Command::Watch { .. }
            | Command::Completions { .. }
            | Command::Man { .. }
            | Command::Cache { .. }
            | Command::Init { .. }
            | Command::Update { .. } => false,
        }
    }
}

fn parse_sha256(value: &str) -> Result<String, String> {
    if value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(format!(
            "expected 64 hex characters for a SHA-256 digest, got {value:?}"
        ));
    }
    Ok(value.to_ascii_lowercase())
}

#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
pub enum CacheAction {
    /// Show the cache path, size, entry count, and age range
    Info,
    /// Delete the cache database; the next audit refetches
    Clear,
    /// Run SQLite's integrity check
    Verify,
    /// Write the cache to a portable gzip bundle for offline use
    Export {
        /// Bundle file to write
        path: std::path::PathBuf,
    },
    /// Merge a producer-trusted cache bundle for offline use
    Import {
        /// Bundle file to read
        path: std::path::PathBuf,
        /// Optional SHA-256 of the compressed bundle to verify before importing
        #[arg(long, value_name = "HEX", value_parser = parse_sha256)]
        sha256: Option<String>,
    },
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn completions_are_generated_for_every_supported_shell() {
        for shell in [
            clap_complete::Shell::Bash,
            clap_complete::Shell::Zsh,
            clap_complete::Shell::Fish,
            clap_complete::Shell::PowerShell,
        ] {
            let mut command = Cli::command();
            let mut out = Vec::new();
            clap_complete::generate(shell, &mut command, "dep-vet", &mut out);
            let text = String::from_utf8(out).expect("completion is utf-8");
            assert!(
                text.contains("dep-vet"),
                "{shell:?} produced no command name"
            );
            assert!(text.len() > 200, "{shell:?} produced a stub: {text}");
        }
    }

    #[test]
    fn the_man_page_names_the_binary_and_documents_subcommands() {
        let mut out = Vec::new();
        clap_mangen::Man::new(Cli::command())
            .render(&mut out)
            .expect("render man page");
        let text = String::from_utf8(out).expect("man page is utf-8");
        assert!(text.contains(".TH dep-vet"), "{text}");
        assert!(text.contains("audit"), "man page should document audit");
        assert!(text.contains("fix"), "man page should document fix");
    }

    #[test]
    fn parses_npm_command() {
        let cli = Cli::try_parse_from(["dep-vet", "npm", "express@5.1.0"]).unwrap();
        match cli.command {
            Command::Npm { package, json } => {
                assert_eq!(package, "express@5.1.0");
                assert!(!json);
            }
            _ => panic!("expected npm command"),
        }
        assert!(!cli.no_color);
    }

    #[test]
    fn parses_json_flag() {
        let cli = Cli::try_parse_from(["dep-vet", "npm", "express", "--json"]).unwrap();
        match cli.command {
            Command::Npm { json, .. } => assert!(json),
            _ => panic!("expected npm command"),
        }
    }

    #[test]
    fn parses_instructions_command() {
        let cli = Cli::try_parse_from(["dep-vet", "instructions", "--json"]).unwrap();
        match cli.command {
            Command::Instructions { path, json } => {
                assert!(path.is_none());
                assert!(json);
            }
            _ => panic!("expected instructions command"),
        }
    }

    #[test]
    fn no_color_is_global() {
        let cli = Cli::try_parse_from(["dep-vet", "--no-color", "npm", "express"]).unwrap();
        assert!(cli.no_color);
    }

    #[test]
    fn no_cache_is_global() {
        let cli = Cli::try_parse_from(["dep-vet", "npm", "express", "--no-cache"]).unwrap();
        assert!(cli.no_cache);
        assert!(!cli.no_color);
    }

    #[test]
    fn offline_is_global_and_conflicts_with_no_cache() {
        let cli = Cli::try_parse_from(["dep-vet", "--offline", "npm", "express"]).unwrap();
        assert!(cli.offline);
        let error = Cli::try_parse_from(["dep-vet", "--offline", "--no-cache", "npm", "express"])
            .unwrap_err();
        assert!(error.to_string().contains("cannot be used with"), "{error}");
    }

    #[test]
    fn parses_pypi_command() {
        let cli = Cli::try_parse_from(["dep-vet", "pypi", "requests==2.31.0"]).unwrap();
        match cli.command {
            Command::Pypi { package, json } => {
                assert_eq!(package, "requests==2.31.0");
                assert!(!json);
            }
            _ => panic!("expected pypi command"),
        }
    }

    #[test]
    fn parses_diff_command() {
        let cli =
            Cli::try_parse_from(["dep-vet", "diff", "npm", "lodash@4.17.20", "lodash@4.17.21"])
                .unwrap();
        match cli.command {
            Command::Diff {
                ecosystem,
                from,
                to,
                json,
            } => {
                assert_eq!(ecosystem, "npm");
                assert_eq!(from, "lodash@4.17.20");
                assert_eq!(to, "lodash@4.17.21");
                assert!(!json);
            }
            _ => panic!("expected diff command"),
        }
    }

    #[test]
    fn parses_inspect_command() {
        let cli = Cli::try_parse_from(["dep-vet", "inspect", "npm", "lodash@4.17.20"]).unwrap();
        match cli.command {
            Command::Inspect {
                ecosystem,
                package,
                json,
            } => {
                assert_eq!(ecosystem, "npm");
                assert_eq!(package, "lodash@4.17.20");
                assert!(!json);
            }
            _ => panic!("expected inspect command"),
        }
    }

    #[test]
    fn parses_pub_command() {
        let cli = Cli::try_parse_from(["dep-vet", "pub", "http@1.2.2"]).unwrap();
        match cli.command {
            Command::Pub { package, json } => {
                assert_eq!(package, "http@1.2.2");
                assert!(!json);
            }
            _ => panic!("expected pub command"),
        }
    }

    #[test]
    fn parses_composer_command() {
        let cli = Cli::try_parse_from(["dep-vet", "composer", "monolog/monolog@3.13.0"]).unwrap();
        match cli.command {
            Command::Composer { package, json } => {
                assert_eq!(package, "monolog/monolog@3.13.0");
                assert!(!json);
            }
            _ => panic!("expected composer command"),
        }
    }

    #[test]
    fn parses_maven_command() {
        let cli = Cli::try_parse_from(["dep-vet", "maven", "org.slf4j:slf4j-api@2.0.17"]).unwrap();
        match cli.command {
            Command::Maven { package, json } => {
                assert_eq!(package, "org.slf4j:slf4j-api@2.0.17");
                assert!(!json);
            }
            _ => panic!("expected maven command"),
        }
    }

    #[test]
    fn parses_nuget_command() {
        let cli = Cli::try_parse_from(["dep-vet", "nuget", "Newtonsoft.Json@13.0.3"]).unwrap();
        match cli.command {
            Command::Nuget { package, json } => {
                assert_eq!(package, "Newtonsoft.Json@13.0.3");
                assert!(!json);
            }
            _ => panic!("expected nuget command"),
        }
    }

    #[test]
    fn parses_gem_command() {
        let cli = Cli::try_parse_from(["dep-vet", "gem", "rack@3.2.9"]).unwrap();
        match cli.command {
            Command::Gem { package, json } => {
                assert_eq!(package, "rack@3.2.9");
                assert!(!json);
            }
            _ => panic!("expected gem command"),
        }
    }

    #[test]
    fn parses_jsr_command() {
        let cli = Cli::try_parse_from(["dep-vet", "jsr", "@std/assert@1.0.19"]).unwrap();
        match cli.command {
            Command::Jsr { package, json } => {
                assert_eq!(package, "@std/assert@1.0.19");
                assert!(!json);
            }
            _ => panic!("expected jsr command"),
        }
    }

    #[test]
    fn parses_watch_command() {
        let cli = Cli::try_parse_from(["dep-vet", "watch", "Cargo.lock"]).unwrap();
        match cli.command {
            Command::Watch { lockfile } => {
                assert_eq!(lockfile, Some(std::path::PathBuf::from("Cargo.lock")));
            }
            _ => panic!("expected watch command"),
        }
        let cli = Cli::try_parse_from(["dep-vet", "watch"]).unwrap();
        assert!(matches!(cli.command, Command::Watch { lockfile: None }));
    }

    #[test]
    fn parses_audit_command() {
        let cli = Cli::try_parse_from(["dep-vet", "audit", "package-lock.json"]).unwrap();
        match cli.command {
            Command::Audit {
                lockfile,
                json,
                format,
                output,
                baseline,
                write_baseline,
                include_vendored,
            } => {
                assert!(!include_vendored);
                assert_eq!(lockfile, std::path::PathBuf::from("package-lock.json"));
                assert!(!json);
                assert!(format.is_none());
                assert!(output.is_none());
                assert!(baseline.is_none());
                assert!(write_baseline.is_none());
            }
            _ => panic!("expected audit command"),
        }
    }

    #[test]
    fn parses_fix_command() {
        let cli =
            Cli::try_parse_from(["dep-vet", "fix", "package-lock.json", "--apply", "--major"])
                .unwrap();
        match cli.command {
            Command::Fix {
                lockfile,
                apply,
                major,
                json,
            } => {
                assert_eq!(lockfile, std::path::PathBuf::from("package-lock.json"));
                assert!(apply);
                assert!(major);
                assert!(!json);
            }
            _ => panic!("expected fix command"),
        }
    }

    #[test]
    fn parses_plan_command() {
        let cli = Cli::try_parse_from(["dep-vet", "plan", "npm", "express@^5"]).unwrap();
        match cli.command {
            Command::Plan {
                ecosystem,
                package,
                json,
                ..
            } => {
                assert_eq!(ecosystem, "npm");
                assert_eq!(package, "express@^5");
                assert!(!json);
            }
            _ => panic!("expected plan command"),
        }
    }

    #[test]
    fn parses_sbom_command() {
        let cli = Cli::try_parse_from(["dep-vet", "sbom", "package-lock.json"]).unwrap();
        match cli.command {
            Command::Sbom {
                lockfile,
                format,
                output,
            } => {
                assert_eq!(
                    lockfile,
                    Some(std::path::PathBuf::from("package-lock.json"))
                );
                assert_eq!(format, SbomFormat::Cyclonedx);
                assert!(output.is_none());
            }
            _ => panic!("expected sbom command"),
        }
        let cli =
            Cli::try_parse_from(["dep-vet", "sbom", "--format", "spdx", "-o", "bom.json"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::Sbom {
                format: SbomFormat::Spdx,
                output: Some(_),
                ..
            }
        ));
    }

    #[test]
    fn parses_go_command() {
        let cli =
            Cli::try_parse_from(["dep-vet", "go", "github.com/gin-gonic/gin@v1.9.1"]).unwrap();
        match cli.command {
            Command::Go { package, json } => {
                assert_eq!(package, "github.com/gin-gonic/gin@v1.9.1");
                assert!(!json);
            }
            _ => panic!("expected go command"),
        }
    }

    #[test]
    fn parses_crates_command() {
        let cli = Cli::try_parse_from(["dep-vet", "crates", "serde@1.0.229"]).unwrap();
        match cli.command {
            Command::Crates { package, json } => {
                assert_eq!(package, "serde@1.0.229");
                assert!(!json);
            }
            _ => panic!("expected crates command"),
        }
    }

    #[test]
    fn parses_lock_command() {
        let cli = Cli::try_parse_from(["dep-vet", "lock", "package-lock.json"]).unwrap();
        match cli.command {
            Command::Lock {
                lockfile,
                base,
                json,
            } => {
                assert_eq!(lockfile, std::path::PathBuf::from("package-lock.json"));
                assert_eq!(base, None);
                assert!(!json);
            }
            _ => panic!("expected lock command"),
        }
    }

    #[test]
    fn lock_base_and_json_can_be_overridden() {
        let cli = Cli::try_parse_from([
            "dep-vet",
            "lock",
            "package-lock.json",
            "--base",
            "origin/main",
            "--json",
        ])
        .unwrap();
        match cli.command {
            Command::Lock { base, json, .. } => {
                assert_eq!(base.as_deref(), Some("origin/main"));
                assert!(json);
            }
            _ => panic!("expected lock command"),
        }
    }

    #[test]
    fn no_local_is_global() {
        let cli = Cli::try_parse_from(["dep-vet", "npm", "express", "--no-local"]).unwrap();
        assert!(cli.no_local);
        assert!(!cli.no_cache);
    }

    #[test]
    fn config_path_is_global() {
        let cli = Cli::try_parse_from(["dep-vet", "npm", "express", "--config", "x.toml"]).unwrap();
        assert_eq!(cli.config, Some(std::path::PathBuf::from("x.toml")));
    }

    #[test]
    fn requires_a_subcommand() {
        assert!(Cli::try_parse_from(["dep-vet"]).is_err());
    }

    #[test]
    fn rejects_unknown_subcommands() {
        assert!(Cli::try_parse_from(["dep-vet", "sbt", "com.example:thing"]).is_err());
    }

    #[test]
    fn rejects_unknown_flags() {
        assert!(Cli::try_parse_from(["dep-vet", "npm", "express", "--pretty"]).is_err());
    }
}

//! Line-wise GitHub Actions workflow scan.
//!
//! Workflow YAML is read without a YAML crate, the same way pnpm lockfiles are:
//! the rules only need a handful of keys, and a full parser would add a
//! dependency (and a panic surface) to a supply-chain tool.
//!
//! The scan is deliberately conservative: it reports what the text shows and
//! never claims a workflow is safe.

use std::path::{Path, PathBuf};

use crate::model::{Evidence, Finding, Severity};

/// Refuse to read an absurdly large "workflow"; real ones are a few kilobytes.
const MAX_FILE_BYTES: u64 = 5 * 1024 * 1024;

const UNPINNED_REFERENCE: &str = "https://docs.github.com/en/actions/security-guides/security-hardening-for-github-actions#using-third-party-actions";
const PR_TARGET_REFERENCE: &str =
    "https://securitylab.github.com/research/github-actions-preventing-pwn-requests/";
const INJECTION_REFERENCE: &str = "https://docs.github.com/en/actions/security-guides/security-hardening-for-github-actions#understanding-the-risk-of-script-injections";
const PERMISSIONS_REFERENCE: &str = "https://docs.github.com/en/actions/writing-workflows/choosing-what-your-workflow-does/controlling-permissions-for-github_token";
const CURL_PIPE_REFERENCE: &str = "https://docs.github.com/en/actions/security-guides/security-hardening-for-github-actions#using-an-intermediate-environment-variable";
const SECRET_ECHO_REFERENCE: &str = "https://docs.github.com/en/actions/security-guides/security-hardening-for-github-actions#storing-credentials";
const PERSIST_CREDENTIALS_REFERENCE: &str = "https://docs.github.com/en/actions/security-guides/security-hardening-for-github-actions#considering-cross-repository-access";
const SELF_HOSTED_REFERENCE: &str = "https://docs.github.com/en/actions/hosting-your-own-runners/managing-self-hosted-runners/about-self-hosted-runners#self-hosted-runners-are-not-guaranteed-to-be-secure";
const SECRETS_INHERIT_REFERENCE: &str = "https://docs.github.com/en/actions/sharing-automations/reusing-workflows#passing-inputs-and-secrets-to-a-reusable-workflow";
const CONTEXTS_REFERENCE: &str = "https://docs.github.com/en/actions/learn-github-actions/contexts";
const EXPRESSIONS_REFERENCE: &str =
    "https://docs.github.com/en/actions/learn-github-actions/expressions";
const CONTAINER_REFERENCE: &str = "https://docs.github.com/en/actions/writing-workflows/choosing-what-your-workflow-does/running-jobs-in-a-container";
const CONTAINER_CREDENTIALS_REFERENCE: &str = "https://docs.github.com/en/actions/writing-workflows/choosing-what-your-workflow-does/running-jobs-in-a-container#defining-container-credentials";
const UNSAFE_COMMANDS_REFERENCE: &str =
    "https://docs.github.com/en/actions/reference/workflow-commands-for-github-actions";

#[derive(Debug, thiserror::Error)]
pub enum WorkflowError {
    #[error("could not read {path}: {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("{path} is larger than {MAX_FILE_BYTES} bytes; refusing to scan it")]
    TooLarge { path: String },
    #[error("{0} is not a file or directory")]
    NotADirectory(String),
}

/// What the text pass cannot see. Printed even on a clean scan so an empty
/// finding list never reads as full YAML analysis.
pub const SCOPE: &str = "text pass only; anchors, includes, and expressions are not evaluated; use zizmor or actionlint for YAML semantics";

#[derive(Debug, serde::Serialize)]
pub struct WorkflowReport {
    pub files: Vec<String>,
    pub findings: Vec<Finding>,
    pub not_checked: Vec<String>,
}

/// Choices the caller can make about rules that are high by default.
#[derive(Debug, Default, Clone, Copy)]
pub struct WorkflowOptions {
    /// Accept `uses: ./...` after checking out a pull request head.
    pub allow_unsafe_pr_checkout: bool,
}

impl WorkflowReport {
    pub fn empty() -> Self {
        Self {
            files: Vec::new(),
            findings: Vec::new(),
            not_checked: vec![SCOPE.to_string()],
        }
    }
    pub fn verdict(&self) -> Severity {
        self.findings
            .iter()
            .map(|finding| finding.severity)
            .max()
            .unwrap_or(Severity::Info)
    }

    pub fn exit_code(&self) -> u8 {
        self.verdict().exit_code()
    }
}

/// One `>> $GITHUB_ENV` / `>> $GITHUB_PATH` write, kept until the triggers are
/// known: under a privileged trigger the event field may sit on an earlier line
/// of the same run block.
struct EnvWrite {
    number: usize,
    text: String,
    same_line_event: bool,
    block_event: bool,
}

/// Scan one workflow file or a directory of `*.yml`/`*.yaml` files.
pub fn scan(path: &Path) -> Result<WorkflowReport, WorkflowError> {
    scan_with_options(path, WorkflowOptions::default())
}

/// Scan with explicit rule choices.
pub fn scan_with_options(
    path: &Path,
    options: WorkflowOptions,
) -> Result<WorkflowReport, WorkflowError> {
    let mut files = Vec::new();
    if path.is_dir() {
        let mut entries: Vec<PathBuf> = std::fs::read_dir(path)
            .map_err(|source| WorkflowError::Io {
                path: path.display().to_string(),
                source,
            })?
            .filter_map(Result::ok)
            .filter(|entry| entry.file_type().ok().is_some_and(|kind| kind.is_file()))
            .map(|entry| entry.path())
            .filter(|path| {
                path.extension()
                    .and_then(std::ffi::OsStr::to_str)
                    .is_some_and(|extension| {
                        extension.eq_ignore_ascii_case("yml")
                            || extension.eq_ignore_ascii_case("yaml")
                    })
            })
            .collect();
        entries.sort();
        files = entries;
    } else if path.is_file() {
        files.push(path.to_path_buf());
    } else {
        return Err(WorkflowError::NotADirectory(path.display().to_string()));
    }

    let mut report = WorkflowReport::empty();
    for file in files {
        let size = std::fs::metadata(&file)
            .map_err(|source| WorkflowError::Io {
                path: file.display().to_string(),
                source,
            })?
            .len();
        if size > MAX_FILE_BYTES {
            return Err(WorkflowError::TooLarge {
                path: file.display().to_string(),
            });
        }
        let body = std::fs::read_to_string(&file).map_err(|source| WorkflowError::Io {
            path: file.display().to_string(),
            source,
        })?;
        let name = file.display().to_string();
        report.files.push(name.clone());
        report.findings.extend(scan_text(&name, &body, options));
    }
    report.findings.sort_by(|a, b| {
        let file = |finding: &Finding| {
            finding
                .evidence
                .first()
                .map(|evidence| evidence.value.clone())
                .unwrap_or_default()
        };
        file(a)
            .cmp(&file(b))
            .then_with(|| line_of(a).cmp(&line_of(b)))
            .then_with(|| a.id.cmp(b.id))
    });
    Ok(report)
}

fn line_of(finding: &Finding) -> usize {
    finding
        .evidence
        .iter()
        .find_map(|evidence| evidence.label.strip_prefix("line "))
        .and_then(|line| line.parse().ok())
        .unwrap_or(0)
}

/// The rules, applied to already-clean text. Comments are stripped first so a
/// commented-out example never becomes a finding.
pub(crate) fn scan_text(path: &str, body: &str, options: WorkflowOptions) -> Vec<Finding> {
    let lines: Vec<&str> = body.lines().map(strip_comment).collect();
    let mut findings = Vec::new();
    let mut triggers: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    let mut in_triggers = false;
    let mut in_jobs = false;
    let mut current_job: Option<String> = None;
    let mut run_base: Option<usize> = None;
    let mut run_block: Vec<(usize, String)> = Vec::new();
    let mut runs_on_base: Option<usize> = None;
    let mut untrusted: Vec<(Option<String>, usize, String)> = Vec::new();
    let mut checkouts: Vec<(usize, usize, Option<String>)> = Vec::new();
    let mut local_actions: Vec<(Option<String>, usize, String)> = Vec::new();
    let mut self_hosted: Vec<(usize, String)> = Vec::new();
    let mut downloads: Vec<(usize, String)> = Vec::new();
    let mut secrets_inherit: Vec<(usize, String)> = Vec::new();
    let mut env_writes: Vec<EnvWrite> = Vec::new();
    let mut actor_gates: Vec<(usize, String, &'static str)> = Vec::new();
    let mut container_base: Option<usize> = None;
    let mut credentials_base: Option<usize> = None;

    for (index, line) in lines.iter().enumerate() {
        let number = index + 1;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let indent = line.len() - line.trim_start().len();

        if let Some(base) = run_base {
            if indent > base {
                run_block.push((number, trimmed.to_string()));
                findings.extend(run_rules(path, number, trimmed));
                if untrusted_ref(trimmed) {
                    untrusted.push((current_job.clone(), number, trimmed.to_string()));
                }
                continue;
            }
            if let Some((line, text)) = download_then_execute(&run_block) {
                findings.push(finding(
                    Rule {
                        id: "workflow-curl-pipe-shell",
                        severity: Severity::High,
                        title: "downloaded script is piped into a shell",
                        detail: "the workflow writes a download to disk and then executes it, with no checksum or review"
                            .to_string(),
                        reference: CURL_PIPE_REFERENCE,
                    },
                    path,
                    line,
                    &text,
                ));
            }
            env_writes.extend(env_writes_in_block(&run_block));
            run_block.clear();
            run_base = None;
        }

        if let Some(base) = runs_on_base {
            if indent > base {
                if trimmed.starts_with('-') && trimmed.to_ascii_lowercase().contains("self-hosted")
                {
                    self_hosted.push((number, trimmed.to_string()));
                }
                continue;
            }
            runs_on_base = None;
        }

        if indent == 0 {
            in_triggers = false;
            in_jobs = false;
            current_job = None;
            if starts_key(trimmed, "on") {
                in_triggers = true;
                collect_triggers(trimmed, &mut triggers);
                if has_trigger_line(trimmed, "pull_request_target") {
                    triggers.insert("pull_request_target".to_string());
                }
                continue;
            }
            if starts_key(trimmed, "jobs") {
                in_jobs = true;
            }
        } else if in_triggers {
            collect_triggers(trimmed, &mut triggers);
            continue;
        } else if in_jobs
            && indent == 2
            && trimmed.ends_with(':')
            && !trimmed.starts_with('-')
            && !trimmed.starts_with("steps")
        {
            current_job = Some(trimmed.trim_end_matches(':').to_string());
        }

        if trimmed.starts_with("permissions:") {
            let value = trimmed
                .split_once(':')
                .map(|(_, value)| value.trim())
                .unwrap_or_default();
            if value == "write-all" {
                findings.push(finding(
                    Rule {
                        id: "workflow-write-all",
                        severity: Severity::Warn,
                        title: "workflow grants write-all permissions",
                        detail: "every job gets write access to the repository token".to_string(),
                        reference: PERMISSIONS_REFERENCE,
                    },
                    path,
                    number,
                    trimmed,
                ));
            }
            continue;
        }

        if trimmed.starts_with("secrets:") {
            let value = trimmed
                .split_once(':')
                .map(|(_, value)| value.trim())
                .unwrap_or_default();
            if value == "inherit" {
                secrets_inherit.push((number, trimmed.to_string()));
            }
            continue;
        }

        if in_jobs {
            if let Some(base) = container_base {
                if indent > base && !trimmed.starts_with("- ") {
                    if credentials_base.is_some_and(|credentials| indent <= credentials) {
                        credentials_base = None;
                    }
                    if let Some(value) = trimmed.strip_prefix("image:") {
                        if let Some(reason) = unpinned_container_reason(value) {
                            findings.push(container_image_finding(path, number, trimmed, reason));
                        }
                    } else if let Some(value) = trimmed.strip_prefix("credentials:") {
                        if value.trim().is_empty() {
                            credentials_base = Some(indent);
                        }
                    } else if credentials_base.is_some_and(|base| indent > base)
                        && let Some(value) = trimmed
                            .strip_prefix("username:")
                            .or_else(|| trimmed.strip_prefix("password:"))
                        && hardcoded_credential(value)
                    {
                        findings.push(container_credentials_finding(path, number, trimmed));
                    }
                    continue;
                }
                container_base = None;
                credentials_base = None;
            }
            if indent == 4 {
                if let Some(value) = trimmed.strip_prefix("container:") {
                    let value = value.trim();
                    if value.is_empty() {
                        container_base = Some(indent);
                    } else if let Some(reason) = unpinned_container_reason(value) {
                        findings.push(container_image_finding(path, number, trimmed, reason));
                    }
                    continue;
                }
                if trimmed == "services:" {
                    container_base = Some(indent);
                    continue;
                }
            }
        }

        if let Some(value) = trimmed.strip_prefix("runs-on:") {
            if value.to_ascii_lowercase().contains("self-hosted") {
                self_hosted.push((number, trimmed.to_string()));
            } else if value.trim().is_empty() {
                // A YAML block list follows: `runs-on:` then `- self-hosted`.
                runs_on_base = Some(indent);
            }
            continue;
        }

        if let Some(uses) = uses_value(trimmed) {
            if let Some(reason) = unpinned_reason(uses) {
                findings.push(finding(
                    Rule {
                        id: "workflow-action-unpinned",
                        severity: Severity::Warn,
                        title: "action is not pinned to a commit",
                        detail: reason,
                        reference: UNPINNED_REFERENCE,
                    },
                    path,
                    number,
                    trimmed,
                ));
            }
            if uses.to_ascii_lowercase().starts_with("actions/checkout") {
                checkouts.push((number, indent, current_job.clone()));
            }
            if uses.starts_with("./") || uses.starts_with(".\\") {
                local_actions.push((current_job.clone(), number, trimmed.to_string()));
            }
            if uses
                .to_ascii_lowercase()
                .starts_with("actions/download-artifact")
            {
                downloads.push((number, trimmed.to_string()));
            }
            continue;
        }

        if let Some(rest) = stripped_block_scalar(trimmed) {
            let inline = rest.trim();
            if is_block_scalar(inline) {
                run_base = Some(indent);
            } else {
                findings.extend(run_rules(path, number, inline));
                if writes_env_file(inline) {
                    let same_line_event = event_field(inline).is_some();
                    env_writes.push(EnvWrite {
                        number,
                        text: trimmed.to_string(),
                        same_line_event,
                        block_event: same_line_event,
                    });
                }
            }
            if untrusted_ref(inline) {
                untrusted.push((current_job.clone(), number, trimmed.to_string()));
            }
            continue;
        }

        if allows_unsafe_commands(trimmed) {
            findings.push(finding(
                Rule {
                    id: "workflow-unsafe-commands",
                    severity: Severity::Warn,
                    title: "deprecated workflow commands are re-enabled",
                    detail: "ACTIONS_ALLOW_UNSECURE_COMMANDS=true restores ::set-env and ::add-path, which let untrusted output inject environment variables and PATH entries".to_string(),
                    reference: UNSAFE_COMMANDS_REFERENCE,
                },
                path,
                number,
                trimmed,
            ));
        }
        if let Some(form) = exposes_secrets_json(trimmed) {
            findings.push(secrets_json_finding(path, number, trimmed, form));
        }
        if let Some(actor) = actor_equality_gate(trimmed) {
            actor_gates.push((number, trimmed.to_string(), actor));
        }
        if let Some(field) = contains_substring_gate(trimmed) {
            findings.push(finding(
                Rule {
                    id: "workflow-contains-gate",
                    severity: Severity::Warn,
                    title: "contains() is used as a trust gate",
                    detail: format!(
                        "'contains({field}, ...)' is a substring check: any value that merely includes the expected text passes. Compare the exact value, or use a delimiter-terminated prefix"
                    ),
                    reference: EXPRESSIONS_REFERENCE,
                },
                path,
                number,
                trimmed,
            ));
        }
        if untrusted_ref(trimmed) {
            untrusted.push((current_job.clone(), number, trimmed.to_string()));
        }
    }

    if let Some((line, text)) = download_then_execute(&run_block) {
        findings.push(finding(
            Rule {
                id: "workflow-curl-pipe-shell",
                severity: Severity::High,
                title: "downloaded script is piped into a shell",
                detail: "the workflow writes a download to disk and then executes it, with no checksum or review"
                    .to_string(),
                reference: CURL_PIPE_REFERENCE,
            },
            path,
            line,
            &text,
        ));
    }

    env_writes.extend(env_writes_in_block(&run_block));

    let pull_request_target = triggers.contains("pull_request_target");
    let privileged = pull_request_target
        || triggers.contains("workflow_run")
        || triggers.contains("issue_comment");

    for write in &env_writes {
        let broadened = !write.same_line_event && privileged && write.block_event;
        if !write.same_line_event && !broadened {
            continue;
        }
        findings.push(finding(
            Rule {
                id: "workflow-env-file-injection",
                severity: Severity::Warn,
                title: "event data is written to GITHUB_ENV or GITHUB_PATH",
                detail: if write.same_line_event {
                    "a newline in an attacker-controlled value can add environment variables or PATH entries for later steps".to_string()
                } else {
                    "an event field appears earlier in this run block, and a privileged trigger runs it with the base repository token; a newline in the value can add environment variables or PATH entries for later steps".to_string()
                },
                reference: CURL_PIPE_REFERENCE,
            },
            path,
            write.number,
            &write.text,
        ));
    }

    if privileged {
        for (number, text, actor) in &actor_gates {
            findings.push(finding(
                Rule {
                    id: "workflow-bot-condition",
                    severity: Severity::Warn,
                    title: "actor equality is used as a gate",
                    detail: format!(
                        "'{actor} == ...' only compares a login; it says nothing about which code the privileged workflow checks out or runs"
                    ),
                    reference: CONTEXTS_REFERENCE,
                },
                path,
                *number,
                text,
            ));
        }
    }

    if triggers.contains("issue_comment") {
        let mut seen_jobs: Vec<String> = Vec::new();
        for (job, number, text) in &untrusted {
            if let Some(job) = job {
                if seen_jobs.iter().any(|seen| seen == job) {
                    continue;
                }
                seen_jobs.push(job.clone());
            }
            findings.push(finding(
                Rule {
                    id: "workflow-issue-comment-checkout",
                    severity: Severity::High,
                    title: "issue_comment checks out untrusted code",
                    detail: match job {
                        Some(job) => format!(
                            "job '{job}' runs from a comment with the base repository token and secrets, and checks out or fetches the commenter's code"
                        ),
                        None => "a commenter can start this workflow, and it checks out or fetches their code with the base repository token and secrets".to_string(),
                    },
                    reference: PR_TARGET_REFERENCE,
                },
                path,
                *number,
                text,
            ));
        }
    }

    for (job, number, text) in &local_actions {
        let unsafe_checkout = checkouts
            .iter()
            .any(|(checkout_line, indent, checkout_job)| {
                checkout_line < number
                    && checkout_job == job
                    && checkout_is_untrusted(&lines, *checkout_line, *indent)
            });
        if unsafe_checkout && !options.allow_unsafe_pr_checkout {
            findings.push(finding(
                Rule {
                    id: "workflow-local-action-untrusted-checkout",
                    severity: Severity::High,
                    title: "local action runs from an untrusted checkout",
                    detail: "the checkout took the pull request head, so the local action's code comes from the contributor".to_string(),
                    reference: PR_TARGET_REFERENCE,
                },
                path,
                *number,
                text,
            ));
        }
    }

    if pull_request_target {
        let mut seen_jobs: Vec<String> = Vec::new();
        for (job, number, text) in &untrusted {
            if let Some(job) = job {
                if seen_jobs.iter().any(|seen| seen == job) {
                    continue;
                }
                seen_jobs.push(job.clone());
            }
            findings.push(finding(
                Rule {
                    id: "workflow-pr-target-checkout",
                    severity: Severity::High,
                    title: "pull_request_target checks out untrusted code",
                    detail: match job {
                        Some(job) => format!(
                            "job '{job}' checks out the PR head while the workflow runs with the base repository token and secrets"
                        ),
                        None => "a fork's code runs with the base repository token and secrets when the workflow checks out the PR head".to_string(),
                    },
                    reference: PR_TARGET_REFERENCE,
                },
                path,
                *number,
                text,
            ));
        }
    }

    if triggers.contains("workflow_run") {
        for (number, text) in &downloads {
            findings.push(finding(
                Rule {
                    id: "workflow-run-artifact-download",
                    severity: Severity::Warn,
                    title: "workflow_run downloads an artifact",
                    detail: "artifacts from an untrusted workflow run can carry attacker-controlled files into this job".to_string(),
                    reference: PR_TARGET_REFERENCE,
                },
                path,
                *number,
                text,
            ));
        }
    }

    if triggers.contains("pull_request_target") || triggers.contains("workflow_run") {
        for (number, indent, _) in &checkouts {
            if !checkout_disables_credentials(&lines, *number, *indent) {
                findings.push(finding(
                    Rule {
                        id: "workflow-checkout-persist-credentials",
                        severity: Severity::Warn,
                        title: "checkout keeps the token in the git config",
                        detail: "this checkout runs in a privileged trigger; set persist-credentials: false so later steps cannot reuse the token".to_string(),
                        reference: PERSIST_CREDENTIALS_REFERENCE,
                    },
                    path,
                    *number,
                    lines[*number - 1].trim(),
                ));
            }
        }
    }

    if triggers.contains("pull_request") {
        for (number, text) in &self_hosted {
            findings.push(finding(
                Rule {
                    id: "workflow-self-hosted-pr",
                    severity: Severity::Warn,
                    title: "pull_request runs on a self-hosted runner",
                    detail: "text cannot prove whether a fork can reach this runner; a public repository needs approval or a fork guard".to_string(),
                    reference: SELF_HOSTED_REFERENCE,
                },
                path,
                *number,
                text,
            ));
        }
    }

    for (number, text) in &secrets_inherit {
        findings.push(finding(
            Rule {
                id: "workflow-secrets-inherit",
                severity: Severity::Warn,
                title: "every caller secret is passed through",
                detail: "secrets: inherit hands a called workflow all of the caller's secrets, including ones it does not need".to_string(),
                reference: SECRETS_INHERIT_REFERENCE,
            },
            path,
            *number,
            text,
        ));
    }

    findings
}

fn starts_key(trimmed: &str, key: &str) -> bool {
    trimmed
        .strip_prefix(key)
        .is_some_and(|rest| rest.starts_with(':') || rest.starts_with("\":"))
        || trimmed.starts_with(&format!("\"{key}\":"))
        || trimmed.starts_with(&format!("'{key}':"))
}

fn collect_triggers(line: &str, triggers: &mut std::collections::BTreeSet<String>) {
    for trigger in [
        "pull_request_target",
        "pull_request",
        "workflow_run",
        "issue_comment",
        "push",
        "schedule",
        "release",
    ] {
        if has_trigger_line(line, trigger) {
            triggers.insert(trigger.to_string());
        }
    }
}

/// Token-bounded so `pull_request_target` does not also set `pull_request`.
fn has_trigger_line(line: &str, trigger: &str) -> bool {
    line.split(|character: char| !(character.is_ascii_alphanumeric() || character == '_'))
        .any(|token| token == trigger)
}

fn stripped_block_scalar(trimmed: &str) -> Option<&str> {
    for prefix in ["- run:", "run:", "- script:", "script:"] {
        if let Some(rest) = trimmed.strip_prefix(prefix) {
            return Some(rest);
        }
    }
    None
}

/// A checkout step can turn off credential persistence anywhere inside its own
/// indented block.
fn checkout_disables_credentials(lines: &[&str], number: usize, indent: usize) -> bool {
    for line in lines.iter().skip(number) {
        if line.trim().is_empty() {
            continue;
        }
        let current = line.len() - line.trim_start().len();
        // The next step is a list item at the same indent as this `- uses:`
        // line, or at a smaller indent when `uses:` was preceded by `name:`.
        // Keys inside the step (`with:`) are indented further and still count.
        if current < indent || (current == indent && line.trim_start().starts_with('-')) {
            return false;
        }
        if line
            .to_ascii_lowercase()
            .split_whitespace()
            .collect::<String>()
            .contains("persist-credentials:false")
        {
            return true;
        }
    }
    false
}

fn run_rules(path: &str, line: usize, text: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    if let Some((field, severity)) = script_injection(text) {
        findings.push(finding(
            Rule {
                id: "workflow-script-injection",
                severity,
                title: "event data is interpolated into a shell command",
                detail: format!(
                    "{field} comes from the event; a pull request title, branch name, issue body, or input can break out of the shell quoting"
                ),
                reference: INJECTION_REFERENCE,
            },
            path,
            line,
            text,
        ));
    }
    if pipe_to_shell(text) {
        findings.push(finding(
            Rule {
                id: "workflow-curl-pipe-shell",
                severity: Severity::High,
                title: "downloaded script is piped into a shell",
                detail: "the workflow executes whatever the URL serves, with no checksum or review"
                    .to_string(),
                reference: CURL_PIPE_REFERENCE,
            },
            path,
            line,
            text,
        ));
    }
    if echoes_a_secret(text) {
        findings.push(finding(
            Rule {
                id: "workflow-secret-echo",
                severity: Severity::High,
                title: "secret is written to the log",
                detail: "secrets echoed in a step are visible in the run log and to anyone who can read it".to_string(),
                reference: SECRET_ECHO_REFERENCE,
            },
            path,
            line,
            text,
        ));
    }
    if allows_unsafe_commands(text) {
        findings.push(finding(
            Rule {
                id: "workflow-unsafe-commands",
                severity: Severity::Warn,
                title: "deprecated workflow commands are re-enabled",
                detail: "ACTIONS_ALLOW_UNSECURE_COMMANDS=true restores ::set-env and ::add-path, which let untrusted output inject environment variables and PATH entries".to_string(),
                reference: UNSAFE_COMMANDS_REFERENCE,
            },
            path,
            line,
            text,
        ));
    }
    if let Some(form) = exposes_secrets_json(text) {
        findings.push(secrets_json_finding(path, line, text, form));
    }
    findings
}

fn uses_value(trimmed: &str) -> Option<&str> {
    let rest = trimmed
        .strip_prefix("- uses:")
        .or_else(|| trimmed.strip_prefix("uses:"))?;
    Some(rest.trim().trim_matches('"').trim_matches('\''))
}

/// Local actions and anything with a full 40-character commit SHA are pinned.
fn unpinned_reason(uses: &str) -> Option<String> {
    if uses.is_empty() || uses.starts_with("./") || uses.starts_with(".\\") {
        return None;
    }
    if let Some(image) = uses.strip_prefix("docker://") {
        let pinned = image.rsplit_once('@').is_some_and(|(_, digest)| {
            digest.strip_prefix("sha256:").is_some_and(|hex| {
                hex.len() == 64 && hex.chars().all(|character| character.is_ascii_hexdigit())
            })
        });
        if pinned {
            return None;
        }
        return Some(format!(
            "docker image '{image}' is not pinned by digest; use @sha256:<64 hex characters>"
        ));
    }
    let Some((name, reference)) = uses.rsplit_once('@') else {
        return Some(format!(
            "'{uses}' has no reference; a tag or commit is required, and a commit is safer"
        ));
    };
    if reference.len() == 40
        && reference
            .chars()
            .all(|character| character.is_ascii_hexdigit())
    {
        return None;
    }
    Some(format!(
        "'{name}' uses '{reference}', which can move; pin the full commit SHA"
    ))
}

/// Event fields an attacker controls. `github.event_name` and
/// `github.repository` are not in this list on purpose: interpolating them is
/// not the vulnerability this rule targets.
fn script_injection(text: &str) -> Option<(&'static str, Severity)> {
    let (field, _) = event_field(text)?;
    let folded = field.to_ascii_lowercase();
    let severity = if folded.starts_with("inputs.") || folded.starts_with("github.event.inputs.") {
        Severity::Info
    } else {
        Severity::High
    };
    Some((field, severity))
}

/// Fields a caller or a contributor can set. `github.event_name` and
/// `github.repository` are not listed on purpose. Patterns are matched as
/// substrings, and `*` matches any number of dot-separated segments, so
/// `github.event.*.body` covers every event object that carries a body.
const EVENT_FIELDS: &[&str] = &[
    "github.event.pull_request.title",
    "github.event.pull_request.body",
    "github.event.pull_request.head.ref",
    "github.event.pull_request.head.label",
    "github.event.issue.title",
    "github.event.issue.body",
    "github.event.comment.body",
    "github.event.review.body",
    "github.event.review_comment.body",
    "github.event.discussion.title",
    "github.event.discussion.body",
    "github.event.discussion_comment.body",
    "github.event.head_commit.message",
    "github.event.head_commit.author.name",
    "github.event.head_commit.author.email",
    "github.event.head_commit.committer.name",
    "github.event.head_commit.committer.email",
    "github.event.commits.*.message",
    "github.event.commits.*.author.name",
    "github.event.commits.*.author.email",
    "github.event.workflow_run.head_branch",
    "github.event.*.body",
    "github.event.inputs.",
    "github.head_ref",
    "inputs.",
];

fn event_field(text: &str) -> Option<(&'static str, usize)> {
    let folded = text.to_ascii_lowercase();
    EVENT_FIELDS.iter().find_map(|pattern| {
        first_field_match(&folded, pattern, |index, len| {
            !boolean_function_exempt(&folded, index, len)
        })
        .map(|(index, _)| (*pattern, index))
    })
}

/// A field inside `contains(...)`, `startsWith(...)` or `endsWith(...)` is a
/// boolean, not the raw value, so it cannot break out of shell quoting.
fn boolean_function_exempt(text: &str, index: usize, len: usize) -> bool {
    let Some(open) = text[..index].rfind("${{") else {
        return false;
    };
    let Some(close) = text[index + len..].find("}}") else {
        return false;
    };
    let start = open + 3;
    let expression = &text[start..index + len + close];
    let offset = index - start;
    let trimmed = expression.trim_start();
    let leading = expression.len() - trimmed.len();
    let mut rest = trimmed;
    while let Some(stripped) = rest.strip_prefix('!') {
        rest = stripped.trim_start();
    }
    let rest_start = leading + (trimmed.len() - rest.len());
    let Some(paren) = rest.find('(') else {
        return false;
    };
    if !matches!(
        rest[..paren].trim().to_ascii_lowercase().as_str(),
        "contains" | "startswith" | "endswith"
    ) {
        return false;
    }
    let mut depth = 0usize;
    for (position, character) in rest[paren..].char_indices() {
        match character {
            '(' => depth += 1,
            ')' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return offset >= rest_start && offset < rest_start + paren + position;
                }
            }
            _ => {}
        }
    }
    false
}

fn first_field_match(
    text: &str,
    pattern: &str,
    mut accept: impl FnMut(usize, usize) -> bool,
) -> Option<(usize, usize)> {
    if !pattern.contains('*') {
        return text
            .match_indices(pattern)
            .find_map(|(index, found)| accept(index, found.len()).then_some((index, found.len())));
    }
    let prefix = pattern
        .split('*')
        .next()
        .unwrap_or_default()
        .trim_end_matches('.');
    if prefix.is_empty() {
        return None;
    }
    let pattern_segments: Vec<&str> = pattern.split('.').collect();
    let mut start = 0;
    while let Some(offset) = text[start..].find(prefix) {
        let index = start + offset;
        let raw: String = text[index..]
            .chars()
            .take_while(|character| {
                character.is_ascii_alphanumeric()
                    || matches!(character, '_' | '.' | '-' | '[' | ']')
            })
            .collect();
        let token = raw.replace('[', ".").replace(']', "");
        let segments: Vec<&str> = token
            .split('.')
            .filter(|segment| !segment.is_empty())
            .collect();
        if glob_segments(&pattern_segments, &segments) && accept(index, raw.len()) {
            return Some((index, raw.len()));
        }
        start = index + prefix.len().max(1);
    }
    None
}

fn glob_segments(pattern: &[&str], value: &[&str]) -> bool {
    match pattern.split_first() {
        None => value.is_empty(),
        Some((first, rest)) if *first == "*" => {
            (0..=value.len()).any(|skip| glob_segments(rest, &value[skip..]))
        }
        Some((head, rest)) => value
            .split_first()
            .is_some_and(|(candidate, tail)| candidate == head && glob_segments(rest, tail)),
    }
}

fn writes_env_file(text: &str) -> bool {
    let folded = text.to_ascii_lowercase();
    (folded.contains("github_env") || folded.contains("github_path")) && folded.contains(">>")
}

fn env_writes_in_block(block: &[(usize, String)]) -> Vec<EnvWrite> {
    let block_event = block.iter().any(|(_, text)| event_field(text).is_some());
    block
        .iter()
        .filter(|(_, text)| writes_env_file(text))
        .map(|(number, text)| EnvWrite {
            number: *number,
            text: text.clone(),
            same_line_event: event_field(text).is_some(),
            block_event,
        })
        .collect()
}

fn unpinned_container_reason(value: &str) -> Option<String> {
    let value = value.trim().trim_matches('"').trim_matches('\'');
    if value.is_empty()
        || value.starts_with("${{")
        || value.starts_with('|')
        || value.starts_with('>')
    {
        return None;
    }
    let pinned = value.rsplit_once('@').is_some_and(|(_, digest)| {
        digest.strip_prefix("sha256:").is_some_and(|hex| {
            hex.len() == 64 && hex.chars().all(|character| character.is_ascii_hexdigit())
        })
    });
    if pinned {
        return None;
    }
    Some(format!(
        "container image '{value}' is not pinned by digest; use @sha256:<64 hex characters>"
    ))
}

fn hardcoded_credential(value: &str) -> bool {
    let value = value.trim().trim_matches('"').trim_matches('\'');
    !value.is_empty()
        && !value.contains("${{")
        && !value.starts_with('|')
        && !value.starts_with('>')
}

fn container_image_finding(path: &str, line: usize, text: &str, reason: String) -> Finding {
    finding(
        Rule {
            id: "workflow-container-unpinned",
            severity: Severity::Warn,
            title: "container image is not pinned to a digest",
            detail: reason,
            reference: CONTAINER_REFERENCE,
        },
        path,
        line,
        text,
    )
}

fn container_credentials_finding(path: &str, line: usize, text: &str) -> Finding {
    finding(
        Rule {
            id: "workflow-container-credentials",
            severity: Severity::Warn,
            title: "container registry credential is hardcoded",
            detail: "a literal username or password is visible to everyone who can read the repository; use the secrets context".to_string(),
            reference: CONTAINER_CREDENTIALS_REFERENCE,
        },
        path,
        line,
        text,
    )
}

fn allows_unsafe_commands(text: &str) -> bool {
    const NAME: &str = "actions_allow_unsecure_commands";
    let folded = text.to_ascii_lowercase();
    let Some(index) = folded.find(NAME) else {
        return false;
    };
    let rest = folded[index + NAME.len()..].trim_start_matches(|character: char| {
        character.is_ascii_whitespace() || matches!(character, ':' | '=' | '"' | '\'' | '{')
    });
    rest.split(|character: char| !character.is_ascii_alphanumeric())
        .next()
        .is_some_and(|token| token == "true")
}

fn exposes_secrets_json(text: &str) -> Option<&'static str> {
    let compact: String = text.to_ascii_lowercase().split_whitespace().collect();
    if compact.contains("tojson(secrets)") {
        return Some("toJSON(secrets)");
    }
    if compact.contains("fromjson(secrets.") {
        return Some("fromJSON(secrets.X)");
    }
    None
}

fn secrets_json_finding(path: &str, line: usize, text: &str, form: &str) -> Finding {
    finding(
        Rule {
            id: "workflow-secrets-json",
            severity: Severity::Warn,
            title: "secrets are serialized or parsed as JSON",
            detail: format!(
                "{form} turns the secrets context into data that is easy to log, pass onward, or index; reference the one secret that is needed"
            ),
            reference: EXPRESSIONS_REFERENCE,
        },
        path,
        line,
        text,
    )
}

fn actor_equality_gate(text: &str) -> Option<&'static str> {
    let folded = text.to_ascii_lowercase();
    let gate = folded
        .trim_start()
        .strip_prefix("- ")
        .unwrap_or(&folded)
        .trim_start();
    if !gate.starts_with("if:") {
        return None;
    }
    let compact: String = gate.split_whitespace().collect();
    ["github.triggering_actor", "github.actor"]
        .into_iter()
        .find(|field| compact.contains(&format!("{field}==")))
}

fn contains_substring_gate(text: &str) -> Option<&'static str> {
    let folded = text.to_ascii_lowercase();
    let gate = folded
        .trim_start()
        .strip_prefix("- ")
        .unwrap_or(&folded)
        .trim_start();
    if !gate.starts_with("if:") || !gate.contains("contains(") {
        return None;
    }
    [
        "github.triggering_actor",
        "github.actor",
        "github.head_ref",
        "github.event.pull_request.head",
    ]
    .into_iter()
    .find(|field| gate.contains(field))
}

/// Whether the checkout step's own indented block takes the pull request head.
fn checkout_is_untrusted(lines: &[&str], number: usize, indent: usize) -> bool {
    for line in lines.iter().skip(number) {
        if line.trim().is_empty() {
            continue;
        }
        let current = line.len() - line.trim_start().len();
        if current < indent || (current == indent && line.trim_start().starts_with('-')) {
            return false;
        }
        if untrusted_ref(line) {
            return true;
        }
    }
    false
}

fn untrusted_ref(text: &str) -> bool {
    let folded = text.to_ascii_lowercase();
    folded.contains("github.event.pull_request.head")
        || folded.contains("github.head_ref")
        || folded.contains("refs/pull/")
        || folded.contains("gh pr checkout")
}

/// A two-line install: `curl -o file` followed by `bash file`. The per-line
/// pipe rule cannot see across the newline, so the whole run block is checked.
fn download_then_execute(lines: &[(usize, String)]) -> Option<(usize, String)> {
    let mut download: Option<(usize, String)> = None;
    for (number, line) in lines {
        let folded = line.to_ascii_lowercase();
        let writes_file = folded.contains("curl") || folded.contains("wget");
        let writes_file = writes_file
            && (folded.contains(" -o ")
                || folded.contains(" -o=")
                || folded.contains(" -O")
                || folded.contains('>'));
        if writes_file {
            download = Some((*number, line.clone()));
            continue;
        }
        if download.is_some() {
            let first = folded.split_whitespace().next().unwrap_or_default();
            let executes = ["bash", "sh", "zsh", "source", "eval"]
                .iter()
                .any(|shell| first == *shell || first.ends_with(&format!("/{shell}")))
                || folded.starts_with(". ");
            if executes {
                return download;
            }
        }
    }
    None
}

fn pipe_to_shell(text: &str) -> bool {
    let folded = text.to_ascii_lowercase();
    let fetches = folded.contains("curl") || folded.contains("wget");
    if !fetches {
        return false;
    }
    let shells = ["sh", "bash", "zsh", "fish", "python", "python3", "node"];
    let is_shell = |word: &str| {
        // `/bin/bash` and `C:\Windows\System32\cmd` are still shells.
        let basename = word
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or(word)
            .trim_matches(|character: char| !character.is_alphanumeric())
            .to_ascii_lowercase();
        shells.contains(&basename.as_str())
    };
    if let Some((left, right)) = folded.split_once('|')
        && (left.contains("curl") || left.contains("wget"))
        && right.split_whitespace().any(is_shell)
    {
        return true;
    }
    // bash <(curl ...) and sh -c "$(curl ...)".
    let substitution = folded.contains("<(") || folded.contains("$(");
    substitution
        && shells.iter().any(|shell| {
            folded
                .split(|character: char| !character.is_alphanumeric())
                .any(|word| word == *shell)
        })
}

fn echoes_a_secret(text: &str) -> bool {
    let folded = text.to_ascii_lowercase();
    let prints = folded.contains("echo") || folded.contains("printf") || folded.contains("cat ");
    prints && (folded.contains("secrets.") || folded.contains("secret."))
}

/// A YAML comment starts at `#` outside quotes and at the start or after
/// whitespace.
fn strip_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut single = false;
    let mut double = false;
    let mut escaped = false;
    for (index, byte) in bytes.iter().enumerate() {
        match byte {
            b'\\' if double && !escaped => {
                escaped = true;
                continue;
            }
            b'\'' if !double && !escaped => single = !single,
            b'"' if !single && !escaped => double = !double,
            b'#' if !single && !double => {
                let boundary = index == 0 || bytes[index - 1].is_ascii_whitespace();
                if boundary {
                    return &line[..index];
                }
            }
            _ => {}
        }
        escaped = false;
    }
    line
}

fn is_block_scalar(value: &str) -> bool {
    let value = value.trim();
    value.starts_with('|') || value.starts_with('>')
}

fn truncate(value: &str, limit: usize) -> String {
    let trimmed = value.trim();
    if trimmed.chars().count() <= limit {
        return trimmed.to_string();
    }
    let mut out: String = trimmed.chars().take(limit).collect();
    out.push('…');
    out
}

struct Rule {
    id: &'static str,
    severity: Severity,
    title: &'static str,
    detail: String,
    reference: &'static str,
}

fn finding(rule: Rule, path: &str, line: usize, text: &str) -> Finding {
    Finding {
        id: rule.id,
        severity: rule.severity,
        title: rule.title.to_string(),
        detail: format!("{}; line: {}", rule.detail, truncate(text, 160)),
        allowed: false,
        baselined: false,
        evidence: vec![
            Evidence {
                label: "workflow".to_string(),
                value: path.to_string(),
                url: None,
            },
            Evidence {
                label: format!("line {line}"),
                value: text.trim().to_string(),
                url: None,
            },
            Evidence {
                label: "rule".to_string(),
                value: rule.id.to_string(),
                url: Some(rule.reference.to_string()),
            },
        ],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scan_yaml(body: &str) -> Vec<Finding> {
        scan_text("wf.yml", body, WorkflowOptions::default())
    }

    fn scan_yaml_allowing_unsafe_checkout(body: &str) -> Vec<Finding> {
        scan_text(
            "wf.yml",
            body,
            WorkflowOptions {
                allow_unsafe_pr_checkout: true,
            },
        )
    }

    fn ids(findings: &[Finding]) -> Vec<&'static str> {
        findings.iter().map(|finding| finding.id).collect()
    }

    #[test]
    fn only_full_commit_pins_pass_the_action_rule() {
        let body = r#"
jobs:
  test:
    steps:
      - uses: actions/checkout@8f4b7f84864484a7bf31766abe9204da3cbe65b3
      - uses: actions/setup-node@v4
      - uses: some/action@main
      - uses: some/action
      - uses: ./.github/actions/local
"#;
        let findings = scan_yaml(body);
        assert_eq!(
            ids(&findings),
            vec![
                "workflow-action-unpinned",
                "workflow-action-unpinned",
                "workflow-action-unpinned"
            ]
        );
        assert!(findings[0].detail.contains("v4"));
        assert!(findings[1].detail.contains("main"));
        assert!(findings[2].detail.contains("no reference"));
    }

    #[test]
    fn pull_request_target_with_a_head_checkout_is_high() {
        let body = r#"
on:
  pull_request_target:
    types: [opened]
jobs:
  build:
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - run: npm test
"#;
        let findings = scan_yaml(body);
        let finding = findings
            .iter()
            .find(|finding| finding.id == "workflow-pr-target-checkout")
            .expect("the combination must be flagged");
        assert_eq!(finding.severity, Severity::High);
        assert!(finding.evidence[1].value.contains("pull_request.head.sha"));
    }

    #[test]
    fn pull_request_target_alone_is_not_a_finding() {
        let body = r#"
on: [pull_request_target]
jobs:
  label:
    steps:
      - uses: actions/labeler@v5
        with:
          repo-token: ${{ secrets.GITHUB_TOKEN }}
"#;
        assert!(!ids(&scan_yaml(body)).contains(&"workflow-pr-target-checkout"));
    }

    #[test]
    fn event_fields_in_run_are_injection() {
        let body = r#"
jobs:
  test:
    steps:
      - run: echo "${{ github.event.pull_request.title }}"
      - run: |
          echo "${{ github.event.issue.body }}"
          curl -fsSL https://example.test/install.sh | bash
      - name: safe
        run: echo "${{ github.event_name }}"
"#;
        let findings = scan_yaml(body);
        assert_eq!(
            ids(&findings),
            vec![
                "workflow-script-injection",
                "workflow-script-injection",
                "workflow-curl-pipe-shell"
            ]
        );
        assert!(findings[1].severity == Severity::High);
    }

    #[test]
    fn write_all_and_secret_echo_are_flagged() {
        let body = r#"
permissions: write-all
jobs:
  leak:
    steps:
      - run: echo "token is ${{ secrets.NPM_TOKEN }}"
"#;
        let findings = scan_yaml(body);
        assert_eq!(
            ids(&findings),
            vec!["workflow-write-all", "workflow-secret-echo"]
        );
    }

    #[test]
    fn comment_lines_are_never_findings() {
        let body = r##"
# uses: evil/action@v1
# permissions: write-all
# run: echo "${{ github.event.pull_request.title }}"
jobs:
  test:
    steps:
      - run: echo "issue #1 is fine"
      - run: echo "#not-a-comment" # trailing comment
"##;
        assert!(scan_yaml(body).is_empty());
    }

    #[test]
    fn docker_images_need_a_digest() {
        let body = r#"
jobs:
  test:
    steps:
      - uses: docker://alpine:3.19
      - uses: docker://alpine@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
"#;
        let findings = scan_yaml(body);
        assert_eq!(ids(&findings), vec!["workflow-action-unpinned"]);
        assert!(findings[0].detail.contains("not pinned by digest"));
    }

    #[test]
    fn github_script_blocks_are_scanned_and_inputs_are_info() {
        let body = r#"
jobs:
  test:
    steps:
      - uses: actions/github-script@v7
        with:
          script: |
            console.log("${{ github.event.issue.title }}")
      - run: echo "${{ inputs.name }}"
"#;
        let findings = scan_yaml(body);
        let injections: Vec<&Finding> = findings
            .iter()
            .filter(|finding| finding.id == "workflow-script-injection")
            .collect();
        assert_eq!(injections.len(), 2);
        assert_eq!(injections[0].severity, Severity::High);
        assert_eq!(injections[1].severity, Severity::Info);
    }

    #[test]
    fn pull_request_target_is_reported_per_affected_job() {
        let body = r#"
on: pull_request_target
jobs:
  safe:
    steps:
      - uses: actions/checkout@v4
  unsafe:
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
"#;
        let findings = scan_yaml(body);
        let hits: Vec<&Finding> = findings
            .iter()
            .filter(|finding| finding.id == "workflow-pr-target-checkout")
            .collect();
        assert_eq!(hits.len(), 1, "{findings:?}");
        assert!(hits[0].detail.contains("'unsafe'"), "{:?}", hits[0].detail);
    }

    #[test]
    fn workflow_run_artifact_download_and_secrets_inherit_are_warned() {
        let body = r#"
on:
  workflow_run:
    workflows: [build]
    types: [completed]
jobs:
  deploy:
    uses: org/repo/.github/workflows/deploy.yml@main
    secrets: inherit
    steps:
      - uses: actions/download-artifact@v4
"#;
        let findings = scan_yaml(body);
        assert!(ids(&findings).contains(&"workflow-run-artifact-download"));
        assert!(ids(&findings).contains(&"workflow-secrets-inherit"));
        assert!(
            findings
                .iter()
                .any(|finding| finding.title.contains("artifact"))
        );
    }

    #[test]
    fn privileged_checkouts_must_disable_persisted_credentials() {
        let body = r#"
on: pull_request_target
jobs:
  one:
    steps:
      - uses: actions/checkout@v4
  two:
    steps:
      - uses: actions/checkout@v4
        with:
          persist-credentials: false
"#;
        let findings = scan_yaml(body);
        let hits: Vec<&Finding> = findings
            .iter()
            .filter(|finding| finding.id == "workflow-checkout-persist-credentials")
            .collect();
        assert_eq!(hits.len(), 1, "{findings:?}");
    }

    #[test]
    fn quoted_on_block_runner_and_two_step_download_are_scanned() {
        let quoted = r#"
'on': pull_request
jobs:
  build:
    runs-on:
      - self-hosted
      - linux
    steps:
      - run: echo hi
"#;
        let findings = scan_yaml(quoted);
        assert!(ids(&findings).contains(&"workflow-self-hosted-pr"));

        let two_step = r#"
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: |
          curl -fsSL https://example.test/install.sh -o /tmp/install.sh
          /bin/bash /tmp/install.sh
"#;
        let findings = scan_yaml(two_step);
        assert!(
            ids(&findings).contains(&"workflow-curl-pipe-shell"),
            "{findings:?}"
        );
    }

    #[test]
    fn a_later_step_cannot_disable_the_previous_checkouts_credentials() {
        let body = r#"
on: pull_request_target
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: echo later
        with:
          persist-credentials: false
"#;
        let findings = scan_yaml(body);
        assert!(
            findings
                .iter()
                .any(|finding| finding.id == "workflow-checkout-persist-credentials"),
            "{findings:?}"
        );
    }

    #[test]
    fn a_step_that_names_itself_first_can_still_disable_credentials() {
        let body = r#"
on: pull_request_target
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - name: Check out the base repository
        uses: actions/checkout@v4
        with:
          persist-credentials: false
"#;
        let findings = scan_yaml(body);
        assert!(
            !findings
                .iter()
                .any(|finding| finding.id == "workflow-checkout-persist-credentials"),
            "{findings:?}"
        );
    }

    #[test]
    fn self_hosted_pull_requests_and_env_file_writes_are_warned() {
        let body = r#"
on: pull_request
jobs:
  build:
    runs-on: [self-hosted, linux]
    steps:
      - run: echo "FOO=${{ github.event.pull_request.title }}" >> "$GITHUB_ENV"
"#;
        let findings = scan_yaml(body);
        assert!(ids(&findings).contains(&"workflow-self-hosted-pr"));
        assert!(ids(&findings).contains(&"workflow-env-file-injection"));
    }

    #[test]
    fn process_substitution_is_a_pipe_to_shell() {
        let body = r#"
jobs:
  test:
    steps:
      - run: bash <(curl -fsSL https://example.test/install.sh)
      - run: sh -c "$(wget -qO- https://example.test/install.sh)"
      - run: curl -fsSL https://example.test/install.sh | sudo bash
"#;
        let findings = scan_yaml(body);
        assert_eq!(
            ids(&findings)
                .iter()
                .filter(|id| **id == "workflow-curl-pipe-shell")
                .count(),
            3
        );
    }

    #[test]
    fn a_run_block_stops_at_the_next_key() {
        let body = r#"
jobs:
  test:
    steps:
      - run: |
          echo hello
      - uses: actions/checkout@v4
"#;
        assert_eq!(ids(&scan_yaml(body)), vec!["workflow-action-unpinned"]);
    }

    fn count(findings: &[Finding], id: &str) -> usize {
        findings.iter().filter(|finding| finding.id == id).count()
    }

    #[test]
    fn actor_equality_gating_a_privileged_job_is_flagged() {
        let body = r#"
on: pull_request_target
jobs:
  dependabot:
    if: github.actor == 'dependabot[bot]'
    steps:
      - run: echo hi
"#;
        let findings = scan_yaml(body);
        assert_eq!(
            count(&findings, "workflow-bot-condition"),
            1,
            "{findings:?}"
        );
        let hit = findings
            .iter()
            .find(|finding| finding.id == "workflow-bot-condition")
            .expect("the gate must be flagged");
        assert_eq!(hit.severity, Severity::Warn);
        assert!(hit.detail.contains("github.actor"));
    }

    #[test]
    fn actor_equality_outside_a_privileged_trigger_is_not_flagged() {
        let body = r#"
on: push
jobs:
  greet:
    if: github.actor == 'someone'
    steps:
      - run: echo "${{ github.actor }}"
"#;
        assert!(!ids(&scan_yaml(body)).contains(&"workflow-bot-condition"));
    }

    #[test]
    fn commit_authors_discussions_and_filtered_bodies_are_injection() {
        let body = r#"
jobs:
  test:
    steps:
      - run: echo "${{ github.event.head_commit.author.email }}"
      - run: echo "${{ github.event.head_commit.committer.name }}"
      - run: echo "${{ github.event.discussion.title }}"
      - run: echo "${{ github.event.discussion_comment.body }}"
      - run: echo "${{ github.event.commits[0].message }}"
      - run: echo "${{ github.event.release.body }}"
      - run: echo "${{ format('{0}', github.event.pull_request.title) }}"
"#;
        let findings = scan_yaml(body);
        assert_eq!(
            count(&findings, "workflow-script-injection"),
            7,
            "{findings:?}"
        );
    }

    #[test]
    fn non_script_event_fields_and_boolean_functions_are_not_injection() {
        let body = r#"
jobs:
  test:
    steps:
      - run: echo "${{ github.event_name }} ${{ github.repository }} ${{ github.sha }}"
      - run: echo "${{ github.event.release.tag_name }}"
      - run: echo "${{ github.event.head_commit.id }}"
      - run: echo "${{ contains(github.event.issue.title, 'skip') }}"
      - run: echo "${{ startsWith(github.event.issue.body, 'ok') }}"
      - run: echo "${{ endsWith(github.event.comment.body, '!') }}"
"#;
        assert!(scan_yaml(body).is_empty(), "{:?}", scan_yaml(body));
    }

    #[test]
    fn unsecure_commands_enabled_is_flagged() {
        let body = r#"
env:
  ACTIONS_ALLOW_UNSECURE_COMMANDS: true
jobs:
  test:
    steps:
      - run: echo hi
"#;
        let findings = scan_yaml(body);
        assert_eq!(
            count(&findings, "workflow-unsafe-commands"),
            1,
            "{findings:?}"
        );
    }

    #[test]
    fn unsecure_commands_disabled_is_not_flagged() {
        let body = r#"
env:
  ACTIONS_ALLOW_UNSECURE_COMMANDS: false
jobs:
  test:
    steps:
      - run: echo hi
"#;
        assert!(!ids(&scan_yaml(body)).contains(&"workflow-unsafe-commands"));
    }

    #[test]
    fn container_and_service_images_need_a_digest() {
        let body = r#"
jobs:
  test:
    container:
      image: node:18
    services:
      db:
        image: postgres@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
    steps:
      - run: echo hi
"#;
        let findings = scan_yaml(body);
        assert_eq!(
            count(&findings, "workflow-container-unpinned"),
            1,
            "{findings:?}"
        );
        let hit = findings
            .iter()
            .find(|finding| finding.id == "workflow-container-unpinned")
            .expect("the container image must be flagged");
        assert!(hit.evidence[1].value.contains("node:18"));
    }

    #[test]
    fn pinned_container_images_and_step_inputs_named_image_are_not_flagged() {
        let body = r#"
jobs:
  test:
    container: node@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
    steps:
      - uses: docker://alpine@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
        with:
          image: not-a-container
"#;
        assert!(!ids(&scan_yaml(body)).contains(&"workflow-container-unpinned"));
    }

    #[test]
    fn hardcoded_container_credentials_are_flagged() {
        let body = r#"
jobs:
  test:
    container:
      image: ghcr.io/example/build@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
      credentials:
        username: deploy
        password: hunter2
    steps:
      - run: echo hi
"#;
        let findings = scan_yaml(body);
        assert_eq!(
            count(&findings, "workflow-container-credentials"),
            2,
            "{findings:?}"
        );
    }

    #[test]
    fn container_credentials_from_secrets_are_not_flagged() {
        let body = r#"
jobs:
  test:
    container:
      image: ghcr.io/example/build@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
      credentials:
        username: ${{ secrets.REGISTRY_USER }}
        password: ${{ secrets.REGISTRY_TOKEN }}
    steps:
      - run: echo hi
"#;
        assert!(!ids(&scan_yaml(body)).contains(&"workflow-container-credentials"));
    }

    #[test]
    fn tojson_and_fromjson_of_secrets_are_flagged() {
        let body = r#"
jobs:
  leak:
    steps:
      - run: echo '${{ toJSON(secrets) }}'
      - run: echo '${{ fromJSON(secrets.CONFIG).token }}'
"#;
        let findings = scan_yaml(body);
        assert_eq!(count(&findings, "workflow-secrets-json"), 2, "{findings:?}");
    }

    #[test]
    fn json_of_non_secret_contexts_is_not_flagged() {
        let body = r#"
jobs:
  leak:
    steps:
      - run: echo '${{ toJSON(github) }}'
      - run: echo '${{ fromJSON(env.CONFIG) }}'
"#;
        assert!(!ids(&scan_yaml(body)).contains(&"workflow-secrets-json"));
    }

    #[test]
    fn env_writes_in_a_privileged_run_block_are_flagged_without_a_same_line_field() {
        let body = r#"
on: pull_request_target
jobs:
  build:
    steps:
      - run: |
          TITLE="${{ github.event.pull_request.title }}"
          echo "TITLE=$TITLE" >> "$GITHUB_ENV"
"#;
        let findings = scan_yaml(body);
        assert_eq!(
            count(&findings, "workflow-env-file-injection"),
            1,
            "{findings:?}"
        );
    }

    #[test]
    fn env_writes_without_event_data_are_not_flagged() {
        let body = r#"
on: pull_request_target
jobs:
  build:
    steps:
      - run: |
          echo "FOO=bar" >> "$GITHUB_ENV"
"#;
        assert!(!ids(&scan_yaml(body)).contains(&"workflow-env-file-injection"));
    }

    #[test]
    fn issue_comment_checking_out_the_pr_head_is_high() {
        let body = r#"
on: issue_comment
jobs:
  test:
    steps:
      - uses: actions/checkout@v4
        with:
          ref: refs/pull/${{ github.event.issue.number }}/head
"#;
        let findings = scan_yaml(body);
        assert_eq!(
            count(&findings, "workflow-issue-comment-checkout"),
            1,
            "{findings:?}"
        );
        let hit = findings
            .iter()
            .find(|finding| finding.id == "workflow-issue-comment-checkout")
            .expect("the combination must be flagged");
        assert_eq!(hit.severity, Severity::High);
    }

    #[test]
    fn issue_comment_without_an_untrusted_checkout_is_not_flagged() {
        let body = r#"
on: issue_comment
jobs:
  label:
    steps:
      - run: echo "a comment arrived"
      - uses: actions/github-script@v7
        with:
          script: console.log(context.issue.number)
"#;
        assert!(!ids(&scan_yaml(body)).contains(&"workflow-issue-comment-checkout"));
    }

    #[test]
    fn local_actions_after_an_untrusted_checkout_are_flagged() {
        let body = r#"
on: pull_request_target
jobs:
  build:
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - uses: ./.github/actions/build
"#;
        let findings = scan_yaml(body);
        assert_eq!(
            count(&findings, "workflow-local-action-untrusted-checkout"),
            1,
            "{findings:?}"
        );
        let hit = findings
            .iter()
            .find(|finding| finding.id == "workflow-local-action-untrusted-checkout")
            .expect("the local action must be flagged");
        assert_eq!(hit.severity, Severity::High);
    }

    #[test]
    fn the_unsafe_checkout_opt_in_silences_only_that_rule() {
        let body = r#"
on: pull_request_target
jobs:
  build:
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - uses: ./.github/actions/build
"#;
        assert!(
            !ids(&scan_yaml_allowing_unsafe_checkout(body))
                .contains(&"workflow-local-action-untrusted-checkout")
        );
    }

    #[test]
    fn local_actions_after_a_trusted_checkout_are_not_flagged() {
        let body = r#"
on: pull_request_target
jobs:
  build:
    steps:
      - uses: actions/checkout@v4
      - uses: ./.github/actions/build
"#;
        assert!(!ids(&scan_yaml(body)).contains(&"workflow-local-action-untrusted-checkout"));
    }

    #[test]
    fn contains_gates_on_identity_or_refs_are_flagged() {
        let body = r#"
on: pull_request_target
jobs:
  build:
    if: contains(github.actor, 'dependabot')
    steps:
      - run: echo hi
"#;
        let findings = scan_yaml(body);
        assert_eq!(
            count(&findings, "workflow-contains-gate"),
            1,
            "{findings:?}"
        );
    }

    #[test]
    fn a_contains_filter_on_a_release_ref_is_not_a_trust_gate() {
        let body = r#"
on:
  push:
    tags: ["v*"]
jobs:
  release:
    if: contains(github.ref, 'refs/tags/') && github.repository == 'acme/app'
    steps:
      - run: echo hi
"#;
        assert!(!ids(&scan_yaml(body)).contains(&"workflow-contains-gate"));
    }

    #[test]
    fn a_later_raw_field_use_is_not_hidden_by_an_exempt_contains() {
        let body = r#"
on: issues
jobs:
  test:
    steps:
      - run: echo "${{ contains(github.event.issue.title, 'ok') }} ${{ github.event.issue.title }}"
      - run: echo "${{ contains(github.event.issue.title, 'ok') && github.event.issue.title || 'x' }}"
"#;
        let findings = scan_yaml(body);
        assert_eq!(
            count(&findings, "workflow-script-injection"),
            2,
            "{findings:?}"
        );
    }

    #[test]
    fn contains_gates_on_labels_or_outputs_are_not_flagged() {
        let body = r#"
on: pull_request_target
jobs:
  build:
    if: contains(github.event.pull_request.labels.*.name, 'skip')
    steps:
      - run: echo hi
"#;
        assert!(!ids(&scan_yaml(body)).contains(&"workflow-contains-gate"));
    }
}

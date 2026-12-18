//! `dep-vet hook`: the agent runtime adapters and their settings merges.

/// Which agent is on the other side of stdin.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Agent {
    Claude,
    Codex,
    Cursor,
}

pub fn run_guard_child(command: &str) -> (u8, Option<String>) {
    use std::io::Read as _;
    use std::process::{Command as Process, Stdio};

    let Ok(executable) = std::env::current_exe() else {
        return (3, None);
    };
    // The guard caps at the same boundary; do it before argv so a huge hook
    // input cannot hit E2BIG.
    let (command, truncated) = dep_vet::intent::cap_command(command);
    if truncated {
        // The child cannot see the cut: it would receive exactly the cap and
        // read as complete. Answer "could not check" here instead.
        return (3, None);
    }
    let mut child = Process::new(executable);
    // Pass the command on stdin: Windows caps a process command line at about
    // 32,767 characters, so a large command cannot be one argv element.
    child.args(["guard", "--check", "--json", "--stdin"]);
    if dep_vet::settings::get().offline {
        child.arg("--offline");
    }
    if dep_vet::settings::get().ascii {
        child.arg("--ascii");
    }
    if dep_vet::settings::get().allow_insecure_bases {
        child.arg("--dev-registry");
    }
    child
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    for (key, _) in std::env::vars_os() {
        let key = key.to_string_lossy();
        if key.starts_with("DEPVET_")
            && !matches!(
                key.as_ref(),
                "DEPVET_CACHE_DIR" | "DEPVET_DEBUG" | "DEPVET_CA_BUNDLE" | "DEPVET_OFFLINE"
            )
        {
            child.env_remove(key.as_ref());
        }
    }
    // Unless the user opts in, the hook reads only a user-level config: a
    // checkout must not silence its own install.
    if dep_vet::settings::get()
        .var_os("DEPVET_HOOK_TRUST_PROJECT_CONFIG")
        .is_none()
    {
        child.env("DEPVET_IGNORE_PROJECT_CONFIG", "1");
    }
    // Test seam: debug builds only. The hook otherwise ignores agent-settable
    // registry overrides, so `tests/cli.rs` must be able to point the child at
    // its local fake registry without weakening a release binary.
    if cfg!(debug_assertions)
        && let Some(test_base) = dep_vet::settings::get().var_os("DEPVET_HOOK_TEST_BASE")
    {
        child
            .env("DEPVET_REGISTRY_BASE", &test_base)
            .env(
                "DEPVET_DOWNLOADS_BASE",
                format!("{}/downloads", test_base.to_string_lossy()),
            )
            .env("DEPVET_OSV_BASE", &test_base)
            .env("DEPVET_SCORECARD_BASE", &test_base)
            .env("DEPVET_EPSS_BASE", &test_base)
            .env(
                "DEPVET_KEV_BASE",
                format!("{}/kev.json", test_base.to_string_lossy()),
            )
            .env("DEPVET_NO_CACHE", "1")
            .env("DEPVET_ALLOW_INSECURE_BASES", "1");
    }
    let Ok(mut child) = child.spawn() else {
        return (3, None);
    };
    if let Some(mut input) = child.stdin.take() {
        use std::io::Write as _;
        let _ = input.write_all(command.as_bytes());
        // Dropping closes the pipe so the child sees EOF.
    }
    // Drain stdout concurrently: a report larger than the pipe buffer would
    // otherwise block the child while we wait for it to exit, and the deadline
    // would turn a real verdict into "allow".
    let pipe = match child.stdout.take() {
        Some(pipe) => pipe,
        None => return (3, None),
    };
    let reader = std::thread::spawn(move || {
        let mut body = String::new();
        // Bound what a misbehaving child can make us hold: the deadline caps
        // time, this caps bytes.
        let _ = pipe
            .take(dep_vet::hook::MAX_STDIN_BYTES + 1)
            .read_to_string(&mut body);
        body
    });

    let deadline = std::time::Instant::now()
        + std::time::Duration::from_secs(dep_vet::hook::HOOK_BUDGET_SECONDS);
    let mut timed_out = false;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if std::time::Instant::now() < deadline => {
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            Ok(None) => {
                let _ = child.kill();
                timed_out = true;
                break;
            }
            Err(_) => {
                let _ = child.kill();
                timed_out = true;
                break;
            }
        }
    }
    let status = child.wait().ok();
    let body = reader.join().unwrap_or_default();
    if timed_out {
        return (3, None);
    }
    let code = status.and_then(|status| status.code()).unwrap_or(3);
    // NTSTATUS values on Windows can exceed u8; anything outside our four
    // verdicts means "could not decide", never a truncation to an allow code.
    let code = if (0..=3).contains(&code) {
        code as u8
    } else {
        3
    };
    (code, Some(body))
}

const TARGETS: &str = "claude, codex, cursor, git, opencode";

fn home_directory() -> anyhow::Result<std::path::PathBuf> {
    // On Windows, Git Bash sets HOME to an MSYS path like /c/Users/me,
    // which is drive-relative there; USERPROFILE is the real one.
    std::env::var_os("USERPROFILE")
        .filter(|_| cfg!(windows))
        .or_else(|| std::env::var_os("HOME"))
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(std::path::PathBuf::from)
        .ok_or_else(|| anyhow::anyhow!("could not find the home directory"))
}

/// Where each adapter keeps its settings. `--user` switches to the home copy;
/// without either flag the project copy is used, as for `claude`.
fn hook_settings_path(
    target: &str,
    project: bool,
    user: bool,
) -> anyhow::Result<std::path::PathBuf> {
    if project && user {
        anyhow::bail!("choose either --project or --user");
    }
    Ok(match target {
        "claude" => {
            if user {
                home_directory()?.join(".claude").join("settings.json")
            } else {
                std::path::PathBuf::from(".claude").join("settings.json")
            }
        }
        "cursor" => {
            if user {
                home_directory()?.join(".cursor").join("hooks.json")
            } else {
                std::path::PathBuf::from(".cursor").join("hooks.json")
            }
        }
        "codex" => {
            if user {
                let directory = match std::env::var_os("CODEX_HOME") {
                    Some(directory) => std::path::PathBuf::from(directory),
                    None => home_directory()?.join(".codex"),
                };
                directory.join("hooks.json")
            } else {
                std::path::PathBuf::from(".codex").join("hooks.json")
            }
        }
        "opencode" => {
            let file = std::path::Path::new(dep_vet::hook::opencode::FILE_NAME);
            if user {
                let directory = match std::env::var_os("XDG_CONFIG_HOME") {
                    Some(config) => std::path::PathBuf::from(config).join("opencode"),
                    None => home_directory()?.join(".config").join("opencode"),
                };
                directory.join("plugins").join(file)
            } else {
                std::path::PathBuf::from(".opencode")
                    .join("plugins")
                    .join(file)
            }
        }
        other => anyhow::bail!("unknown hook target '{other}'; supported: {TARGETS}"),
    })
}

fn read_settings(path: &std::path::Path) -> anyhow::Result<String> {
    match std::fs::read_to_string(path) {
        Ok(body) => Ok(body),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
        Err(error) => Err(error.into()),
    }
}

const GIT_PRE_COMMIT: &str = r#"#!/bin/sh
# dep-vet pre-commit gate. Fails on HIGH (2) or could-not-check (3).
set -eu
cd "$(git rev-parse --show-toplevel)"
status=0
for lock in package-lock.json pnpm-lock.yaml yarn.lock bun.lock deno.lock Cargo.lock go.mod requirements.txt poetry.lock uv.lock Pipfile.lock Gemfile.lock packages.lock.json composer.lock gradle.lockfile; do
    [ -f "$lock" ] || continue
    code=0
    dep-vet lock "$lock" --base HEAD || code=$?
    if [ "$code" -ge 2 ] && [ "$code" -gt "$status" ]; then status=$code; fi
done
exit "$status"
"#;

const GIT_PRE_PUSH: &str = r#"#!/bin/sh
# dep-vet pre-push gate: audit every lockfile in the repository.
set -eu
cd "$(git rev-parse --show-toplevel)"
status=0
for lock in package-lock.json pnpm-lock.yaml yarn.lock bun.lock deno.lock Cargo.lock go.mod requirements.txt poetry.lock uv.lock Pipfile.lock Gemfile.lock packages.lock.json composer.lock gradle.lockfile; do
    [ -f "$lock" ] || continue
    code=0
    dep-vet audit "$lock" || code=$?
    if [ "$code" -ge 2 ] && [ "$code" -gt "$status" ]; then status=$code; fi
done
exit "$status"
"#;

fn git_root() -> anyhow::Result<std::path::PathBuf> {
    let output = std::process::Command::new("git")
        .args(["rev-parse", "--show-toplevel"])
        .output()?;
    if !output.status.success() {
        anyhow::bail!("not inside a git repository");
    }
    Ok(std::path::PathBuf::from(
        String::from_utf8_lossy(&output.stdout).trim(),
    ))
}

fn git_hooks_path(root: &std::path::Path, local: bool) -> anyhow::Result<Option<String>> {
    let args: &[&str] = if local {
        &["config", "--local", "--get", "core.hooksPath"]
    } else {
        &["config", "--get", "core.hooksPath"]
    };
    let output = std::process::Command::new("git")
        .current_dir(root)
        .args(args)
        .output()?;
    if output.status.success() {
        let raw = String::from_utf8_lossy(&output.stdout);
        let value = raw.trim_end_matches(['\r', '\n']);
        return Ok((!value.is_empty()).then(|| value.to_string()));
    }
    Ok(None)
}

fn is_managed_git_hook(name: &str, body: &str) -> bool {
    let marker = match name {
        "pre-commit" => "# dep-vet pre-commit gate",
        "pre-push" => "# dep-vet pre-push gate",
        _ => return false,
    };
    body.starts_with("#!/bin/sh\n")
        && body
            .lines()
            .nth(1)
            .is_some_and(|line| line.starts_with(marker))
}

fn check_hook_target(path: &std::path::Path) -> anyhow::Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_file() => Ok(()),
        Ok(_) => anyhow::bail!(
            "{} exists and is not a regular file; refusing to follow or replace it",
            path.display()
        ),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

fn install_git(write: bool) -> anyhow::Result<u8> {
    let root = git_root()?;
    let directory = root.join(".githooks");
    match std::fs::symlink_metadata(&directory) {
        Ok(metadata) if metadata.file_type().is_dir() => {}
        Ok(_) => anyhow::bail!(
            "{} is not a plain directory; refusing to write through it",
            directory.display()
        ),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    for (name, _) in [("pre-commit", GIT_PRE_COMMIT), ("pre-push", GIT_PRE_PUSH)] {
        let path = directory.join(name);
        check_hook_target(&path)?;
        if path.exists() {
            let existing = std::fs::read_to_string(&path)?;
            if !is_managed_git_hook(name, &existing) {
                anyhow::bail!(
                    "{} exists and was not written by dep-vet; move it away first",
                    path.display()
                );
            }
        }
    }
    if let Some(current) = git_hooks_path(&root, false)?
        && current != ".githooks"
    {
        anyhow::bail!("core.hooksPath is already set to '{current}'; refusing to overwrite it");
    }
    if write {
        std::fs::create_dir_all(&directory)?;
    }
    for (name, body) in [("pre-commit", GIT_PRE_COMMIT), ("pre-push", GIT_PRE_PUSH)] {
        let path = directory.join(name);
        let _ = crate::commands::output::write_stdout(&format!("{}\n{body}", path.display()));
        if write {
            dep_vet::hook::settings::atomic_write(&path, body)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))?;
            }
            let _ = crate::commands::output::write_stdout(&format!("wrote {}", path.display()));
        }
    }
    if write {
        if git_hooks_path(&root, true)?.as_deref() != Some(".githooks") {
            let status = std::process::Command::new("git")
                .current_dir(&root)
                .args(["config", "--local", "core.hooksPath", ".githooks"])
                .status()?;
            if !status.success() {
                anyhow::bail!("git config core.hooksPath failed");
            }
        }
        let _ = crate::commands::output::write_stdout("set core.hooksPath to .githooks");
    } else {
        let _ = crate::commands::output::write_stdout(
            "dry run; pass --write to save, then: git config core.hooksPath .githooks",
        );
    }
    Ok(0)
}

fn uninstall_git(write: bool) -> anyhow::Result<u8> {
    let root = git_root()?;
    let directory = root.join(".githooks");
    if let Ok(metadata) = std::fs::symlink_metadata(&directory)
        && !metadata.file_type().is_dir()
    {
        anyhow::bail!(
            "{} is not a plain directory; refusing to remove through it",
            directory.display()
        );
    }
    let mut foreign_remaining = false;
    for name in ["pre-commit", "pre-push"] {
        let path = directory.join(name);
        check_hook_target(&path)?;
        if !path.exists() {
            continue;
        }
        let body = std::fs::read_to_string(&path)?;
        if !is_managed_git_hook(name, &body) {
            foreign_remaining = true;
            let _ = crate::commands::output::write_stdout(&format!(
                "left unmanaged hook {}/{}",
                directory.display(),
                name
            ));
            continue;
        }
        let _ = crate::commands::output::write_stdout(&format!("remove {}", path.display()));
        if write {
            std::fs::remove_file(&path)?;
        }
    }
    let hooks_path = git_hooks_path(&root, true)?;
    let owns_hooks_path = hooks_path.as_deref() == Some(".githooks");
    if foreign_remaining || !owns_hooks_path {
        if write && hooks_path.is_some() {
            let _ = crate::commands::output::write_stdout("left core.hooksPath unchanged");
        }
        return Ok(0);
    }
    if write {
        let _ = std::process::Command::new("git")
            .current_dir(&root)
            .args(["config", "--local", "--unset", "core.hooksPath"])
            .status();
    } else {
        let _ = crate::commands::output::write_stdout(
            "dry run; pass --write to remove, then: git config --unset core.hooksPath",
        );
    }
    Ok(0)
}

pub fn install(
    target: &str,
    project: bool,
    user: bool,
    strict: bool,
    write: bool,
) -> anyhow::Result<u8> {
    if target == "git" {
        return install_git(write);
    }
    let path = hook_settings_path(target, project, user)?;
    let executable = std::env::current_exe()?;
    if target == "opencode" {
        return install_opencode(&path, &executable, strict, write);
    }
    let before = read_settings(&path)?;
    let command = dep_vet::hook::settings::command_line_for(&executable, target, strict)?;
    let display = path.display().to_string();
    let after = if target == "cursor" {
        dep_vet::hook::settings::merge_cursor(
            &display,
            &before,
            &command,
            dep_vet::hook::settings::TIMEOUT_SECONDS,
        )?
    } else {
        dep_vet::hook::settings::merge(
            &display,
            &before,
            &command,
            dep_vet::hook::settings::TIMEOUT_SECONDS,
        )?
    };
    let _ = crate::commands::output::write_stdout(&format!(
        "{}\n{}",
        display,
        dep_vet::hook::settings::diff(&before, &after)
    ));
    if write {
        dep_vet::hook::settings::atomic_write(&path, &after)?;
        let _ = crate::commands::output::write_stdout(&format!("wrote {}", path.display()));
    } else {
        let _ = crate::commands::output::write_stdout("dry run; pass --write to save");
    }
    Ok(0)
}

pub fn uninstall(target: &str, project: bool, user: bool, write: bool) -> anyhow::Result<u8> {
    if target == "git" {
        return uninstall_git(write);
    }
    let path = hook_settings_path(target, project, user)?;
    if target == "opencode" {
        return uninstall_opencode(&path, write);
    }
    let before = match std::fs::read_to_string(&path) {
        Ok(body) => body,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(error) => return Err(error.into()),
    };
    let executable = std::env::current_exe()?;
    for strict in [false, true] {
        let command = dep_vet::hook::settings::command_line_for(&executable, target, strict)?;
        let display = path.display().to_string();
        let after = if target == "cursor" {
            dep_vet::hook::settings::remove_cursor(&display, &before, &command)?
        } else {
            dep_vet::hook::settings::remove(&display, &before, &command)?
        };
        if after != before {
            let _ = crate::commands::output::write_stdout(&format!(
                "{}\n{}",
                display,
                dep_vet::hook::settings::diff(&before, &after)
            ));
            if write {
                dep_vet::hook::settings::atomic_write(&path, &after)?;
                let _ = crate::commands::output::write_stdout(&format!("wrote {}", path.display()));
            } else {
                let _ = crate::commands::output::write_stdout("dry run; pass --write to save");
            }
            return Ok(0);
        }
    }
    let _ =
        crate::commands::output::write_stdout(&format!("no dep-vet hook in {}", path.display()));
    Ok(0)
}

/// OpenCode has no command hook, so the adapter is a generated plugin file.
/// A file without our marker belongs to the user: never replaced, never
/// removed.
fn install_opencode(
    path: &std::path::Path,
    executable: &std::path::Path,
    strict: bool,
    write: bool,
) -> anyhow::Result<u8> {
    let source = dep_vet::hook::opencode::plugin_source(executable, strict);
    let before = match std::fs::read_to_string(path) {
        Ok(body) => Some(body),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => return Err(error.into()),
    };
    if let Some(existing) = &before {
        if *existing == source {
            let _ =
                crate::commands::output::write_stdout(&format!("{} is up to date", path.display()));
            return Ok(0);
        }
        if !existing.contains(dep_vet::hook::opencode::MARKER) {
            anyhow::bail!(
                "{} exists and was not written by dep-vet; move it away first",
                path.display()
            );
        }
    }
    let _ = crate::commands::output::write_stdout(&format!(
        "{}\n{}",
        path.display(),
        dep_vet::hook::settings::diff(before.as_deref().unwrap_or(""), &source)
    ));
    if write {
        dep_vet::hook::settings::atomic_write(path, &source)?;
        let _ = crate::commands::output::write_stdout(&format!("wrote {}", path.display()));
    } else {
        let _ = crate::commands::output::write_stdout("dry run; pass --write to save");
    }
    Ok(0)
}

fn uninstall_opencode(path: &std::path::Path, write: bool) -> anyhow::Result<u8> {
    let existing = match std::fs::read_to_string(path) {
        Ok(body) => body,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(error) => return Err(error.into()),
    };
    if !existing.contains(dep_vet::hook::opencode::MARKER) {
        anyhow::bail!(
            "{} was not written by dep-vet; refusing to remove it",
            path.display()
        );
    }
    let _ = crate::commands::output::write_stdout(&format!("remove {}", path.display()));
    if write {
        std::fs::remove_file(path)?;
    } else {
        let _ = crate::commands::output::write_stdout("dry run; pass --write to remove");
    }
    Ok(0)
}

pub fn run(strict: bool) -> anyhow::Result<u8> {
    run_agent(Agent::Claude, strict)
}

pub fn run_agent(agent: Agent, strict: bool) -> anyhow::Result<u8> {
    use std::io::Read as _;
    let mut stdin = std::io::stdin().take(dep_vet::hook::MAX_STDIN_BYTES + 1);
    let mut bytes = Vec::new();
    let read_failed = stdin.read_to_end(&mut bytes).is_err();
    // The request was cut before its JSON ended, was unreadable, or was not
    // UTF-8, so no command was read and no install was vetted. That is exit 3,
    // never "nothing to install".
    let body = match dep_vet::hook::decode_stdin(&bytes, dep_vet::hook::MAX_STDIN_BYTES) {
        Ok(body) if !read_failed => body,
        _ => {
            let decision = dep_vet::hook::decide(3, None, strict);
            let unchecked = (!matches!(&decision, dep_vet::hook::Decision::Deny(_)))
                .then(|| dep_vet::hook::unchecked_reason(None, 3));
            return Ok(answer(agent, decision, unchecked));
        }
    };
    let command = match agent {
        Agent::Claude | Agent::Codex => dep_vet::hook::read_command(&body),
        Agent::Cursor => dep_vet::hook::read_cursor_command(&body),
    };
    let Some(command) = command else {
        // Cursor blocks a permission hook that prints nothing or invalid
        // JSON, so an input we cannot read still gets an explicit answer.
        if agent == Agent::Cursor {
            let decision = dep_vet::hook::decide(3, None, strict);
            let unchecked = (!matches!(&decision, dep_vet::hook::Decision::Deny(_)))
                .then(|| "dep-vet could not read the hook input".to_string());
            return Ok(answer(agent, decision, unchecked));
        }
        return Ok(0);
    };
    let (exit_code, guard_json) = run_guard_child(&command);
    if exit_code == 3 && !strict && dep_vet::settings::get().var_os("DEPVET_DEBUG").is_some() {
        for note in dep_vet::hook::notes(guard_json.as_deref()) {
            eprintln!("dep-vet hook: not checked: {note}");
        }
    }
    let decision = dep_vet::hook::decide(exit_code, guard_json.as_deref(), strict);
    let unchecked = (exit_code == 3 && !matches!(&decision, dep_vet::hook::Decision::Deny(_)))
        .then(|| dep_vet::hook::unchecked_reason(guard_json.as_deref(), exit_code));
    Ok(answer(agent, decision, unchecked))
}

/// Print the agent-shaped answer. A closed stdout must not turn an allow into
/// a panic, and an empty stdout must not read as a clean allow.
fn answer(agent: Agent, decision: dep_vet::hook::Decision, unchecked: Option<String>) -> u8 {
    let output = match agent {
        Agent::Claude => dep_vet::hook::render(&decision),
        Agent::Codex => dep_vet::hook::render_codex(&decision, unchecked.clone()),
        Agent::Cursor => Some(dep_vet::hook::render_cursor(&decision, unchecked.clone())),
    };
    match output {
        Some(output) => {
            let _ = crate::commands::output::write_stdout(&output);
        }
        None => {
            if let Some(note) = unchecked {
                let output = serde_json::json!({ "systemMessage": note }).to_string();
                let _ = crate::commands::output::write_stdout(&output);
            }
        }
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn check_hook_target_rejects_symlinks_and_non_regular_files() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("pre-commit");
        assert!(check_hook_target(&path).is_ok());
        std::fs::write(&path, "hook").unwrap();
        assert!(check_hook_target(&path).is_ok());
        #[cfg(unix)]
        {
            let link = directory.path().join("link");
            std::os::unix::fs::symlink(&path, &link).unwrap();
            assert!(check_hook_target(&link).is_err());
        }
    }

    #[test]
    fn check_hook_target_reports_non_not_found_metadata_errors() {
        let long = std::path::PathBuf::from("a".repeat(300));
        assert!(check_hook_target(&long).is_err());
    }
}

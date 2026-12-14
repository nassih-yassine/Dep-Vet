//! `dep-vet hook`: the Claude Code PreToolUse hook and its settings merge.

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
    child
        .args(["guard", "--check", "--json", "--stdin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    for (key, _) in std::env::vars_os() {
        let key = key.to_string_lossy();
        if key.starts_with("DEPVET_")
            && !matches!(
                key.as_ref(),
                "DEPVET_CACHE_DIR" | "DEPVET_DEBUG" | "DEPVET_CA_BUNDLE"
            )
        {
            child.env_remove(key.as_ref());
        }
    }
    // Unless the user opts in, the hook reads only a user-level config: a
    // checkout must not silence its own install.
    if std::env::var_os("DEPVET_HOOK_TRUST_PROJECT_CONFIG").is_none() {
        child.env("DEPVET_IGNORE_PROJECT_CONFIG", "1");
    }
    // Test seam: debug builds only. The hook otherwise ignores agent-settable
    // registry overrides, so `tests/cli.rs` must be able to point the child at
    // its local fake registry without weakening a release binary.
    if cfg!(debug_assertions)
        && let Some(test_base) = std::env::var_os("DEPVET_HOOK_TEST_BASE")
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

fn hook_settings_path(project: bool, user: bool) -> anyhow::Result<std::path::PathBuf> {
    if project && user {
        anyhow::bail!("choose either --project or --user");
    }
    if user {
        // On Windows, Git Bash sets HOME to an MSYS path like /c/Users/me,
        // which is drive-relative there; USERPROFILE is the real one.
        let home = std::env::var_os("USERPROFILE")
            .filter(|_| cfg!(windows))
            .or_else(|| std::env::var_os("HOME"))
            .or_else(|| std::env::var_os("USERPROFILE"))
            .ok_or_else(|| anyhow::anyhow!("could not find the home directory"))?;
        return Ok(std::path::PathBuf::from(home)
            .join(".claude")
            .join("settings.json"));
    }
    Ok(std::path::PathBuf::from(".claude").join("settings.json"))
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

fn install_git(write: bool) -> anyhow::Result<u8> {
    let root = git_root()?;
    let directory = root.join(".githooks");
    if write {
        std::fs::create_dir_all(&directory)?;
    }
    for (name, body) in [("pre-commit", GIT_PRE_COMMIT), ("pre-push", GIT_PRE_PUSH)] {
        let path = directory.join(name);
        let _ = crate::commands::output::write_stdout(&format!("{}\n{body}", path.display()));
        if write {
            std::fs::write(&path, body)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))?;
            }
            let _ = crate::commands::output::write_stdout(&format!("wrote {}", path.display()));
        }
    }
    if write {
        let status = std::process::Command::new("git")
            .args(["config", "core.hooksPath", ".githooks"])
            .status()?;
        if !status.success() {
            anyhow::bail!("git config core.hooksPath failed");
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
    for name in ["pre-commit", "pre-push"] {
        let path = root.join(".githooks").join(name);
        if !path.exists() {
            continue;
        }
        let _ = crate::commands::output::write_stdout(&format!("remove {}", path.display()));
        if write {
            std::fs::remove_file(&path)?;
        }
    }
    if write {
        let _ = std::process::Command::new("git")
            .args(["config", "--unset", "core.hooksPath"])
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
    if target != "claude" {
        anyhow::bail!("unknown hook target '{target}'; supported: claude, git");
    }
    let path = hook_settings_path(project, user)?;
    let before = match std::fs::read_to_string(&path) {
        Ok(body) => body,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(error) => return Err(error.into()),
    };
    let executable = std::env::current_exe()?;
    let command = dep_vet::hook::settings::command_line(&executable, strict)?;
    let after = dep_vet::hook::settings::merge(
        &path.display().to_string(),
        &before,
        &command,
        dep_vet::hook::settings::TIMEOUT_SECONDS,
    )?;
    let _ = crate::commands::output::write_stdout(&format!(
        "{}\n{}",
        path.display(),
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
    if target != "claude" {
        anyhow::bail!("unknown hook target '{target}'; supported: claude, git");
    }
    let path = hook_settings_path(project, user)?;
    let before = match std::fs::read_to_string(&path) {
        Ok(body) => body,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(error) => return Err(error.into()),
    };
    let executable = std::env::current_exe()?;
    for strict in [false, true] {
        let command = dep_vet::hook::settings::command_line(&executable, strict)?;
        let after =
            dep_vet::hook::settings::remove(&path.display().to_string(), &before, &command)?;
        if after != before {
            let _ = crate::commands::output::write_stdout(&format!(
                "{}\n{}",
                path.display(),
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

pub fn run(strict: bool) -> anyhow::Result<u8> {
    use std::io::Read as _;
    let mut stdin = std::io::stdin().take(dep_vet::hook::MAX_STDIN_BYTES + 1);
    let mut body = String::new();
    let _ = stdin.read_to_string(&mut body);
    // The request was cut before its JSON ended, so no command was read and
    // no install was vetted. That is exit 3, never "nothing to install".
    if body.len() as u64 > dep_vet::hook::MAX_STDIN_BYTES {
        let decision = dep_vet::hook::decide(3, None, strict);
        if let Some(output) = dep_vet::hook::render(&decision) {
            let _ = crate::commands::output::write_stdout(&output);
        } else {
            let note = dep_vet::hook::unchecked_reason(None, 3);
            let output = serde_json::json!({ "systemMessage": note }).to_string();
            let _ = crate::commands::output::write_stdout(&output);
        }
        return Ok(0);
    }
    let Some(command) = dep_vet::hook::read_command(&body) else {
        return Ok(0);
    };
    let (exit_code, guard_json) = run_guard_child(&command);
    if exit_code == 3 && !strict && std::env::var_os("DEPVET_DEBUG").is_some() {
        for note in dep_vet::hook::notes(guard_json.as_deref()) {
            eprintln!("dep-vet hook: not checked: {note}");
        }
    }
    let decision = dep_vet::hook::decide(exit_code, guard_json.as_deref(), strict);
    if let Some(output) = dep_vet::hook::render(&decision) {
        // A closed stdout must not turn an allow into a panic.
        let _ = crate::commands::output::write_stdout(&output);
    } else if exit_code == 3 {
        // Fail-open, but not silently: an empty stdout reads as a clean allow.
        let note = dep_vet::hook::unchecked_reason(guard_json.as_deref(), exit_code);
        let output = serde_json::json!({ "systemMessage": note }).to_string();
        let _ = crate::commands::output::write_stdout(&output);
    }
    Ok(0)
}

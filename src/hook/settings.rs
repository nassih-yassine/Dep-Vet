//! Merge the dep-vet PreToolUse handler into Claude settings without touching
//! anything else in the file. Idempotent, atomic, and strict about JSON: a
//! malformed file is refused, never rewritten.

use std::path::Path;

use serde_json::{Value, json};

pub const TIMEOUT_SECONDS: u32 = 30;

#[derive(Debug, thiserror::Error)]
pub enum SettingsError {
    #[error("{path} is not valid JSON: {error}")]
    Parse { path: String, error: String },
    #[error("{path} is not a JSON object")]
    Shape { path: String },
    #[error("{path} uses hook schema version {version}; dep-vet writes version 1")]
    UnsupportedVersion { path: String, version: String },
    #[error("could not write {path}: {error}")]
    Write { path: String, error: String },
    #[error("the dep-vet path cannot be quoted safely for this shell: {path}")]
    Unquotable { path: String },
}

fn parse(existing: &str, path: &str) -> Result<Value, SettingsError> {
    if existing.trim().is_empty() {
        return Ok(json!({}));
    }
    serde_json::from_str(existing).map_err(|error| SettingsError::Parse {
        path: path.to_string(),
        error: error.to_string(),
    })
}

fn render(value: &Value) -> Result<String, SettingsError> {
    serde_json::to_string_pretty(value).map_err(|error| SettingsError::Write {
        path: String::new(),
        error: error.to_string(),
    })
}

fn handler(command: &str, timeout: u32) -> Value {
    json!({"type": "command", "command": command, "timeout": timeout})
}

/// True for the same dep-vet hook in either strictness, so toggling
/// `--strict` replaces the registration instead of adding a second one.
fn same_hook(existing: &str, command: &str) -> bool {
    if existing == command {
        return true;
    }
    let base = command.strip_suffix(" --strict").unwrap_or(command);
    existing == base || existing == format!("{base} --strict")
}

/// Add the handler if absent. Returns the input unchanged when it is already
/// present with the same timeout, so a second install is a byte-for-byte no-op.
pub fn merge(
    path: &str,
    existing: &str,
    command: &str,
    timeout: u32,
) -> Result<String, SettingsError> {
    let mut root = parse(existing, path)?;
    let original = root.clone();
    let object = root.as_object_mut().ok_or_else(|| SettingsError::Shape {
        path: path.to_string(),
    })?;
    let hooks = object
        .entry("hooks")
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .ok_or_else(|| SettingsError::Shape {
            path: path.to_string(),
        })?;
    let groups = hooks
        .entry("PreToolUse")
        .or_insert_with(|| json!([]))
        .as_array_mut()
        .ok_or_else(|| SettingsError::Shape {
            path: path.to_string(),
        })?;
    let group = match groups.iter_mut().find(|group| group["matcher"] == "Bash") {
        Some(group) => group,
        None => {
            groups.push(json!({"matcher": "Bash", "hooks": []}));
            groups.last_mut().expect("just pushed")
        }
    };
    let handlers = group["hooks"]
        .as_array_mut()
        .ok_or_else(|| SettingsError::Shape {
            path: path.to_string(),
        })?;
    if let Some(found) = handlers.iter_mut().find(|handler| {
        handler["type"] == "command"
            && handler["command"]
                .as_str()
                .is_some_and(|value| same_hook(value, command))
    }) {
        found["command"] = json!(command);
        found["timeout"] = json!(timeout);
    } else {
        handlers.push(handler(command, timeout));
    }
    if root == original {
        return Ok(existing.to_string());
    }
    render(&root)
}

/// Remove only handlers whose command matches ours, then drop empty groups.
pub fn remove(path: &str, existing: &str, command: &str) -> Result<String, SettingsError> {
    if existing.trim().is_empty() {
        return Ok(existing.to_string());
    }
    let mut root = parse(existing, path)?;
    let before = root.clone();
    let Some(object) = root.as_object_mut() else {
        return Err(SettingsError::Shape {
            path: path.to_string(),
        });
    };
    if let Some(hooks) = object.get_mut("hooks").and_then(Value::as_object_mut)
        && let Some(groups) = hooks.get_mut("PreToolUse").and_then(Value::as_array_mut)
    {
        groups.retain_mut(|group| {
            if let Some(handlers) = group.get_mut("hooks").and_then(Value::as_array_mut) {
                handlers.retain(|handler| {
                    !(handler["type"] == "command"
                        && handler["command"]
                            .as_str()
                            .is_some_and(|value| same_hook(value, command)))
                });
                !handlers.is_empty()
            } else {
                true
            }
        });
        if groups.is_empty() {
            hooks.remove("PreToolUse");
        }
        if hooks.is_empty() {
            object.remove("hooks");
        }
    }
    if root == before {
        return Ok(existing.to_string());
    }
    render(&root)
}

pub fn atomic_write(path: &Path, contents: &str) -> Result<(), SettingsError> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    // A planted symlink anywhere in the ancestor chain would redirect the
    // write, including `.opencode` above `.opencode/plugins/dep-vet.ts`.
    let mut ancestor = Some(parent);
    while let Some(directory) = ancestor {
        // Root-level aliases such as macOS `/var -> /private/var` are part of
        // the OS path, not a planted ancestor inside the tree being written.
        let root_level = directory.is_absolute()
            && directory
                .parent()
                .is_some_and(|parent| parent.parent().is_none());
        if !root_level
            && std::fs::symlink_metadata(directory).is_ok_and(|meta| meta.file_type().is_symlink())
        {
            return Err(SettingsError::Write {
                path: path.display().to_string(),
                error: "refusing to write through a symlinked directory".to_string(),
            });
        }
        ancestor = directory.parent();
    }
    if let Ok(metadata) = std::fs::symlink_metadata(path)
        && metadata.file_type().is_file()
        && metadata.permissions().readonly()
    {
        return Err(SettingsError::Write {
            path: path.display().to_string(),
            error: "refusing to replace a read-only settings file".to_string(),
        });
    }
    std::fs::create_dir_all(parent).map_err(|error| SettingsError::Write {
        path: path.display().to_string(),
        error: error.to_string(),
    })?;
    let temporary = path.with_file_name(format!(
        ".{}.tmp",
        path.file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_else(|| "settings".to_string())
    ));
    let existed_mode = std::fs::metadata(path).ok().map(|meta| meta.permissions());
    write_private(&temporary, contents)?;
    if let Some(permissions) = existed_mode {
        let _ = std::fs::set_permissions(&temporary, permissions);
    }
    // Unix rename replaces atomically. Windows rename refuses an existing
    // target, so it removes first; keep that branch explicit.
    #[cfg(not(windows))]
    let renamed = std::fs::rename(&temporary, path);
    #[cfg(windows)]
    let renamed = {
        // Windows rename refuses an existing target, and remove-then-rename
        // can lose the file if the second step fails. Move the original aside
        // first and restore it on failure.
        if path.exists() {
            let backup = path.with_extension("dep-vet-bak");
            let _ = std::fs::remove_file(&backup);
            match std::fs::rename(path, &backup) {
                Ok(()) => match std::fs::rename(&temporary, path) {
                    Ok(()) => {
                        let _ = std::fs::remove_file(&backup);
                        Ok(())
                    }
                    Err(error) => {
                        let _ = std::fs::rename(&backup, path);
                        Err(error)
                    }
                },
                Err(_) => std::fs::rename(&temporary, path),
            }
        } else {
            std::fs::rename(&temporary, path)
        }
    };
    renamed.map_err(|error| {
        let _ = std::fs::remove_file(&temporary);
        SettingsError::Write {
            path: path.display().to_string(),
            error: error.to_string(),
        }
    })
}

/// Create the temp file fresh (never follow a planted symlink) with owner-only
/// permissions, so tokens in the settings file stay private.
fn write_private(path: &Path, contents: &str) -> Result<(), SettingsError> {
    use std::io::Write as _;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = match options.open(path) {
        Ok(file) => file,
        // A temp left by a crash is not a symlink we should follow; unlink it
        // and create fresh.
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            let _ = std::fs::remove_file(path);
            options.open(path).map_err(|error| SettingsError::Write {
                path: path.display().to_string(),
                error: error.to_string(),
            })?
        }
        Err(error) => {
            return Err(SettingsError::Write {
                path: path.display().to_string(),
                error: error.to_string(),
            });
        }
    };
    file.write_all(contents.as_bytes())
        .map_err(|error| SettingsError::Write {
            path: path.display().to_string(),
            error: error.to_string(),
        })
}

#[cfg(not(windows))]
fn quote_path(path: &str) -> Result<String, SettingsError> {
    if path
        .chars()
        .all(|character| character.is_ascii_alphanumeric() || "/._-".contains(character))
    {
        return Ok(path.to_string());
    }
    // POSIX single quotes are literal; a quote inside is closed, escaped, and
    // reopened.
    Ok(format!("'{}'", path.replace('\'', "'\\''")))
}

#[cfg(windows)]
fn quote_path(path: &str) -> Result<String, SettingsError> {
    // cmd.exe expands %VAR% even inside quotes and has no backslash escape for
    // a quote, so a path containing these cannot be made safe by quoting.
    if path
        .chars()
        .any(|character| matches!(character, '%' | '!' | '^' | '"'))
        || path.ends_with('\\')
    {
        return Err(SettingsError::Unquotable {
            path: path.to_string(),
        });
    }
    if path
        .chars()
        .all(|character| character.is_ascii_alphanumeric() || "\\./:_-".contains(character))
    {
        return Ok(path.to_string());
    }
    Ok(format!("\"{path}\""))
}

/// The settings `command` is a shell string; quote the binary path and name
/// the runtime adapter it starts.
pub fn command_line_for(
    executable: &Path,
    action: &str,
    strict: bool,
) -> Result<String, SettingsError> {
    let quoted = quote_path(&executable.display().to_string())?;
    Ok(if strict {
        format!("{quoted} hook {action} --strict")
    } else {
        format!("{quoted} hook {action}")
    })
}

/// The Claude Code command line, kept for callers that predate the adapters.
pub fn command_line(executable: &Path, strict: bool) -> Result<String, SettingsError> {
    command_line_for(executable, "claude", strict)
}

/// Cursor's `hooks.json`: a required `version`, then event arrays of
/// `{command, timeout, failClosed}` objects. Unknown keys and other events are
/// preserved, and an existing version other than 1 is refused, not rewritten.
pub fn merge_cursor(
    path: &str,
    existing: &str,
    command: &str,
    timeout: u32,
) -> Result<String, SettingsError> {
    let mut root = parse(existing, path)?;
    let original = root.clone();
    let object = root.as_object_mut().ok_or_else(|| SettingsError::Shape {
        path: path.to_string(),
    })?;
    match object.get("version") {
        Some(version) if version != &json!(1) => {
            return Err(SettingsError::UnsupportedVersion {
                path: path.to_string(),
                version: version.to_string(),
            });
        }
        Some(_) => {}
        None => {
            object.insert("version".to_string(), json!(1));
        }
    }
    let hooks = object
        .entry("hooks")
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .ok_or_else(|| SettingsError::Shape {
            path: path.to_string(),
        })?;
    let handlers = hooks
        .entry("beforeShellExecution")
        .or_insert_with(|| json!([]))
        .as_array_mut()
        .ok_or_else(|| SettingsError::Shape {
            path: path.to_string(),
        })?;
    if let Some(found) = handlers.iter_mut().find(|handler| {
        handler["command"]
            .as_str()
            .is_some_and(|value| same_hook(value, command))
    }) {
        // `failClosed` is what keeps a crash or timeout from becoming an
        // allow, so it is enforced, not merely defaulted.
        found["command"] = json!(command);
        found["timeout"] = json!(timeout);
        found["failClosed"] = json!(true);
    } else {
        handlers.push(json!({
            "command": command,
            "timeout": timeout,
            "failClosed": true,
        }));
    }
    if root == original {
        return Ok(existing.to_string());
    }
    render(&root)
}

pub fn remove_cursor(path: &str, existing: &str, command: &str) -> Result<String, SettingsError> {
    if existing.trim().is_empty() {
        return Ok(existing.to_string());
    }
    let mut root = parse(existing, path)?;
    let before = root.clone();
    let Some(object) = root.as_object_mut() else {
        return Err(SettingsError::Shape {
            path: path.to_string(),
        });
    };
    if let Some(hooks) = object.get_mut("hooks").and_then(Value::as_object_mut) {
        if let Some(handlers) = hooks
            .get_mut("beforeShellExecution")
            .and_then(Value::as_array_mut)
        {
            handlers.retain(|handler| {
                !handler["command"]
                    .as_str()
                    .is_some_and(|value| same_hook(value, command))
            });
            if handlers.is_empty() {
                hooks.remove("beforeShellExecution");
            }
        }
        if hooks.is_empty() {
            object.remove("hooks");
        }
    }
    if root == before {
        return Ok(existing.to_string());
    }
    render(&root)
}

/// Only lines that changed. Printing every line of the file would copy any
/// unrelated secret in the settings file into the terminal and CI logs.
pub fn diff(before: &str, after: &str) -> String {
    if before == after {
        return "no changes\n".to_string();
    }
    use std::collections::HashSet;
    let before_lines: Vec<&str> = before.lines().collect();
    let after_lines: Vec<&str> = after.lines().collect();
    let before_set: HashSet<&str> = before_lines.iter().copied().collect();
    let after_set: HashSet<&str> = after_lines.iter().copied().collect();
    let mut out = String::new();
    for line in &before_lines {
        if !after_set.contains(line) {
            out.push_str("- ");
            out.push_str(line);
            out.push('\n');
        }
    }
    for line in &after_lines {
        if !before_set.contains(line) {
            out.push_str("+ ");
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merge_is_idempotent_and_preserves_unknown_keys() {
        let once = merge(
            "settings.json",
            r#"{"theme":"dark","hooks":{"PreToolUse":[{"matcher":"Edit","hooks":[{"type":"command","command":"fmt"}]}]}}"#,
            "dep-vet hook claude",
            30,
        )
        .unwrap();
        assert!(once.contains("\"theme\": \"dark\""));
        assert!(once.contains("\"matcher\": \"Edit\""));
        assert!(once.contains("\"matcher\": \"Bash\""));
        let twice = merge("settings.json", &once, "dep-vet hook claude", 30).unwrap();
        assert_eq!(once, twice);
    }

    #[test]
    fn merge_rejects_malformed_json() {
        assert!(matches!(
            merge("settings.json", "{not json", "x", 30),
            Err(SettingsError::Parse { .. })
        ));
    }

    #[test]
    fn jsonc_comments_and_trailing_commas_are_rejected() {
        for body in [
            "{ // comment\n}",
            r#"{"theme":"dark", // comment
                "hooks":{}}"#,
            r#"{"theme":"dark",}"#,
        ] {
            assert!(
                matches!(
                    merge("settings.json", body, "dep-vet hook claude", 30),
                    Err(SettingsError::Parse { .. })
                ),
                "{body:?} must not parse as strict JSON"
            );
        }
    }

    #[test]
    fn existing_user_bash_hooks_are_preserved_alongside_ours() {
        let existing = r#"{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"user-audit"}]}]}}"#;
        let merged = merge("settings.json", existing, "dep-vet hook claude", 30).unwrap();
        let value: Value = serde_json::from_str(&merged).unwrap();
        let groups = value["hooks"]["PreToolUse"].as_array().unwrap();
        assert_eq!(groups.len(), 1, "{value}");
        let handlers = groups[0]["hooks"].as_array().unwrap();
        assert_eq!(handlers.len(), 2, "{value}");
        assert_eq!(handlers[0]["command"], "user-audit");
        assert_eq!(handlers[1]["command"], "dep-vet hook claude");
    }

    #[test]
    fn remove_takes_only_our_handler() {
        let merged = merge(
            "settings.json",
            r#"{"hooks":{"PreToolUse":[{"matcher":"Edit","hooks":[{"type":"command","command":"fmt"}]}]}}"#,
            "dep-vet hook claude",
            30,
        )
        .unwrap();
        let removed = remove("settings.json", &merged, "dep-vet hook claude").unwrap();
        let value: Value = serde_json::from_str(&removed).unwrap();
        let groups = value["hooks"]["PreToolUse"].as_array().unwrap();
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0]["matcher"], "Edit");
        assert_eq!(
            remove("settings.json", "", "dep-vet hook claude").unwrap(),
            ""
        );
    }

    #[test]
    fn a_path_with_spaces_is_quoted() {
        let line = command_line(Path::new("/Users/me/My Tools/dep-vet"), false).unwrap();
        #[cfg(not(windows))]
        assert!(line.starts_with('\''), "{line}");
        #[cfg(windows)]
        assert!(line.starts_with('"'), "{line}");
        assert!(line.ends_with("hook claude"), "{line}");
    }

    #[test]
    fn shell_metacharacters_in_the_path_are_quoted() {
        #[cfg(unix)]
        {
            let line = command_line(Path::new("/tmp/a;b $(x) 'q'/dep-vet"), false).unwrap();
            assert!(
                line.contains("'/tmp/a;b $(x) '\\''q'\\''/dep-vet'"),
                "{line}"
            );
        }
        #[cfg(windows)]
        {
            let line = command_line(Path::new(r"C:\Tools\dep-vet.exe"), false).unwrap();
            assert!(line.ends_with("hook claude"), "{line}");
        }
    }

    #[test]
    fn writes_are_atomic_and_create_the_directory() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join(".claude").join("settings.json");
        atomic_write(&path, "{}").unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "{}");
        let leftovers: Vec<String> = std::fs::read_dir(path.parent().unwrap())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(leftovers, vec!["settings.json".to_string()]);
    }

    #[cfg(unix)]
    #[test]
    fn atomic_write_replaces_a_symlinked_settings_file_without_touching_the_target() {
        let directory = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let target = outside.path().join("target.json");
        std::fs::write(&target, "original").unwrap();
        let path = directory.path().join("settings.json");
        std::os::unix::fs::symlink(&target, &path).unwrap();
        atomic_write(&path, "new").unwrap();
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "original");
        assert!(
            std::fs::symlink_metadata(&path)
                .unwrap()
                .file_type()
                .is_file()
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "new");
    }

    #[test]
    fn atomic_write_refuses_a_read_only_settings_file_and_keeps_it_intact() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("settings.json");
        std::fs::write(&path, "original").unwrap();
        let mut permissions = std::fs::metadata(&path).unwrap().permissions();
        permissions.set_readonly(true);
        std::fs::set_permissions(&path, permissions).unwrap();

        let error = atomic_write(&path, "new").unwrap_err();
        assert!(
            error.to_string().contains("read-only"),
            "expected a clear read-only error, got {error}"
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "original");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        #[cfg(not(unix))]
        {
            let mut permissions = std::fs::metadata(&path).unwrap().permissions();
            permissions.set_readonly(false);
            std::fs::set_permissions(&path, permissions).unwrap();
        }
    }

    #[test]
    fn cursor_merge_is_idempotent_and_fails_closed() {
        let existing = r#"{"version":1,"hooks":{"beforeShellExecution":[{"command":"audit.sh"}]},"other":true}"#;
        let once = merge_cursor("hooks.json", existing, "dep-vet hook cursor", 30).unwrap();
        let value: Value = serde_json::from_str(&once).unwrap();
        assert_eq!(value["version"], 1);
        assert_eq!(value["other"], true);
        let handlers = value["hooks"]["beforeShellExecution"].as_array().unwrap();
        assert_eq!(handlers.len(), 2);
        assert_eq!(handlers[1]["failClosed"], true);
        assert_eq!(handlers[0]["command"], "audit.sh");
        let twice = merge_cursor("hooks.json", &once, "dep-vet hook cursor", 30).unwrap();
        assert_eq!(once, twice);
    }

    #[test]
    fn switching_strictness_replaces_one_registration_and_removes_both() {
        let merged = merge("s.json", "{}", "/opt/dep-vet hook claude", 30).unwrap();
        let strict = merge("s.json", &merged, "/opt/dep-vet hook claude --strict", 30).unwrap();
        let value: Value = serde_json::from_str(&strict).unwrap();
        let handlers = value["hooks"]["PreToolUse"][0]["hooks"].as_array().unwrap();
        assert_eq!(handlers.len(), 1, "{value}");
        assert_eq!(handlers[0]["command"], "/opt/dep-vet hook claude --strict");
        let removed = remove("s.json", &strict, "/opt/dep-vet hook claude").unwrap();
        let value: Value = serde_json::from_str(&removed).unwrap();
        assert!(value["hooks"].get("PreToolUse").is_none(), "{value}");
    }

    #[test]
    fn cursor_merge_preserves_the_inserted_version_when_the_handler_exists() {
        let existing = r#"{"hooks":{"beforeShellExecution":[{"command":"dep-vet hook cursor","timeout":30,"failClosed":true}]}}"#;
        let merged = merge_cursor("hooks.json", existing, "dep-vet hook cursor", 30).unwrap();
        let value: Value = serde_json::from_str(&merged).unwrap();
        assert_eq!(value["version"], 1, "{merged}");
        let handlers = value["hooks"]["beforeShellExecution"].as_array().unwrap();
        assert_eq!(handlers.len(), 1, "{merged}");
    }

    #[test]
    fn cursor_merge_switching_strictness_replaces_and_removes() {
        let merged = merge_cursor("hooks.json", "", "dep-vet hook cursor", 30).unwrap();
        let strict =
            merge_cursor("hooks.json", &merged, "dep-vet hook cursor --strict", 30).unwrap();
        let value: Value = serde_json::from_str(&strict).unwrap();
        let handlers = value["hooks"]["beforeShellExecution"].as_array().unwrap();
        assert_eq!(handlers.len(), 1, "{value}");
        assert_eq!(handlers[0]["command"], "dep-vet hook cursor --strict");
        let removed = remove_cursor("hooks.json", &strict, "dep-vet hook cursor").unwrap();
        let value: Value = serde_json::from_str(&removed).unwrap();
        assert!(
            value["hooks"].get("beforeShellExecution").is_none(),
            "{value}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn atomic_write_refuses_a_symlinked_ancestor_directory() {
        let outside = tempfile::tempdir().unwrap();
        let root = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(outside.path(), root.path().join(".opencode")).unwrap();
        let error = atomic_write(
            &root.path().join(".opencode/plugins/dep-vet.ts"),
            "// managed by dep-vet",
        )
        .unwrap_err();
        assert!(error.to_string().contains("symlinked directory"), "{error}");
        assert!(!outside.path().join("plugins/dep-vet.ts").exists());
    }

    #[test]
    fn cursor_merge_adds_the_required_version() {
        let merged = merge_cursor("hooks.json", "", "dep-vet hook cursor", 30).unwrap();
        let value: Value = serde_json::from_str(&merged).unwrap();
        assert_eq!(value["version"], 1);
        assert_eq!(
            value["hooks"]["beforeShellExecution"][0]["command"],
            "dep-vet hook cursor"
        );
    }

    #[test]
    fn cursor_merge_refuses_another_schema_version_and_malformed_json() {
        assert!(matches!(
            merge_cursor("hooks.json", r#"{"version":2}"#, "x", 30),
            Err(SettingsError::UnsupportedVersion { .. })
        ));
        assert!(matches!(
            merge_cursor("hooks.json", "{not json", "x", 30),
            Err(SettingsError::Parse { .. })
        ));
        assert!(matches!(
            merge_cursor("hooks.json", r#"{"hooks":[]}"#, "x", 30),
            Err(SettingsError::Shape { .. })
        ));
    }

    #[test]
    fn cursor_remove_takes_only_our_handler() {
        let merged = merge_cursor(
            "hooks.json",
            r#"{"version":1,"hooks":{"beforeShellExecution":[{"command":"audit.sh"}]}}"#,
            "dep-vet hook cursor",
            30,
        )
        .unwrap();
        let removed = remove_cursor("hooks.json", &merged, "dep-vet hook cursor").unwrap();
        let value: Value = serde_json::from_str(&removed).unwrap();
        assert_eq!(value["version"], 1);
        let handlers = value["hooks"]["beforeShellExecution"].as_array().unwrap();
        assert_eq!(handlers.len(), 1);
        assert_eq!(handlers[0]["command"], "audit.sh");
        assert_eq!(remove_cursor("hooks.json", "", "x").unwrap(), "");
    }
}

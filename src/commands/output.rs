//! Stdout reporting and the two environment decisions every command shares:
//! colour and the current Unix time.

use std::io::{self, IsTerminal as _, Write};

use dep_vet::cli::Cli;
use dep_vet::model::PackageReport;
use dep_vet::report::render_human_with;

pub fn emit_package(cli: &Cli, json: bool, report: &PackageReport) -> anyhow::Result<u8> {
    let fail_on = cli.fail_threshold();
    let output = if json {
        dep_vet::report::render_json_with(report, fail_on)?
    } else {
        let mut report_text = human(cli, render_human_with(report, use_color(cli), fail_on));
        if dep_vet::netpolicy::insecure_active() {
            report_text = format!(
                "UNOFFICIAL REGISTRY: a development override is active; results are not production registry data\n\n{report_text}"
            );
        }
        report_text
    };
    emit(&output, report.exit_code_with(fail_on))
}

/// Refuse to write a report over the lockfile it was built from, including
/// through a symlink, a relative alias, or a hard link to the same inode.
pub fn ensure_distinct(input: &std::path::Path, output: &std::path::Path) -> anyhow::Result<()> {
    // `absolute` does not resolve symlinks; canonicalize does when the path
    // exists. For a new output, resolve its parent so `dir/../lock` is caught.
    let resolve = |path: &std::path::Path| {
        path.canonicalize().unwrap_or_else(|_| {
            let parent = path.parent().unwrap_or_else(|| std::path::Path::new("."));
            match parent.canonicalize() {
                Ok(parent) => parent.join(path.file_name().unwrap_or_default()),
                Err(_) => std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf()),
            }
        })
    };
    // `canonicalize` returns a verbatim `\\?\` path on Windows while
    // `absolute` does not; compare the same spelling.
    let normalize = |path: std::path::PathBuf| {
        #[cfg(windows)]
        {
            path.to_string_lossy()
                .strip_prefix(r"\\?\")
                .map(std::path::PathBuf::from)
                .unwrap_or(path)
        }
        #[cfg(not(windows))]
        {
            path
        }
    };
    let input = normalize(resolve(input));
    let output = normalize(resolve(output));
    if input == output || same_file_identity(&input, &output) {
        anyhow::bail!(
            "refusing to overwrite the input lockfile {}; choose another output path",
            output.display()
        );
    }
    Ok(())
}

/// Compare existing files by platform file identity so a hard link with a
/// different path is still recognized as the input.
fn same_file_identity(left: &std::path::Path, right: &std::path::Path) -> bool {
    same_file::is_same_file(left, right).unwrap_or(false)
}

fn strip_verbatim(path: std::path::PathBuf) -> std::path::PathBuf {
    #[cfg(windows)]
    {
        let mut path = path;
        if let Some(stripped) = path.to_string_lossy().strip_prefix(r"\\?\") {
            path = std::path::PathBuf::from(stripped);
        }
        path
    }
    #[cfg(not(windows))]
    {
        path
    }
}

/// Absolute path with `.` and `..` folded lexically, without resolving any
/// symlink components. Containment must compare this with a canonical base.
fn normalized_absolute(path: &std::path::Path) -> std::io::Result<std::path::PathBuf> {
    use std::path::Component;

    let absolute = std::path::absolute(path)?;
    let mut out = std::path::PathBuf::new();
    for component in absolute.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    Ok(strip_verbatim(out))
}

/// Reject symlinked directories in the destination's parent path beneath
/// `base`. A checkout must not be able to redirect a report write through a
/// planted directory symlink. Compare a canonical base identity with a
/// lexically normalized destination so mixed spellings cannot skip the check.
fn reject_symlinked_parent_below(
    base: &std::path::Path,
    path: &std::path::Path,
) -> std::io::Result<()> {
    use std::path::Component;

    let base = strip_verbatim(std::fs::canonicalize(base).or_else(|_| normalized_absolute(base))?);
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    let absolute_parent = normalized_absolute(parent)?;
    let Ok(relative) = absolute_parent.strip_prefix(&base) else {
        return Ok(());
    };
    let mut probe = base;
    for component in relative.components() {
        match component {
            Component::CurDir => continue,
            Component::ParentDir => {
                probe.pop();
            }
            other => {
                probe.push(other.as_os_str());
            }
        }
        if let Ok(metadata) = std::fs::symlink_metadata(&probe)
            && metadata.file_type().is_symlink()
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "refusing to write through symlinked directory {}",
                    probe.display()
                ),
            ));
        }
    }
    Ok(())
}

/// Reject symlinked ancestors beneath `root`, for destinations that may be
/// absolute or outside the process's current directory.
pub fn ensure_no_symlinked_ancestors_below(
    root: &std::path::Path,
    destination: &std::path::Path,
) -> std::io::Result<()> {
    reject_symlinked_parent_below(root, destination)
}

/// Validate a report path that is about to be replaced. Preserve a named pipe,
/// socket, directory, or read-only file instead of replacing it with a regular
/// staging file.
pub fn ensure_writable_report_path(path: &std::path::Path) -> std::io::Result<()> {
    let Ok(metadata) = std::fs::symlink_metadata(path) else {
        return Ok(());
    };
    let file_type = metadata.file_type();
    if file_type.is_dir() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("refusing to replace directory {}", path.display()),
        ));
    }
    if !file_type.is_file() && !file_type.is_symlink() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "refusing to replace non-regular output path {}",
                path.display()
            ),
        ));
    }
    if file_type.is_file() && metadata.permissions().readonly() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("refusing to replace read-only report {}", path.display()),
        ));
    }
    Ok(())
}

/// Validate both input/output isolation and destination replaceability before
/// any adjacent side effect (such as writing a baseline) commits.
pub fn validate_report_destination(
    input: &std::path::Path,
    destination: &std::path::Path,
) -> anyhow::Result<()> {
    ensure_distinct(input, destination)?;
    if let Ok(cwd) = std::env::current_dir() {
        reject_symlinked_parent_below(&cwd, destination)?;
    }
    if let Some(parent) = input
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        reject_symlinked_parent_below(parent, destination)?;
    }
    ensure_writable_report_path(destination)?;
    Ok(())
}

/// Write a UTF-8 report atomically through a sibling temporary file. Replacing
/// the directory entry does not truncate a hard-linked input or follow a
/// destination symlink into another file.
pub fn write_report(path: &std::path::Path, contents: &str) -> std::io::Result<()> {
    if let Ok(cwd) = std::env::current_dir() {
        reject_symlinked_parent_below(&cwd, path)?;
    }
    ensure_writable_report_path(path)?;
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    // Keep the temporary basename short: a valid destination filename near
    // the filesystem's component limit must still leave room for the suffix.
    let temporary = parent.join(format!(
        ".dep-vet-report-{}-{nonce}.tmp",
        std::process::id()
    ));
    let existing_permissions = std::fs::symlink_metadata(path)
        .ok()
        .filter(|metadata| metadata.file_type().is_file())
        .map(|metadata| metadata.permissions());
    let result = (|| -> std::io::Result<()> {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        let mut file = options.open(&temporary)?;
        file.write_all(contents.as_bytes())?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        drop(file);
        if let Some(permissions) = existing_permissions {
            std::fs::set_permissions(&temporary, permissions)?;
        }
        // std::fs::rename replaces an existing regular file on Windows too.
        // Do not delete the destination first: a failed rename must leave the
        // previous report readable.
        std::fs::rename(&temporary, path)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    result
}

pub fn emit(output: &str, code: u8) -> anyhow::Result<u8> {
    match write_stdout(output) {
        Ok(()) => Ok(code),
        // `dep-vet npm x | head` is not a failure.
        Err(error) if error.kind() == io::ErrorKind::BrokenPipe => Ok(code),
        Err(error) => Err(error.into()),
    }
}

pub fn write_stdout(output: &str) -> io::Result<()> {
    let mut stdout = io::stdout().lock();
    stdout.write_all(output.as_bytes())?;
    stdout.write_all(b"\n")?;
    stdout.flush()
}

pub fn use_color(cli: &Cli) -> bool {
    if cli.no_color {
        return false;
    }
    if std::env::var_os("NO_COLOR").is_some_and(|value| !value.is_empty()) {
        return false;
    }
    if forced_color(std::env::var_os("FORCE_COLOR").as_deref()) {
        return true;
    }
    io::stdout().is_terminal()
}

/// `FORCE_COLOR=0` and `FORCE_COLOR=false` disable colour; any other value
/// (including empty) forces it on, matching the de-facto convention.
fn forced_color(value: Option<&std::ffi::OsStr>) -> bool {
    let Some(value) = value else {
        return false;
    };
    !value
        .to_str()
        .is_some_and(|text| text.eq_ignore_ascii_case("0") || text.eq_ignore_ascii_case("false"))
}

/// Whether human output should use ASCII fallbacks (`--ascii`, `DEPVET_ASCII`,
/// a non-UTF-8 locale, or `TERM=dumb`).
pub fn use_ascii(cli: &Cli) -> bool {
    cli.ascii || dep_vet::ascii::requested_by_env()
}

/// Fold a human report when ASCII mode is active.
pub fn human(cli: &Cli, text: String) -> String {
    if use_ascii(cli) {
        dep_vet::ascii::fold(&text)
    } else {
        text
    }
}

pub use dep_vet::cache::now_seconds;

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn force_color_values_can_disable_colour() {
        fn value(text: &str) -> &std::ffi::OsStr {
            std::ffi::OsStr::new(text)
        }
        assert!(!forced_color(None));
        assert!(forced_color(Some(value(""))));
        assert!(forced_color(Some(value("1"))));
        assert!(forced_color(Some(value("true"))));
        assert!(!forced_color(Some(value("0"))));
        assert!(!forced_color(Some(value("false"))));
        assert!(!forced_color(Some(value("FALSE"))));
    }

    #[test]
    fn refuses_to_overwrite_the_input_with_the_report() {
        let error = ensure_distinct(
            Path::new("package-lock.json"),
            Path::new("./package-lock.json"),
        )
        .unwrap_err();
        assert!(
            error.to_string().contains("refusing to overwrite"),
            "{error}"
        );
        assert!(ensure_distinct(Path::new("in.json"), Path::new("out.json")).is_ok());
    }

    #[test]
    fn a_long_destination_basename_is_still_writable() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("a".repeat(240));
        write_report(&path, "{}").unwrap();
        assert_eq!(std::fs::read_to_string(path).unwrap(), "{}\n");
    }

    #[cfg(unix)]
    #[test]
    fn mixed_spelling_base_still_refuses_a_symlinked_destination_ancestor() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().join("workspace");
        std::fs::create_dir_all(&root).unwrap();
        let root = std::fs::canonicalize(&root).unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(outside.path(), root.join("reports")).unwrap();
        let mixed_base = root.join("..").join("workspace");
        let destination = root.join("reports/out.json");
        let error = ensure_no_symlinked_ancestors_below(&mixed_base, &destination).unwrap_err();
        assert!(error.to_string().contains("symlinked directory"));
    }

    #[cfg(unix)]
    #[test]
    fn refuses_to_replace_a_non_regular_output_path() {
        use std::os::unix::fs::FileTypeExt as _;

        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("report.sock");
        let _listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        let error = write_report(&path, "{}").unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
        assert!(
            std::fs::symlink_metadata(&path)
                .unwrap()
                .file_type()
                .is_socket(),
            "the endpoint must survive"
        );
    }

    #[cfg(unix)]
    #[test]
    fn refuses_to_replace_a_read_only_report() {
        use std::os::unix::fs::PermissionsExt as _;

        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("report.json");
        std::fs::write(&path, "original").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o444)).unwrap();
        let error = write_report(&path, "{}").unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "original");
    }

    #[cfg(unix)]
    #[test]
    fn new_reports_are_private_and_existing_permissions_are_preserved() {
        use std::os::unix::fs::PermissionsExt as _;

        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("report.json");
        write_report(&path, "{}").unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );

        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
        write_report(&path, "{\"x\":1}").unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o640
        );
    }
}

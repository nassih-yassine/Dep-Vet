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

/// Compare existing files by device/inode (Unix) or volume/file index (Windows)
/// so a hard link with a different path is still recognized as the input.
fn same_file_identity(left: &std::path::Path, right: &std::path::Path) -> bool {
    let (Ok(left), Ok(right)) = (std::fs::metadata(left), std::fs::metadata(right)) else {
        return false;
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        left.dev() == right.dev() && left.ino() == right.ino()
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt as _;
        left.volume_serial_number().is_some()
            && left.volume_serial_number() == right.volume_serial_number()
            && left.file_index().is_some()
            && left.file_index() == right.file_index()
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (left, right);
        false
    }
}

/// Write a UTF-8 report atomically through a sibling temporary file. Replacing
/// the directory entry does not truncate a hard-linked input or follow a
/// destination symlink into another file.
pub fn write_report(path: &std::path::Path, contents: &str) -> std::io::Result<()> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    let file_name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "report".to_string());
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    let temporary = parent.join(format!(".{file_name}.tmp-{}-{nonce}", std::process::id()));
    let result = (|| -> std::io::Result<()> {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temporary)?;
        file.write_all(contents.as_bytes())?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        drop(file);
        #[cfg(windows)]
        if path.exists() {
            std::fs::remove_file(path)?;
        }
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
}

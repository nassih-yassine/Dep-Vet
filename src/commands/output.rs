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
        let mut report_text = render_human_with(report, use_color(cli), fail_on);
        if dep_vet::netpolicy::insecure_active() {
            report_text = format!(
                "UNOFFICIAL REGISTRY: a development override is active; results are not production registry data\n\n{report_text}"
            );
        }
        report_text
    };
    emit(&output, report.exit_code_with(fail_on))
}

/// Refuse to write a report over the lockfile it was built from.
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
    if input == output {
        anyhow::bail!(
            "refusing to overwrite the input lockfile {}; choose another output path",
            output.display()
        );
    }
    Ok(())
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
    if std::env::var_os("FORCE_COLOR").is_some() {
        return true;
    }
    io::stdout().is_terminal()
}

pub use dep_vet::cache::now_seconds;

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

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

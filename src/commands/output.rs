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
    let input = std::path::absolute(input).unwrap_or_else(|_| input.to_path_buf());
    let output = std::path::absolute(output).unwrap_or_else(|_| output.to_path_buf());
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

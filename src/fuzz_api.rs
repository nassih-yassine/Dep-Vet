//! Narrow pure entry points for the standalone fuzz workspace.
//!
//! This module is compiled only with the optional `fuzz-api` feature. It does
//! no I/O and returns nothing useful: the fuzz targets only care that arbitrary
//! input cannot panic, hang, or escape a bound.

use crate::archive::{ArchiveKind, Limits};
use crate::lockfile::Format;
use crate::model::{Ecosystem, PackageSpec};

pub fn lockfile_parse(selector: u8, body: &str) {
    let format = match selector % 18 {
        0 => Format::Npm,
        1 => Format::Bun,
        2 => Format::Pnpm,
        3 => Format::Yarn,
        4 => Format::Deno,
        5 => Format::Pip,
        6 => Format::Poetry,
        7 => Format::Uv,
        8 => Format::Cargo,
        9 => Format::Go,
        10 => Format::Gemfile,
        11 => Format::NugetLock,
        12 => Format::Composer,
        13 => Format::PubspecLock,
        14 => Format::Gradle,
        15 => Format::MavenTree,
        16 => Format::Pipfile,
        _ => Format::PackagesConfig,
    };
    let _ = crate::lockfile::parse(format, body);
}

pub fn archive_extract(selector: u8, bytes: &[u8]) {
    let kind = match selector % 3 {
        0 => ArchiveKind::TarGz,
        1 => ArchiveKind::Zip,
        _ => ArchiveKind::Gem,
    };
    let limits = Limits {
        max_compressed: 64 * 1024,
        max_total: 128 * 1024,
        max_entries: 64,
        max_file: 16 * 1024,
        max_decompressed: 256 * 1024,
        max_path: 128,
    };
    let _ = crate::archive::extract(kind, bytes, limits);
}

pub fn manifest_parse(body: &str) {
    let _ = crate::manifest::parse_npm(body);
}

pub fn plan_split_spec(input: &str) {
    let _ = crate::plan::split_spec(input);
}

pub fn plan_range_matches(range: &str, version: &str) {
    if let Ok(version) = semver::Version::parse(version) {
        let _ = crate::plan::range_matches(range, &version);
    }
}

pub fn registry_json(selector: u8, body: &str) {
    match selector % 4 {
        0 => {
            let Ok(spec) = PackageSpec::new("fuzz", None) else {
                return;
            };
            let _ = crate::registry::parse_packument(&spec, body, "https://fuzz.invalid", None);
        }
        1 => {
            let Ok(spec) = PackageSpec::new("fuzz", Some("1.0.0".to_string())) else {
                return;
            };
            let _ = crate::pypi::parse_project(&spec, body, "https://fuzz.invalid");
        }
        2 => {
            let Ok(spec) = PackageSpec::new("fuzz", Some("1.0.0".to_string())) else {
                return;
            };
            let _ = crate::crates::parse_crate(&spec, body, "https://fuzz.invalid", None);
        }
        _ => {
            let _ = crate::osv::parse_batch_ids(body);
            let _ = crate::osv::parse_advisory(body, Ecosystem::Npm, "fuzz");
        }
    }
}

pub fn cache_bundle_import(bytes: &[u8]) {
    const LIMIT: u64 = 64 * 1024;
    let _ = crate::cache::decode_bundle_bytes(bytes, LIMIT, LIMIT);
}

pub fn date_and_version(input: &str) {
    if let Some(timestamp) = crate::date::parse_timestamp(input) {
        let _ = crate::date::format_date(timestamp);
        let _ = crate::date::format_timestamp(timestamp);
        let _ = crate::date::days_between(timestamp, timestamp);
    }
    let _ = crate::version::leading_number(input);
    let other = input.split('\n').nth(1).unwrap_or("");
    let _ = crate::version::compare_versions(input, other);
}

pub fn intent_parse(input: &str) {
    let _ = crate::intent::cap_command(input);
    let _ = crate::intent::parse(input);
}

pub fn workflows_scan(body: &str) {
    let _ = crate::workflows::scan_text(
        "fuzz.yml",
        body,
        crate::workflows::WorkflowOptions::default(),
    );
}

pub fn mcp_config_scan(body: &str) {
    let _ = crate::mcp_config::scan_config_text("fuzz.json", body);
    let _ = crate::mcp_config::scan_config_text("fuzz.toml", body);
}

pub fn hook_stdin(selector: u8, strict: bool, bytes: &[u8]) {
    let body = match crate::hook::decode_stdin(bytes, 4096) {
        Ok(body) => body,
        Err(_) => {
            let _ = crate::hook::decide(3, None, strict);
            return;
        }
    };
    let command = match selector % 3 {
        0 => crate::hook::read_command(&body),
        1 => crate::hook::read_command(&body),
        _ => crate::hook::read_cursor_command(&body),
    };
    let code = if command.is_some() { 0 } else { 3 };
    let decision = crate::hook::decide(code, None, strict);
    match selector % 3 {
        0 => {
            let _ = crate::hook::render(&decision);
        }
        1 => {
            let _ = crate::hook::render_codex(&decision, Some("unchecked".to_string()));
        }
        _ => {
            let _ = crate::hook::render_cursor(&decision, Some("unchecked".to_string()));
        }
    }
}

pub fn shell_tokenize(input: &str) {
    let commands = crate::shell::parse(input);
    let _ = crate::shell::subshell_bodies(input);
    for command in &commands {
        let _ = crate::shell::words(&command.source);
    }
}

pub fn graph_build(selector: u8, body: &str) {
    let format = match selector % 8 {
        0 => Format::Npm,
        1 => Format::Cargo,
        2 => Format::Yarn,
        3 => Format::Composer,
        4 => Format::Poetry,
        5 => Format::Uv,
        6 => Format::NugetLock,
        _ => Format::Gemfile,
    };
    if let Ok(graph) = crate::graph::tree_from_lock(&format, body) {
        let _ = crate::graph::render_tree(&graph, "fuzz.lock");
    }
}

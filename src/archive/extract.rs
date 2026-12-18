//! Extraction from tar.gz, tar, zip, and gem archives. Everything stays in
//! memory and every reader is bounded by `Limits`.

use std::io::{Cursor, Read};

use flate2::read::MultiGzDecoder;

use super::{Limits, safe_path};

#[derive(Debug, thiserror::Error)]
pub enum ArchiveError {
    #[error("archive is larger than the {} byte limit", .0.max_compressed)]
    TooLarge(Limits),
    #[error("archive could not be read: {0}")]
    Read(String),
    #[error("decompressed data exceeds the {0} byte limit")]
    DecompressedTooLarge(u64),
}

/// Marker so an io error raised by the counting reader can be told apart from
/// a genuine read failure after tar has wrapped it.
const DECOMPRESSED_CAP: &str = "dep-vet: decompressed size cap exceeded";

struct CountingReader<'a, R> {
    inner: R,
    used: &'a std::cell::Cell<u64>,
    limit: u64,
}

impl<'a, R> CountingReader<'a, R> {
    fn new(inner: R, used: &'a std::cell::Cell<u64>, limit: u64) -> Self {
        Self { inner, used, limit }
    }
}

impl<R: Read> Read for CountingReader<'_, R> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let read = self.inner.read(buffer)?;
        let used = self.used.get().saturating_add(read as u64);
        if used > self.limit {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                DECOMPRESSED_CAP,
            ));
        }
        self.used.set(used);
        Ok(read)
    }
}

fn read_error(error: std::io::Error, limits: Limits) -> ArchiveError {
    if error.to_string().contains(DECOMPRESSED_CAP) {
        ArchiveError::DecompressedTooLarge(limits.max_decompressed)
    } else {
        ArchiveError::Read(error.to_string())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArchiveKind {
    TarGz,
    Zip,
    Gem,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractedFile {
    pub path: String,
    pub text: String,
}

#[derive(Debug, Default, Clone)]
pub struct Extracted {
    pub files: Vec<ExtractedFile>,
    pub entries: usize,
    pub skipped_binary: usize,
    pub skipped_unsafe: usize,
    /// Paths of entries that looked binary; kept for diffs, capped.
    pub binaries: Vec<String>,
    /// A NuGet `.signature.p7s` entry exists. Presence only, never verified.
    pub signature_file: bool,
    /// Paths skipped for exceeding the per-file or total size cap, capped at
    /// 50 so a hostile archive cannot make the report huge.
    pub oversize_files: Vec<String>,
    /// More entries existed than the entry cap allowed.
    pub entries_over_cap: bool,
    /// A `.gem` never reached its `data.tar.gz`, so its code was not scanned.
    pub data_archive_missing: bool,
    /// The total uncompressed budget ran out before the archive ended.
    pub total_over_cap: bool,
    /// Bytes charged against the decompression budget for this extraction.
    /// For gzip/tar and gem archives this is the shared decoder budget,
    /// including tar framing and entries skipped after reading. For zip it is
    /// bytes read from files plus declared sizes of oversized entries; entries
    /// skipped before reading are not counted. Bounded by
    /// `Limits.max_decompressed` on every successful extraction.
    pub decompressed_bytes: u64,
    /// Any of the above happened. Kept for callers that only ask "truncated?".
    pub truncated: bool,
}

fn charge(out: &mut Extracted, amount: u64, limits: Limits) -> Result<(), ArchiveError> {
    out.decompressed_bytes = out.decompressed_bytes.saturating_add(amount);
    if out.decompressed_bytes > limits.max_decompressed {
        return Err(ArchiveError::DecompressedTooLarge(limits.max_decompressed));
    }
    Ok(())
}

/// Remember a skipped path without letting a hostile archive grow the report.
fn record_skipped(out: &mut Extracted, path: String) {
    out.truncated = true;
    if out.oversize_files.len() < 50 {
        out.oversize_files.push(path);
    }
}

pub fn extract(kind: ArchiveKind, bytes: &[u8], limits: Limits) -> Result<Extracted, ArchiveError> {
    if bytes.len() as u64 > limits.max_compressed {
        return Err(ArchiveError::TooLarge(limits));
    }
    let mut out = Extracted::default();
    let used = std::cell::Cell::new(0u64);
    match kind {
        ArchiveKind::TarGz => {
            let decoder =
                CountingReader::new(MultiGzDecoder::new(bytes), &used, limits.max_decompressed);
            read_tar(decoder, limits, &mut out)?;
        }
        ArchiveKind::Zip => read_zip(bytes, limits, &mut out)?,
        ArchiveKind::Gem => {
            // A .gem is a tar containing metadata.gz and data.tar.gz. Padding the
            // outer tar past the entry cap used to skip the data archive with no
            // disclosure, which read as a clean scan of code that was never read.
            let mut data_archive_read = false;
            let mut outer = tar::Archive::new(Cursor::new(bytes));
            for entry in outer
                .entries()
                .map_err(|error| ArchiveError::Read(error.to_string()))?
            {
                if out.entries >= limits.max_entries {
                    out.truncated = true;
                    out.entries_over_cap = true;
                    break;
                }
                let entry = entry.map_err(|error| read_error(error, limits))?;
                let path = entry
                    .path()
                    .map_err(|error| ArchiveError::Read(error.to_string()))?
                    .to_string_lossy()
                    .to_string();
                if path == "data.tar.gz" {
                    data_archive_read = true;
                    let mut inner = Vec::new();
                    entry
                        .take(limits.max_compressed)
                        .read_to_end(&mut inner)
                        .map_err(|error| ArchiveError::Read(error.to_string()))?;
                    read_tar(
                        CountingReader::new(
                            MultiGzDecoder::new(Cursor::new(inner)),
                            &used,
                            limits.max_decompressed,
                        ),
                        limits,
                        &mut out,
                    )?;
                }
                out.entries += 1;
            }
            if !data_archive_read {
                out.truncated = true;
                out.data_archive_missing = true;
            }
        }
    }
    out.decompressed_bytes = out.decompressed_bytes.max(used.get());
    Ok(out)
}

fn read_tar<R: Read>(reader: R, limits: Limits, out: &mut Extracted) -> Result<(), ArchiveError> {
    let mut archive = tar::Archive::new(reader);
    let entries = archive
        .entries()
        .map_err(|error| read_error(error, limits))?;

    for entry in entries {
        if out.entries >= limits.max_entries {
            out.truncated = true;
            out.entries_over_cap = true;
            break;
        }
        let mut entry = entry.map_err(|error| read_error(error, limits))?;
        out.entries += 1;

        if !entry.header().entry_type().is_file() {
            out.skipped_unsafe += 1;
            continue;
        }
        let path = match entry.path() {
            Ok(path) => path.to_string_lossy().to_string(),
            Err(_) => {
                out.skipped_unsafe += 1;
                continue;
            }
        };
        let Some(path) = safe_path(&path, limits.max_path) else {
            out.skipped_unsafe += 1;
            continue;
        };
        let declared = entry.size();
        if declared > limits.max_file {
            charge(out, declared, limits)?;
            record_skipped(out, path);
            continue;
        }
        read_text(&mut entry, path, declared, limits, out)?;
    }
    Ok(())
}

fn read_zip(bytes: &[u8], limits: Limits, out: &mut Extracted) -> Result<(), ArchiveError> {
    let mut zip = zip::ZipArchive::new(Cursor::new(bytes))
        .map_err(|error| ArchiveError::Read(error.to_string()))?;

    for index in 0..zip.len() {
        if out.entries >= limits.max_entries {
            out.truncated = true;
            out.entries_over_cap = true;
            break;
        }
        let mut file = zip
            .by_index(index)
            .map_err(|error| ArchiveError::Read(error.to_string()))?;
        out.entries += 1;
        if file.is_dir() {
            out.skipped_unsafe += 1;
            continue;
        }
        let name = match file.name() {
            Ok(name) => name.to_string(),
            Err(_) => {
                out.skipped_unsafe += 1;
                continue;
            }
        };
        let Some(path) = safe_path(&name, limits.max_path) else {
            out.skipped_unsafe += 1;
            continue;
        };
        if file.size() > limits.max_file {
            charge(out, file.size(), limits)?;
            record_skipped(out, path);
            continue;
        }
        let declared = file.size();
        read_text(&mut file, path, declared, limits, out)?;
    }
    Ok(())
}

fn read_text(
    reader: &mut impl Read,
    path: String,
    declared: u64,
    limits: Limits,
    out: &mut Extracted,
) -> Result<(), ArchiveError> {
    // Read one byte past the file cap so an over-large file is detected
    // without trusting the header.
    let remaining = limits.max_total.saturating_sub(
        out.files
            .iter()
            .map(|file| file.text.len() as u64)
            .sum::<u64>(),
    );
    if remaining == 0 {
        out.total_over_cap = true;
        record_skipped(out, path);
        return Ok(());
    }
    let budget = limits.max_file.saturating_add(1).min(remaining);
    let mut buffer = Vec::new();
    reader
        .take(budget)
        .read_to_end(&mut buffer)
        .map_err(|error| read_error(error, limits))?;
    charge(out, buffer.len() as u64, limits)?;
    if buffer.len() as u64 > limits.max_file {
        record_skipped(out, path);
        return Ok(());
    }
    // The total budget, not the entry, ended the read. Store what was read for
    // the rules, but say the rest of this entry was never scanned.
    if buffer.len() as u64 == budget && budget < declared {
        out.total_over_cap = true;
        record_skipped(out, path);
        return Ok(());
    }
    if path
        .rsplit('/')
        .next()
        .is_some_and(|name| name.eq_ignore_ascii_case(".signature.p7s"))
    {
        out.signature_file = true;
    }
    // A file the rules can read is scanned even when it carries NUL bytes or
    // invalid UTF-8: a trailing junk byte must not hide the code above it.
    let scannable = crate::rules::is_scannable(&path);
    if !scannable && (buffer.contains(&0) || std::str::from_utf8(&buffer).is_err()) {
        out.skipped_binary += 1;
        if out.binaries.len() < 200 {
            out.binaries.push(path);
        }
        return Ok(());
    }
    let text = String::from_utf8_lossy(&buffer).into_owned();
    out.files.push(ExtractedFile { path, text });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn tar_gz(files: &[(&str, &[u8])], symlink: Option<&str>) -> Vec<u8> {
        let mut builder = tar::Builder::new(flate2::write::GzEncoder::new(
            Vec::new(),
            flate2::Compression::default(),
        ));
        for (path, bytes) in files {
            let mut header = tar::Header::new_gnu();
            header.set_size(bytes.len() as u64);
            header.set_mode(0o644);
            if path.contains("..") || path.starts_with('/') {
                // tar's safe API refuses traversal and absolute paths, which
                // is the point; forge the raw header so extraction is tested
                // against a hostile file.
                let name = path.as_bytes();
                header.as_gnu_mut().unwrap().name[..name.len()].copy_from_slice(name);
            } else {
                header.set_path(path).unwrap();
            }
            header.set_cksum();
            builder.append(&header, *bytes).unwrap();
        }
        if let Some(target) = symlink {
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Symlink);
            header.set_size(0);
            header.set_path("link").unwrap();
            header.set_link_name(target).unwrap();
            header.set_cksum();
            builder.append(&header, &[][..]).unwrap();
        }
        builder.into_inner().unwrap().finish().unwrap()
    }

    #[test]
    fn a_nuget_signature_entry_is_noted_without_being_verified() {
        let unsigned = zip_bytes(&[("lib/net8.0/a.dll", b"text")]);
        assert!(
            !extract(ArchiveKind::Zip, &unsigned, Limits::default())
                .unwrap()
                .signature_file
        );

        let signed = zip_bytes(&[
            ("lib/net8.0/a.dll", b"text"),
            (".signature.p7s", b"\x00\x01signature"),
        ]);
        assert!(
            extract(ArchiveKind::Zip, &signed, Limits::default())
                .unwrap()
                .signature_file
        );
    }

    fn zip_bytes(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
        let options = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored);
        for (path, bytes) in files {
            writer.start_file(*path, options).unwrap();
            writer.write_all(bytes).unwrap();
        }
        writer.finish().unwrap().into_inner()
    }

    #[test]
    fn reads_tar_gz_files() {
        let bytes = tar_gz(&[("src/index.js", b"eval('1')\n")], None);
        let out = extract(ArchiveKind::TarGz, &bytes, Limits::default()).unwrap();
        assert_eq!(out.files.len(), 1);
        assert_eq!(out.files[0].path, "src/index.js");
        assert!(out.files[0].text.contains("eval"));
    }

    /// A gzip file may hold several members. A single-member decoder stops at
    /// the first one, so the payload in the second member was never scanned.
    #[test]
    fn multi_member_gzip_is_read_to_the_end() {
        let mut builder = tar::Builder::new(Vec::new());
        for (path, bytes) in [
            ("first.js", &b"const first = 1;\n"[..]),
            ("second.js", &b"eval(atob('payload'));\n"[..]),
        ] {
            let mut header = tar::Header::new_gnu();
            header.set_size(bytes.len() as u64);
            header.set_mode(0o644);
            header.set_path(path).unwrap();
            header.set_cksum();
            builder.append(&header, bytes).unwrap();
        }
        let tar = builder.into_inner().unwrap();
        let split = tar.len() / 2;
        let mut bytes = Vec::new();
        for chunk in [&tar[..split], &tar[split..]] {
            let mut encoder =
                flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
            encoder.write_all(chunk).unwrap();
            bytes.extend(encoder.finish().unwrap());
        }
        let out = extract(ArchiveKind::TarGz, &bytes, Limits::default()).unwrap();
        let paths: Vec<&str> = out.files.iter().map(|file| file.path.as_str()).collect();
        assert!(paths.contains(&"first.js"), "{paths:?}");
        assert!(
            paths.contains(&"second.js"),
            "the second gzip member must be read: {paths:?}"
        );
        assert!(
            out.files.iter().any(|file| file.text.contains("eval(atob")),
            "the payload in the second member must be scanned"
        );
    }

    #[test]
    fn reads_zip_files() {
        let bytes = zip_bytes(&[("pkg/index.js", b"const a = 1;\n")]);
        let out = extract(ArchiveKind::Zip, &bytes, Limits::default()).unwrap();
        assert_eq!(out.files.len(), 1);
        assert_eq!(out.files[0].path, "pkg/index.js");
    }

    #[test]
    fn traversal_and_symlinks_are_skipped() {
        let bytes = tar_gz(&[("../evil.sh", b"#!/bin/sh\n")], Some("/etc/passwd"));
        let out = extract(ArchiveKind::TarGz, &bytes, Limits::default()).unwrap();
        assert!(out.files.is_empty());
        assert!(out.skipped_unsafe >= 2, "{out:?}");
    }

    #[test]
    fn absolute_paths_and_hard_links_are_skipped() {
        let tar = tar_gz(&[("/etc/passwd", b"root\n")], None);
        let out = extract(ArchiveKind::TarGz, &tar, Limits::default()).unwrap();
        assert!(out.files.is_empty());
        assert!(out.skipped_unsafe >= 1, "{out:?}");

        let zip = zip_bytes(&[("/etc/passwd", b"root\n")]);
        let out = extract(ArchiveKind::Zip, &zip, Limits::default()).unwrap();
        assert!(out.files.is_empty());
        assert!(out.skipped_unsafe >= 1, "{out:?}");

        let mut builder = tar::Builder::new(flate2::write::GzEncoder::new(
            Vec::new(),
            flate2::Compression::default(),
        ));
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Link);
        header.set_size(0);
        header.set_mode(0o644);
        header.set_path("hard.js").unwrap();
        header.set_link_name("real.js").unwrap();
        header.set_cksum();
        builder.append(&header, &[][..]).unwrap();
        let bytes = builder.into_inner().unwrap().finish().unwrap();
        let out = extract(ArchiveKind::TarGz, &bytes, Limits::default()).unwrap();
        assert!(out.files.is_empty());
        assert_eq!(out.skipped_unsafe, 1);
    }

    #[test]
    fn duplicate_names_stay_in_archive_order_and_nested_archives_are_not_extracted() {
        let duplicates = tar_gz(&[("dup.js", b"one"), ("dup.js", b"two")], None);
        let out = extract(ArchiveKind::TarGz, &duplicates, Limits::default()).unwrap();
        let paths: Vec<&str> = out.files.iter().map(|file| file.path.as_str()).collect();
        let texts: Vec<&str> = out.files.iter().map(|file| file.text.as_str()).collect();
        assert_eq!(paths, vec!["dup.js", "dup.js"]);
        assert_eq!(texts, vec!["one", "two"]);

        let inner = tar_gz(&[("inner.js", b"eval(atob('payload'));\n")], None);
        let outer = tar_gz(&[("inner.tgz", &inner)], None);
        let out = extract(ArchiveKind::TarGz, &outer, Limits::default()).unwrap();
        assert!(out.files.iter().all(|file| file.path != "inner.js"));
        assert_eq!(out.skipped_binary, 1);
    }

    #[test]
    fn truncated_and_lying_archives_fail_without_panicking() {
        let tar = tar_gz(&[("a.js", b"hello world")], None);
        let _ = extract(ArchiveKind::TarGz, &tar[..tar.len() / 2], Limits::default());
        let zip = zip_bytes(&[("a.js", b"hello world")]);
        let _ = extract(ArchiveKind::Zip, &zip[..zip.len() / 2], Limits::default());

        let mut header = tar::Header::new_gnu();
        header.set_size(1024);
        header.set_mode(0o644);
        header.set_path("lie.js").unwrap();
        header.set_cksum();
        let mut raw = header.as_bytes().to_vec();
        raw.extend_from_slice(b"abc");
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(&raw).unwrap();
        let lying = encoder.finish().unwrap();
        let result = extract(ArchiveKind::TarGz, &lying, Limits::default());
        assert!(result.is_err() || result.unwrap().truncated);
    }

    #[test]
    fn malformed_zip64_headers_are_rejected_without_panicking() {
        let bytes = b"PK\x03\x04\x2d\x00\x00\x00\x00\x00\x00\x00\x00\x00\
\xff\xff\xff\xff\xff\xff\xff\xff\x01\x00\x02\x00x\x01\x00";
        assert!(extract(ArchiveKind::Zip, bytes, Limits::default()).is_err());
    }

    #[test]
    fn binary_files_are_counted_not_decoded() {
        let bytes = tar_gz(&[("bin/blob", &[0, 1, 2, 3])], None);
        let out = extract(ArchiveKind::TarGz, &bytes, Limits::default()).unwrap();
        assert!(out.files.is_empty());
        assert_eq!(out.skipped_binary, 1);
    }

    #[test]
    fn entry_and_size_caps_stop_the_reader() {
        let bytes = tar_gz(&[("a.js", b"aa"), ("b.js", b"bb"), ("c.js", b"cc")], None);
        let limits = Limits {
            max_entries: 2,
            ..Limits::default()
        };
        let out = extract(ArchiveKind::TarGz, &bytes, limits).unwrap();
        assert!(out.truncated);
        assert_eq!(out.entries, 2);

        let limits = Limits {
            max_file: 1,
            ..Limits::default()
        };
        let out = extract(ArchiveKind::TarGz, &bytes, limits).unwrap();
        assert!(out.truncated);
        assert!(out.files.is_empty());
    }

    #[test]
    fn a_scannable_file_with_invalid_bytes_is_still_scanned() {
        for body in [
            b"eval(atob(\"x\"))\n\xff".to_vec(),
            b"eval(atob(\"x\"))\n\x00".to_vec(),
        ] {
            let bytes = tar_gz(&[("lib/x.js", &body)], None);
            let out = extract(ArchiveKind::TarGz, &bytes, Limits::default()).unwrap();
            assert_eq!(out.files.len(), 1, "scannable file must be kept");
            let findings = crate::rules::scan(&out.files);
            assert!(
                findings.iter().any(|finding| finding.rule == "JS-OBF-001"),
                "{:?}",
                findings
            );
        }
    }

    #[test]
    fn an_oversize_scannable_file_records_why_it_was_skipped() {
        let big = vec![b'a'; 6 * 1024 * 1024];
        let bytes = tar_gz(&[("big.js", &big)], None);
        let out = extract(ArchiveKind::TarGz, &bytes, Limits::default()).unwrap();
        assert!(out.truncated);
        assert!(out.files.is_empty());
        assert!(
            out.oversize_files.iter().any(|path| path == "big.js"),
            "{:?}",
            out.oversize_files
        );
    }

    #[test]
    fn entries_past_the_cap_say_the_archive_was_not_read_to_the_end() {
        let mut builder = tar::Builder::new(flate2::write::GzEncoder::new(
            Vec::new(),
            flate2::Compression::default(),
        ));
        for index in 0..10_001 {
            let body = b"x";
            let mut header = tar::Header::new_gnu();
            header.set_size(body.len() as u64);
            header.set_mode(0o644);
            let name = if index == 10_000 {
                "payload.js".to_string()
            } else {
                format!("f{index}.txt")
            };
            header.set_path(&name).unwrap();
            header.set_cksum();
            builder.append(&header, body.as_slice()).unwrap();
        }
        let bytes = builder.into_inner().unwrap().finish().unwrap();
        let out = extract(ArchiveKind::TarGz, &bytes, Limits::default()).unwrap();
        assert!(out.entries_over_cap);
        assert!(out.truncated);
        assert!(
            out.files.iter().all(|file| file.path != "payload.js"),
            "the entry past the cap must not be scanned"
        );

        // The finding is what the user sees: a skipped scannable payload.
        let report = crate::inspect::build_report(
            crate::model::Ecosystem::Npm,
            &crate::model::PackageSpec {
                name: "pkg".to_string(),
                version: Some("1.0.0".to_string()),
            },
            crate::inspect::Prepared {
                url: "https://example.test/a.tgz".to_string(),
                kind: ArchiveKind::TarGz,
                integrity: crate::inspect::Integrity::Verified,
                extracted: out,
                bytes: 1,
                provenance: None,
                decompression_limit: None,
                publisher: None,
            },
            &[],
        );
        let finding = report
            .findings
            .iter()
            .find(|finding| finding.rule == "archive-partially-scanned")
            .expect("missing partial-scan finding");
        assert_eq!(finding.severity, crate::model::Severity::Warn);
    }

    #[test]
    fn a_zip_that_expands_past_the_cap_is_rejected() {
        let block = vec![0u8; 1024 * 1024];
        let files: Vec<(&str, &[u8])> = vec![
            ("a.bin", &block),
            ("b.bin", &block),
            ("c.bin", &block),
            ("d.bin", &block),
        ];
        let bytes = zip_bytes(&files);
        let limits = Limits {
            max_decompressed: 2 * 1024 * 1024,
            ..Limits::default()
        };
        let error = extract(ArchiveKind::Zip, &bytes, limits).unwrap_err();
        assert!(
            matches!(error, ArchiveError::DecompressedTooLarge(limit) if limit == 2 * 1024 * 1024),
            "{error:?}"
        );
    }

    #[test]
    fn a_gzip_that_expands_past_the_cap_is_stopped_quickly() {
        let zeros = vec![0u8; 1024 * 1024];
        let bytes = tar_gz(&[("zeros.bin", &zeros)], None);
        let limits = Limits {
            max_decompressed: 64 * 1024,
            ..Limits::default()
        };
        let error = extract(ArchiveKind::TarGz, &bytes, limits).unwrap_err();
        assert!(
            matches!(error, ArchiveError::DecompressedTooLarge(limit) if limit == 64 * 1024),
            "{error:?}"
        );
    }

    #[test]
    fn oversized_archive_is_refused_before_reading() {
        let limits = Limits {
            max_compressed: 2,
            ..Limits::default()
        };
        assert!(matches!(
            extract(ArchiveKind::TarGz, b"abc", limits),
            Err(ArchiveError::TooLarge(_))
        ));
    }

    /// A gem padded with 10,001 outer entries reached neither the data archive
    /// nor a disclosure, so `inspect gem` reported a clean scan of nothing.
    #[test]
    fn a_padded_gem_discloses_the_entries_it_never_read() {
        let limits = Limits::default();
        let mut builder = tar::Builder::new(Vec::new());
        for index in 0..=limits.max_entries {
            let path = format!("pad-{index}");
            let mut header = tar::Header::new_gnu();
            header.set_size(0);
            header.set_mode(0o644);
            header.set_path(&path).unwrap();
            header.set_cksum();
            builder.append(&header, &b""[..]).unwrap();
        }
        let bytes = builder.into_inner().unwrap();
        let out = extract(ArchiveKind::Gem, &bytes, limits).unwrap();
        assert!(out.entries_over_cap, "the entry cap must be disclosed");
        assert!(out.truncated, "a cap stop is a partial scan");
        assert!(out.data_archive_missing, "data.tar.gz was never reached");
    }

    #[test]
    fn decompressed_bytes_stays_within_limit_and_counts_skipped() {
        let big = vec![b'a'; 6 * 1024 * 1024];
        let bytes = tar_gz(
            &[("bin/blob", &[0, 1, 2]), ("big.js", big.as_slice())],
            None,
        );
        let limits = Limits::default();
        let out = extract(ArchiveKind::TarGz, &bytes, limits).unwrap();
        assert!(out.truncated);
        assert!(out.decompressed_bytes > 0);
        assert!(out.decompressed_bytes <= limits.max_decompressed);
        assert!(
            out.oversize_files.iter().any(|path| path == "big.js"),
            "{:?}",
            out.oversize_files
        );
    }

    #[test]
    fn gem_data_archives_share_one_decompression_budget() {
        let payload = vec![b'x'; 80 * 1024];
        let inner = tar_gz(&[("../evil.js", &payload)], None);
        let mut builder = tar::Builder::new(Vec::new());
        for _ in 0..2 {
            let mut header = tar::Header::new_gnu();
            header.set_size(inner.len() as u64);
            header.set_mode(0o644);
            header.set_path("data.tar.gz").unwrap();
            header.set_cksum();
            builder.append(&header, inner.as_slice()).unwrap();
        }
        let outer = builder.into_inner().unwrap();
        let limits = Limits {
            max_decompressed: 128 * 1024,
            ..Limits::default()
        };
        let started = std::time::Instant::now();
        let result = extract(ArchiveKind::Gem, &outer, limits);
        assert!(
            matches!(result, Err(ArchiveError::DecompressedTooLarge(limit)) if limit == 128 * 1024),
            "the second data archive must consume the shared budget: {result:?}"
        );
        assert!(started.elapsed() < std::time::Duration::from_secs(1));
    }

    #[test]
    fn a_gem_without_a_data_archive_is_disclosed() {
        let mut builder = tar::Builder::new(Vec::new());
        let mut header = tar::Header::new_gnu();
        header.set_size(4);
        header.set_mode(0o644);
        header.set_path("metadata.gz").unwrap();
        header.set_cksum();
        builder.append(&header, &b"meta"[..]).unwrap();
        let bytes = builder.into_inner().unwrap();
        let out = extract(ArchiveKind::Gem, &bytes, Limits::default()).unwrap();
        assert!(out.data_archive_missing);
        assert!(out.truncated);
    }

    #[test]
    fn gem_data_archive_is_read() {
        let inner = tar_gz(&[("lib/rack.rb", b"eval('x')\n")], None);
        let mut builder = tar::Builder::new(Vec::new());
        for (path, bytes) in [("metadata.gz", &b"meta"[..]), ("data.tar.gz", &inner[..])] {
            let mut header = tar::Header::new_gnu();
            header.set_size(bytes.len() as u64);
            header.set_mode(0o644);
            header.set_path(path).unwrap();
            header.set_cksum();
            builder.append(&header, bytes).unwrap();
        }
        let bytes = builder.into_inner().unwrap();
        let out = extract(ArchiveKind::Gem, &bytes, Limits::default()).unwrap();
        assert_eq!(out.files.len(), 1);
        assert_eq!(out.files[0].path, "lib/rack.rb");
    }

    /// The total budget can cut a file in half. The truncated remainder used to
    /// be stored as a fully scanned file, so code past the cut was never read
    /// and nothing said so.
    #[test]
    fn a_file_cut_by_the_total_budget_is_disclosed() {
        let bytes = zip_bytes(&[("a.js", b"12345"), ("b.js", b"67890eval(atob('payload'))")]);
        let limits = Limits {
            max_total: 10,
            ..Limits::default()
        };
        let out = extract(ArchiveKind::Zip, &bytes, limits).unwrap();
        assert!(out.total_over_cap, "the total budget cut a file");
        assert!(out.truncated, "a partial scan must be disclosed");
        assert!(
            out.oversize_files.contains(&"b.js".to_string()),
            "the cut file must be named: {:?}",
            out.oversize_files
        );
    }
}

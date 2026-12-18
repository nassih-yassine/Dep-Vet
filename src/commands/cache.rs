//! `dep-vet cache` — inspect or delete the on-disk HTTP cache.
//!
//! The cache is never required for correctness: a missing or broken database
//! just means every request goes to the network. These commands exist so a
//! user can see what is stored, how much space it takes, and remove it without
//! hunting for the platform-specific path.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use dep_vet::cache::{self, Cache};

use dep_vet::cli::CacheAction;

/// Resolved location of the cache database.
pub fn database_path() -> Option<PathBuf> {
    cache::cache_directory().map(|directory| directory.join("http-cache.db"))
}

fn disabled() -> bool {
    dep_vet::settings::get()
        .var_os("DEPVET_NO_CACHE")
        .is_some_and(|value| !value.is_empty())
}

pub fn run(action: CacheAction) -> Result<u8> {
    match action {
        CacheAction::Export { path } => return export(&path),
        CacheAction::Import { path, sha256 } => return import(&path, sha256.as_deref()),
        _ => {}
    }
    if disabled() {
        return crate::commands::output::emit(
            "cache is disabled by DEPVET_NO_CACHE; nothing is stored",
            0,
        );
    }
    let Some(path) = database_path() else {
        return crate::commands::output::emit(
            "no cache directory could be determined; caching is off",
            0,
        );
    };
    match action {
        CacheAction::Info => crate::commands::output::emit(&info(&path)?, 0),
        CacheAction::Clear => crate::commands::output::emit(&clear(&path)?, 0),
        CacheAction::Verify => {
            let (line, healthy) = verify(&path)?;
            crate::commands::output::emit(&line, if healthy { 0 } else { 3 })
        }
        CacheAction::Export { .. } | CacheAction::Import { .. } => unreachable!(),
    }
}

fn export(destination: &Path) -> Result<u8> {
    if disabled() {
        anyhow::bail!("cache is disabled by DEPVET_NO_CACHE; nothing to export");
    }
    let Some(path) = database_path() else {
        anyhow::bail!("no cache directory could be determined; caching is off");
    };
    refuse_storage_destination(&path, destination)?;
    let entries = match open_if_present(&path)? {
        Some(cache) => cache.entries().context("reading cache entries")?,
        None => Vec::new(),
    };
    let summary = cache::write_bundle(destination, &entries)
        .with_context(|| format!("writing {}", destination.display()))?;
    let text = format!(
        "exported {} {} ({}) to {} (sha256: {})",
        summary.entries,
        if summary.entries == 1 {
            "entry"
        } else {
            "entries"
        },
        human_bytes(summary.bytes),
        destination.display(),
        summary.sha256
    );
    crate::commands::output::emit(&text, 0)
}

fn import(source: &Path, expected_sha256: Option<&str>) -> Result<u8> {
    if disabled() {
        anyhow::bail!("cache is disabled by DEPVET_NO_CACHE; nothing to import");
    }
    let Some(path) = database_path() else {
        anyhow::bail!("no cache directory could be determined; caching is off");
    };
    let entries = cache::read_bundle_verified(source, expected_sha256)
        .with_context(|| format!("reading {}", source.display()))?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating {}", parent.display()))?;
    }
    let cache = Cache::open(&path, cache::DEFAULT_TTL_SECONDS)
        .with_context(|| format!("opening {}", path.display()))?;
    let summary = cache
        .merge_entries(&entries, cache::now_seconds())
        .context("merging cache entries")?;
    let checksum = if expected_sha256.is_some() {
        "checksum verified"
    } else {
        "checksum not verified; pass --sha256 to check transfer integrity"
    };
    let text = format!(
        "imported {} entries ({} newer or equal skipped, {} expired) into {}\nnote: imported entries are producer-trusted offline evidence only; online checks never use them. {checksum}.",
        summary.imported,
        summary.skipped,
        summary.expired,
        path.display()
    );
    crate::commands::output::emit(&text, 0)
}

/// Human summary for one database path. Missing file is a normal state.
pub fn info(path: &Path) -> Result<String> {
    let mut out = format!("path     {}\n", path.display());
    let size = database_size(path);
    out.push_str(&format!("size     {}\n", human_bytes(size)));
    let Some(cache) = open_if_present(path)? else {
        out.push_str("entries  0 (no database yet)\n");
        return Ok(out);
    };
    let stats = cache.stats().context("reading cache statistics")?;
    out.push_str(&format!("entries  {}\n", stats.entries));
    if let (Some(oldest), Some(newest)) = (stats.oldest, stats.newest) {
        out.push_str(&format!(
            "oldest   {} ago\nnewest   {} ago\n",
            human_age(cache::now_seconds() - oldest),
            human_age(cache::now_seconds() - newest)
        ));
    }
    out.push_str(&format!("ttl      {} s\n", cache.ttl_seconds()));
    Ok(out)
}

/// Delete the database and its WAL sidecars. Absent files are not an error.
pub fn clear(path: &Path) -> Result<String> {
    let mut removed = Vec::new();
    for suffix in ["", "-wal", "-shm"] {
        let candidate = with_suffix(path, suffix);
        match std::fs::remove_file(&candidate) {
            Ok(()) => removed.push(candidate),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(error).with_context(|| format!("removing {}", candidate.display()));
            }
        }
    }
    if removed.is_empty() {
        Ok(format!("nothing to clear at {}", path.display()))
    } else {
        Ok(format!(
            "cleared {} ({} file{})",
            path.display(),
            removed.len(),
            if removed.len() == 1 { "" } else { "s" }
        ))
    }
}

/// Cache storage includes SQLite's WAL and shared-memory sidecars; writing a
/// bundle over any of them would break another live connection. A hard link to
/// the database is safe because `write_bundle` replaces the destination path
/// through a temporary file instead of truncating its inode.
fn refuse_storage_destination(database: &Path, destination: &Path) -> Result<()> {
    let destination = normalized_path(destination);
    for suffix in ["", "-wal", "-shm"] {
        let storage = with_suffix(database, suffix);
        if destination == normalized_path(&storage) {
            anyhow::bail!(
                "refusing to write the cache bundle over cache storage {}",
                storage.display()
            );
        }
    }
    Ok(())
}

fn normalized_path(path: &Path) -> PathBuf {
    let resolved = path.canonicalize().unwrap_or_else(|_| {
        let parent = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        match parent.canonicalize() {
            Ok(parent) => parent.join(path.file_name().unwrap_or_default()),
            Err(_) => std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf()),
        }
    });
    #[cfg(windows)]
    {
        resolved
            .to_string_lossy()
            .strip_prefix(r"\\?\")
            .map(PathBuf::from)
            .unwrap_or(resolved)
    }
    #[cfg(not(windows))]
    {
        resolved
    }
}

/// Run SQLite's integrity check. `false` means the database is unusable and
/// should be cleared; the caller maps that to the tool-error exit code.
pub fn verify(path: &Path) -> Result<(String, bool)> {
    let Some(cache) = open_if_present(path)? else {
        return Ok((
            format!("{} is healthy (no database yet)", path.display()),
            true,
        ));
    };
    let result = cache.integrity_check().context("running integrity check")?;
    let healthy = result.trim().eq_ignore_ascii_case("ok");
    Ok((
        format!(
            "{}: {}\n",
            path.display(),
            if healthy {
                "integrity ok".to_string()
            } else {
                format!("integrity check failed: {result}")
            }
        ),
        healthy,
    ))
}

fn open_if_present(path: &Path) -> Result<Option<Cache>> {
    // A zero-byte file is what a failed write leaves behind; opening it would
    // create a schema and call it healthy.
    if !path.is_file() || std::fs::metadata(path).is_ok_and(|meta| meta.len() == 0) {
        return Ok(None);
    }
    Cache::open(path, cache::DEFAULT_TTL_SECONDS)
        .map(Some)
        .with_context(|| format!("opening {}", path.display()))
}

/// Append a suffix without going through `display()`, which is lossy and
/// would address a different file when the cache path is not valid UTF-8.
fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut value = path.as_os_str().to_os_string();
    value.push(suffix);
    PathBuf::from(value)
}

fn database_size(path: &Path) -> u64 {
    ["", "-wal", "-shm"]
        .iter()
        .filter_map(|suffix| std::fs::metadata(with_suffix(path, suffix)).ok())
        .map(|metadata| metadata.len())
        .sum()
}

fn human_bytes(bytes: u64) -> String {
    const UNITS: [&str; 4] = ["B", "KiB", "MiB", "GiB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit + 1 < UNITS.len() {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

fn human_age(seconds: i64) -> String {
    let seconds = seconds.max(0);
    match seconds {
        0..=59 => format!("{seconds}s"),
        60..=3599 => format!("{}m", seconds / 60),
        3600..=86_399 => format!("{}h", seconds / 3600),
        _ => format!("{}d", seconds / 86_400),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let directory =
            std::env::temp_dir().join(format!("depvet-cache-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).unwrap();
        directory
    }

    #[test]
    fn info_reports_an_absent_database_without_error() {
        let directory = scratch("absent");
        let path = directory.join("http-cache.db");
        let text = info(&path).unwrap();
        assert!(text.contains("no database yet"), "{text}");
        std::fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn info_counts_entries_and_clear_removes_them() {
        let directory = scratch("roundtrip");
        let path = directory.join("http-cache.db");
        let cache = Cache::open(&path, cache::DEFAULT_TTL_SECONDS).unwrap();
        cache.put("alpha", "{}", cache::now_seconds()).unwrap();
        cache.put("beta", "{}", cache::now_seconds()).unwrap();
        let text = info(&path).unwrap();
        assert!(text.contains("entries  2"), "{text}");

        // SQLite holds the file open until the connection drops; Windows
        // refuses to delete a file with a live handle.
        drop(cache);
        let cleared = clear(&path).unwrap();
        assert!(cleared.contains("cleared"), "{cleared}");
        assert!(!path.exists());
        std::fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn verify_reports_a_healthy_database() {
        let directory = scratch("verify");
        let path = directory.join("http-cache.db");
        {
            let cache = Cache::open(&path, cache::DEFAULT_TTL_SECONDS).unwrap();
            cache.put("alpha", "{}", cache::now_seconds()).unwrap();
        }
        let (line, healthy) = verify(&path).unwrap();
        assert!(healthy, "{line}");
        assert!(line.contains("integrity ok"), "{line}");
        std::fs::remove_dir_all(&directory).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_non_utf8_path_keeps_its_bytes_when_a_suffix_is_added() {
        use std::os::unix::ffi::OsStringExt;
        let path = PathBuf::from(std::ffi::OsString::from_vec(vec![b'/', b'c', 0xff]));
        let sidecar = with_suffix(&path, "-wal");
        assert_eq!(sidecar.as_os_str().as_encoded_bytes().last(), Some(&b'l'));
        assert_eq!(
            sidecar.as_os_str().as_encoded_bytes()[..2],
            path.as_os_str().as_encoded_bytes()[..2]
        );
    }

    #[test]
    fn human_units_are_stable() {
        assert_eq!(human_bytes(0), "0 B");
        assert_eq!(human_bytes(1023), "1023 B");
        assert_eq!(human_bytes(1024), "1.0 KiB");
        assert_eq!(human_bytes(115 * 1024 * 1024), "115.0 MiB");
        assert_eq!(human_age(0), "0s");
        assert_eq!(human_age(90), "1m");
        assert_eq!(human_age(7300), "2h");
        assert_eq!(human_age(200_000), "2d");
    }
}

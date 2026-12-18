//! On-disk HTTP cache. Fresh entries skip the network; stale entries are the
//! fallback when the network fails, so a warmed cache works offline.

use std::io::{Cursor, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use flate2::Compression;
use flate2::read::MultiGzDecoder;
use flate2::write::GzEncoder;
use rusqlite::{Connection, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

pub const DEFAULT_TTL_SECONDS: i64 = 24 * 60 * 60;
/// Entries older than this are deleted on open; the data is refetchable.
pub const RETENTION_SECONDS: i64 = 30 * 24 * 60 * 60;
/// Bump when the `http_cache` table shape changes; old caches are dropped, not
/// misread. Imported bundles live in a separate table so old binaries sharing
/// the database never read imported rows as origin responses.
const SCHEMA_VERSION: i64 = 1;

/// Portable cache bundle for moving a warmed cache to an air-gapped or
/// rate-limited machine. The format is versioned and gzip-bounded on both
/// export and import.
pub const BUNDLE_FORMAT: &str = "dep-vet-cache-bundle";
pub const BUNDLE_VERSION: u32 = 1;
pub const MAX_BUNDLE_COMPRESSED_BYTES: u64 = 512 * 1024 * 1024;
pub const MAX_BUNDLE_DECOMPRESSED_BYTES: u64 = 512 * 1024 * 1024;
pub const MAX_BUNDLE_ENTRIES: usize = 100_000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheEntry {
    pub key: String,
    pub body: String,
    pub fetched_at: i64,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Bundle {
    format: String,
    version: u32,
    exported_at: i64,
    entries: Vec<CacheEntry>,
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportSummary {
    pub entries: usize,
    pub bytes: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ImportSummary {
    pub imported: usize,
    /// Entries already present with an equal or newer `fetched_at`.
    pub skipped: usize,
    /// Entries past the retention window, which would be pruned on open.
    pub expired: usize,
}

#[derive(Debug, thiserror::Error)]
pub enum BundleError {
    /// The OS cause is kept as `source()` so anyhow's `{:#}` chain renders it
    /// once. Standalone `Display` names only the bundle read step; callers
    /// formatting this error directly should use a chained formatter.
    #[error("could not read cache bundle")]
    Io(#[from] std::io::Error),
    #[error("cache bundle is compressed to more than {0} bytes")]
    TooLargeCompressed(u64),
    #[error("cache bundle SHA-256 mismatch: expected {expected}, got {actual}")]
    ChecksumMismatch { expected: String, actual: String },
    #[error("cache bundle expands to more than {0} bytes")]
    TooLargeDecompressed(u64),
    #[error("cache bundle is not valid gzip: {0}")]
    NotGzip(String),
    #[error("cache bundle is not valid JSON: {0}")]
    InvalidJson(String),
    #[error("not a dep-vet cache bundle: format is '{0}'")]
    WrongFormat(String),
    #[error("cache bundle version {version} is not supported (expected {BUNDLE_VERSION})")]
    UnsupportedVersion { version: u32 },
    #[error("cache bundle has {0} entries; the limit is {MAX_BUNDLE_ENTRIES}")]
    TooManyEntries(usize),
    #[error("cache bundle entry {0} has an empty key")]
    EmptyKey(usize),
    #[error("cache database error: {0}")]
    Database(#[from] rusqlite::Error),
}

pub struct Cache {
    connection: Connection,
    ttl_seconds: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stats {
    pub entries: i64,
    /// Unix seconds; `None` when the cache is empty.
    pub oldest: Option<i64>,
    pub newest: Option<i64>,
}

impl Cache {
    /// `None` when caching is disabled or the cache directory is unusable.
    /// A broken cache must never break the check.
    pub fn open_default() -> Option<Self> {
        if crate::settings::get()
            .var_os("DEPVET_NO_CACHE")
            .is_some_and(|value| !value.is_empty())
        {
            return None;
        }
        let directory = cache_directory()?;
        std::fs::create_dir_all(&directory).ok()?;
        Self::open(directory.join("http-cache.db"), ttl_from_env()).ok()
    }

    pub fn open(path: impl AsRef<Path>, ttl_seconds: i64) -> rusqlite::Result<Self> {
        let mut connection = Connection::open(path)?;
        // WAL lets a second dep-vet process (an agent hook, a watch loop) read
        // while another writes, and the timeout waits instead of failing with
        // "database is locked". Both are best effort: a filesystem that cannot
        // do WAL still gets a working cache.
        let _ = connection.query_row("PRAGMA journal_mode = WAL", [], |row| {
            row.get::<_, String>(0)
        });
        connection.busy_timeout(std::time::Duration::from_secs(5))?;

        // Serialize version checks, migrations, table creation and pruning so
        // two first opens cannot both observe the old version and one delayed
        // initializer cannot drop evidence imported by the other.
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let version: i64 = transaction.query_row("PRAGMA user_version", [], |row| row.get(0))?;
        if version != SCHEMA_VERSION {
            transaction.execute("DROP TABLE IF EXISTS http_cache", ())?;
            transaction.execute("DROP TABLE IF EXISTS imported_cache", ())?;
            transaction.execute(&format!("PRAGMA user_version = {SCHEMA_VERSION}"), ())?;
        }
        transaction.execute(
            "CREATE TABLE IF NOT EXISTS http_cache (
                key        TEXT PRIMARY KEY,
                body       TEXT NOT NULL,
                fetched_at INTEGER NOT NULL
            )",
            (),
        )?;
        transaction.execute(
            "CREATE INDEX IF NOT EXISTS http_cache_fetched_at ON http_cache(fetched_at)",
            (),
        )?;
        // Kept out of http_cache so an older binary connected to the same file
        // never serves imported bundle rows as online evidence.
        transaction.execute(
            "CREATE TABLE IF NOT EXISTS imported_cache (
                key        TEXT PRIMARY KEY,
                body       TEXT NOT NULL,
                fetched_at INTEGER NOT NULL
            )",
            (),
        )?;
        transaction.execute(
            "CREATE INDEX IF NOT EXISTS imported_cache_fetched_at ON imported_cache(fetched_at)",
            (),
        )?;
        let cutoff = now_seconds() - RETENTION_SECONDS;
        transaction.execute("DELETE FROM http_cache WHERE fetched_at < ?1", (cutoff,))?;
        transaction.execute(
            "DELETE FROM imported_cache WHERE fetched_at < ?1",
            (cutoff,),
        )?;
        transaction.commit()?;

        Ok(Self {
            connection,
            ttl_seconds,
        })
    }

    /// Entry that is still inside the TTL.
    pub fn fresh(&self, key: &str, now: i64) -> rusqlite::Result<Option<String>> {
        self.fresh_with(key, now, self.ttl_seconds)
    }

    /// Freshness under a caller-chosen TTL. Advisories must not be a day old,
    /// while packuments can be.
    pub fn fresh_with(
        &self,
        key: &str,
        now: i64,
        ttl_seconds: i64,
    ) -> rusqlite::Result<Option<String>> {
        let entry: Option<(String, i64)> = self
            .connection
            .query_row(
                "SELECT body, fetched_at FROM http_cache WHERE key = ?1",
                (key,),
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        Ok(entry
            // A timestamp in the future means the clock moved backwards; do
            // not treat that entry as fresh forever.
            .filter(|(_, fetched_at)| *fetched_at <= now && now - *fetched_at < ttl_seconds)
            .map(|(body, _)| body))
    }

    /// Fresh entry including imported rows (newest copy wins). Only strict
    /// offline mode may use imported evidence; online mode must not mistake a
    /// bundle for a fresh network answer.
    pub fn fresh_any_with(
        &self,
        key: &str,
        now: i64,
        ttl_seconds: i64,
    ) -> rusqlite::Result<Option<String>> {
        let entry: Option<(String, i64)> = self
            .connection
            .query_row(
                "SELECT body, fetched_at FROM (
                    SELECT body, fetched_at FROM http_cache WHERE key = ?1
                    UNION ALL
                    SELECT body, fetched_at FROM imported_cache WHERE key = ?1
                 ) ORDER BY fetched_at DESC LIMIT 1",
                (key,),
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        Ok(entry
            .filter(|(_, fetched_at)| *fetched_at <= now && now - *fetched_at < ttl_seconds)
            .map(|(body, _)| body))
    }

    /// Entry regardless of age, for network-failure fallback.
    pub fn stale(&self, key: &str) -> rusqlite::Result<Option<String>> {
        Ok(self
            .stale_with_age(key, now_seconds())?
            .map(|(body, _)| body))
    }

    /// A stale entry with how long ago it was fetched, so a caller can refuse
    /// advice that is too old or say exactly how old it is. Imported rows are
    /// in a separate table, so online fallback never trusts a bundle.
    pub fn stale_with_age(&self, key: &str, now: i64) -> rusqlite::Result<Option<(String, i64)>> {
        self.connection
            .query_row(
                "SELECT body, fetched_at FROM http_cache WHERE key = ?1",
                (key,),
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?)),
            )
            .optional()
            .map(|entry| entry.map(|(body, fetched_at)| (body, now.saturating_sub(fetched_at))))
    }

    /// Stale entry including imported rows (newest copy wins), for strict
    /// offline mode only.
    pub fn stale_with_age_any(
        &self,
        key: &str,
        now: i64,
    ) -> rusqlite::Result<Option<(String, i64)>> {
        self.connection
            .query_row(
                "SELECT body, fetched_at FROM (
                    SELECT body, fetched_at FROM http_cache WHERE key = ?1
                    UNION ALL
                    SELECT body, fetched_at FROM imported_cache WHERE key = ?1
                 ) ORDER BY fetched_at DESC LIMIT 1",
                (key,),
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?)),
            )
            .optional()
            .map(|entry| entry.map(|(body, fetched_at)| (body, now.saturating_sub(fetched_at))))
    }

    pub fn ttl_seconds(&self) -> i64 {
        self.ttl_seconds
    }

    /// Row count and the oldest/newest fetch timestamps, for `cache info`.
    pub fn stats(&self) -> rusqlite::Result<Stats> {
        self.connection.query_row(
            "SELECT COUNT(*), MIN(fetched_at), MAX(fetched_at) FROM (
                SELECT fetched_at FROM http_cache
                UNION ALL
                SELECT fetched_at FROM imported_cache
            )",
            [],
            |row| {
                Ok(Stats {
                    entries: row.get(0)?,
                    oldest: row.get::<_, Option<i64>>(1)?,
                    newest: row.get::<_, Option<i64>>(2)?,
                })
            },
        )
    }

    /// SQLite's own consistency check. Returns `ok` for a healthy database.
    pub fn integrity_check(&self) -> rusqlite::Result<String> {
        self.connection
            .query_row("PRAGMA integrity_check", [], |row| row.get(0))
    }

    pub fn put(&self, key: &str, body: &str, now: i64) -> rusqlite::Result<()> {
        self.connection.execute(
            "INSERT INTO http_cache (key, body, fetched_at) VALUES (?1, ?2, ?3)
             ON CONFLICT(key) DO UPDATE SET body = excluded.body, fetched_at = excluded.fetched_at",
            (key, body, now),
        )?;
        Ok(())
    }

    /// Every stored entry in key order, newest copy per key, for `cache export`.
    pub fn entries(&self) -> rusqlite::Result<Vec<CacheEntry>> {
        let mut by_key: std::collections::BTreeMap<String, CacheEntry> =
            std::collections::BTreeMap::new();
        for table in ["http_cache", "imported_cache"] {
            let mut statement = self.connection.prepare(&format!(
                "SELECT key, body, fetched_at FROM {table} ORDER BY key"
            ))?;
            let rows = statement.query_map([], |row| {
                Ok(CacheEntry {
                    key: row.get(0)?,
                    body: row.get(1)?,
                    fetched_at: row.get(2)?,
                })
            })?;
            for entry in rows {
                let entry = entry?;
                let replace = by_key
                    .get(&entry.key)
                    .is_none_or(|existing| entry.fetched_at >= existing.fetched_at);
                if replace {
                    by_key.insert(entry.key.clone(), entry);
                }
            }
        }
        Ok(by_key.into_values().collect())
    }

    /// Merge imported entries into `imported_cache`, keeping whichever copy was
    /// fetched more recently across both origin and imported rows. Expired
    /// entries are skipped instead of becoming fresh on the next open, and
    /// future timestamps are clamped to `now`.
    pub fn merge_entries(
        &self,
        entries: &[CacheEntry],
        now: i64,
    ) -> rusqlite::Result<ImportSummary> {
        let mut summary = ImportSummary::default();
        let cutoff = now.saturating_sub(RETENTION_SECONDS);
        for entry in entries {
            if entry.fetched_at < cutoff {
                summary.expired += 1;
                continue;
            }
            let fetched_at = entry.fetched_at.min(now);
            // Compare and write in one statement so two concurrent importers
            // cannot both pass the timestamp check and let the older bundle
            // overwrite the newer row. SQLite serializes writers; the second
            // statement observes the committed timestamp.
            let changed = self.connection.execute(
                "INSERT INTO imported_cache (key, body, fetched_at)
                 SELECT ?1, ?2, ?3
                 WHERE NOT EXISTS (
                     SELECT 1 FROM http_cache WHERE key = ?1 AND fetched_at >= ?3
                 )
                 AND NOT EXISTS (
                     SELECT 1 FROM imported_cache WHERE key = ?1 AND fetched_at >= ?3
                 )
                 ON CONFLICT(key) DO UPDATE SET
                     body = excluded.body,
                     fetched_at = excluded.fetched_at
                 WHERE excluded.fetched_at > imported_cache.fetched_at",
                (&entry.key, &entry.body, fetched_at),
            )?;
            if changed > 0 {
                summary.imported += 1;
            } else {
                summary.skipped += 1;
            }
        }
        Ok(summary)
    }
}

/// Write a gzip-compressed, versioned cache bundle containing `entries`.
pub fn write_bundle(path: &Path, entries: &[CacheEntry]) -> Result<ExportSummary, BundleError> {
    if entries.len() > MAX_BUNDLE_ENTRIES {
        return Err(BundleError::TooManyEntries(entries.len()));
    }
    for (index, entry) in entries.iter().enumerate() {
        if entry.key.is_empty() {
            return Err(BundleError::EmptyKey(index));
        }
    }
    let bundle = Bundle {
        format: BUNDLE_FORMAT.to_string(),
        version: BUNDLE_VERSION,
        exported_at: now_seconds(),
        entries: entries.to_vec(),
    };
    let json =
        serde_json::to_vec(&bundle).map_err(|error| BundleError::InvalidJson(error.to_string()))?;
    if json.len() as u64 > MAX_BUNDLE_DECOMPRESSED_BYTES {
        return Err(BundleError::TooLargeDecompressed(
            MAX_BUNDLE_DECOMPRESSED_BYTES,
        ));
    }
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(&json)?;
    let compressed = encoder.finish()?;
    if compressed.len() as u64 > MAX_BUNDLE_COMPRESSED_BYTES {
        return Err(BundleError::TooLargeCompressed(MAX_BUNDLE_COMPRESSED_BYTES));
    }
    let sha256 = sha256_hex(&compressed);
    write_atomic(path, &compressed)?;
    Ok(ExportSummary {
        entries: entries.len(),
        bytes: compressed.len() as u64,
        sha256,
    })
}

/// Replace the destination through a temporary file in the same directory so a
/// hard link to the live SQLite database is never truncated in place.
fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "bundle".to_string());
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    let temporary = parent.join(format!(".{file_name}.tmp-{}-{nonce}", std::process::id()));
    let result = (|| -> std::io::Result<()> {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        let mut file = options.open(&temporary)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        // std::fs::rename replaces an existing regular file on Windows too;
        // replacing the directory entry preserves a hard-linked database inode.
        std::fs::rename(&temporary, path)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    result
}

/// Read at most `limit` bytes from a compressed bundle stream. The metadata
/// check in `read_bundle` is only an early rejection; this bounds the actual
/// read even if the file grows between stat and read.
fn read_compressed<R: Read>(reader: R, limit: u64) -> Result<Vec<u8>, BundleError> {
    let mut compressed = Vec::new();
    reader
        .take(limit.saturating_add(1))
        .read_to_end(&mut compressed)?;
    if compressed.len() as u64 > limit {
        return Err(BundleError::TooLargeCompressed(limit));
    }
    Ok(compressed)
}

/// Decode a gzip-compressed bundle with caller-provided bounds. The file
/// reader and fuzz harness share this path so the bounds are enforced once.
#[cfg_attr(not(feature = "fuzz-api"), allow(dead_code))]
pub(crate) fn decode_bundle_bytes(
    compressed: &[u8],
    max_compressed: u64,
    max_decompressed: u64,
) -> Result<Vec<CacheEntry>, BundleError> {
    if compressed.len() as u64 > max_compressed {
        return Err(BundleError::TooLargeCompressed(max_compressed));
    }
    decode_compressed(compressed, max_decompressed, None)
}

fn read_decompressed<R: Read>(reader: R, limit: u64) -> Result<Vec<u8>, BundleError> {
    let decoder = MultiGzDecoder::new(reader);
    let mut json = Vec::new();
    decoder
        .take(limit.saturating_add(1))
        .read_to_end(&mut json)
        .map_err(|error| BundleError::NotGzip(error.to_string()))?;
    if json.len() as u64 > limit {
        return Err(BundleError::TooLargeDecompressed(limit));
    }
    Ok(json)
}

fn decode_compressed(
    compressed: &[u8],
    max_decompressed: u64,
    expected_sha256: Option<&str>,
) -> Result<Vec<CacheEntry>, BundleError> {
    if let Some(expected) = expected_sha256 {
        let actual = sha256_hex(compressed);
        let expected = expected.to_ascii_lowercase();
        if expected != actual {
            return Err(BundleError::ChecksumMismatch { expected, actual });
        }
    }
    let json = read_decompressed(Cursor::new(compressed), max_decompressed)?;
    let bundle: Bundle = serde_json::from_slice(&json)
        .map_err(|error| BundleError::InvalidJson(error.to_string()))?;
    if bundle.format != BUNDLE_FORMAT {
        return Err(BundleError::WrongFormat(bundle.format));
    }
    if bundle.version != BUNDLE_VERSION {
        return Err(BundleError::UnsupportedVersion {
            version: bundle.version,
        });
    }
    if bundle.entries.len() > MAX_BUNDLE_ENTRIES {
        return Err(BundleError::TooManyEntries(bundle.entries.len()));
    }
    for (index, entry) in bundle.entries.iter().enumerate() {
        if entry.key.is_empty() {
            return Err(BundleError::EmptyKey(index));
        }
    }
    Ok(bundle.entries)
}

/// Read and validate a cache bundle without touching the local cache.
pub fn read_bundle(path: &Path) -> Result<Vec<CacheEntry>, BundleError> {
    read_bundle_verified(path, None)
}

/// Read a bundle and optionally verify the SHA-256 digest of its compressed
/// bytes before decompressing. The checksum proves transfer integrity only;
/// imported entries remain producer-trusted offline evidence.
pub fn read_bundle_verified(
    path: &Path,
    expected_sha256: Option<&str>,
) -> Result<Vec<CacheEntry>, BundleError> {
    let file = std::fs::File::open(path)?;
    let metadata = file.metadata()?;
    if metadata.len() > MAX_BUNDLE_COMPRESSED_BYTES {
        return Err(BundleError::TooLargeCompressed(MAX_BUNDLE_COMPRESSED_BYTES));
    }
    let compressed = read_compressed(file, MAX_BUNDLE_COMPRESSED_BYTES)?;
    decode_compressed(&compressed, MAX_BUNDLE_DECOMPRESSED_BYTES, expected_sha256)
}

pub fn cache_directory() -> Option<PathBuf> {
    cache_directory_from(|name| crate::settings::get().var_os(name), cfg!(windows))
}

/// Platform rules as one pure function, so the Windows branch is testable on
/// every OS. `windows` is injected instead of read from `cfg!`.
fn cache_directory_from(
    get: impl Fn(&str) -> Option<std::ffi::OsString>,
    windows: bool,
) -> Option<PathBuf> {
    let directory = if let Some(directory) = get("DEPVET_CACHE_DIR") {
        PathBuf::from(directory)
    } else if let Some(xdg) = get("XDG_CACHE_HOME") {
        PathBuf::from(xdg).join("dep-vet")
    } else if windows && let Some(local) = get("LOCALAPPDATA") {
        PathBuf::from(local).join("dep-vet")
    } else {
        get("HOME")
            .or_else(|| if windows { get("USERPROFILE") } else { None })
            .map(|home| PathBuf::from(home).join(".cache").join("dep-vet"))?
    };
    // A relative or empty value would put the database (and `cache clear`) in
    // whatever directory the command happens to run from.
    if directory.as_os_str().is_empty() || !is_absolute(&directory, windows) {
        return None;
    }
    Some(directory)
}

fn is_absolute(path: &Path, windows: bool) -> bool {
    if path.is_absolute() {
        return true;
    }
    let text = path.as_os_str().to_string_lossy();
    // A root-relative path is absolute on the platform it names. Tests also
    // simulate Windows on Unix, so both spellings are accepted here.
    if text.starts_with('/') || text.starts_with("\\\\") {
        return true;
    }
    if !windows {
        return false;
    }
    let bytes = text.as_bytes();
    bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'/' || bytes[2] == b'\\')
}

fn ttl_from_env() -> i64 {
    crate::settings::get()
        .var("DEPVET_CACHE_TTL_SECONDS")
        .and_then(|value| value.parse().ok())
        .filter(|seconds| *seconds >= 0)
        .unwrap_or(DEFAULT_TTL_SECONDS)
}

pub fn now_seconds() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cache() -> (tempfile::TempDir, Cache) {
        let directory = tempfile::tempdir().unwrap();
        let cache = Cache::open(directory.path().join("cache.db"), 60).unwrap();
        (directory, cache)
    }

    #[test]
    fn windows_uses_localappdata_and_ignores_it_elsewhere() {
        use std::ffi::OsString;
        let only_local = |name: &str| match name {
            "LOCALAPPDATA" => Some(OsString::from("C:/Users/me/AppData/Local")),
            _ => None,
        };
        assert_eq!(
            cache_directory_from(only_local, true),
            Some(PathBuf::from("C:/Users/me/AppData/Local").join("dep-vet"))
        );
        assert_eq!(
            cache_directory_from(only_local, false),
            None,
            "LOCALAPPDATA is a Windows variable"
        );
    }

    #[test]
    fn explicit_and_xdg_directories_win_platform_defaults() {
        use std::ffi::OsString;
        let env = |name: &str| match name {
            "DEPVET_CACHE_DIR" => Some(OsString::from("/tmp/explicit")),
            "XDG_CACHE_HOME" => Some(OsString::from("/tmp/xdg")),
            "LOCALAPPDATA" => Some(OsString::from("C:/local")),
            "HOME" => Some(OsString::from("/home/me")),
            _ => None,
        };
        assert_eq!(
            cache_directory_from(env, true),
            Some(PathBuf::from("/tmp/explicit"))
        );
        let xdg_only = |name: &str| match name {
            "XDG_CACHE_HOME" => Some(OsString::from("/tmp/xdg")),
            _ => None,
        };
        assert_eq!(
            cache_directory_from(xdg_only, true),
            Some(PathBuf::from("/tmp/xdg").join("dep-vet"))
        );
    }

    #[test]
    fn an_empty_or_relative_cache_directory_is_refused() {
        use std::ffi::OsString;
        let empty = |name: &str| match name {
            "DEPVET_CACHE_DIR" => Some(OsString::new()),
            _ => None,
        };
        assert_eq!(cache_directory_from(empty, false), None);
        let relative = |name: &str| match name {
            "DEPVET_CACHE_DIR" => Some(OsString::from("relative/dir")),
            _ => None,
        };
        assert_eq!(cache_directory_from(relative, false), None);
        let xdg_relative = |name: &str| match name {
            "XDG_CACHE_HOME" => Some(OsString::from(".cache")),
            _ => None,
        };
        assert_eq!(cache_directory_from(xdg_relative, false), None);
    }

    #[test]
    fn missing_key_is_none() {
        let (_directory, cache) = cache();
        assert_eq!(cache.fresh("nope", 1000).unwrap(), None);
        assert_eq!(cache.stale("nope").unwrap(), None);
    }

    #[test]
    fn a_caller_can_shorten_the_ttl() {
        let directory = tempfile::tempdir().unwrap();
        let cache = Cache::open(directory.path().join("cache.db"), 86_400).unwrap();
        cache.put("k", "body", now_seconds() - 600).unwrap();
        assert!(cache.fresh("k", now_seconds()).unwrap().is_some());
        assert!(cache.fresh_with("k", now_seconds(), 300).unwrap().is_none());
    }

    #[test]
    fn fresh_entry_is_returned_within_ttl() {
        let (_directory, cache) = cache();
        cache.put("k", "body", 1000).unwrap();
        assert_eq!(cache.fresh("k", 1059).unwrap().as_deref(), Some("body"));
    }

    #[test]
    fn entry_expires_at_ttl_boundary() {
        let (_directory, cache) = cache();
        cache.put("k", "body", 1000).unwrap();
        assert_eq!(cache.fresh("k", 1060).unwrap(), None);
        assert_eq!(cache.stale("k").unwrap().as_deref(), Some("body"));
    }

    #[test]
    fn put_overwrites_the_same_key() {
        let (_directory, cache) = cache();
        cache.put("k", "old", 1000).unwrap();
        cache.put("k", "new", 2000).unwrap();
        assert_eq!(cache.fresh("k", 2000).unwrap().as_deref(), Some("new"));
    }

    #[test]
    fn keys_are_independent() {
        let (_directory, cache) = cache();
        cache.put("a", "one", 1000).unwrap();
        cache.put("b", "two", 1000).unwrap();
        assert_eq!(cache.fresh("a", 1000).unwrap().as_deref(), Some("one"));
        assert_eq!(cache.fresh("b", 1000).unwrap().as_deref(), Some("two"));
    }

    #[test]
    fn survives_reopening() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("cache.db");
        let now = now_seconds();
        {
            let cache = Cache::open(&path, 60).unwrap();
            cache.put("k", "body", now).unwrap();
        }
        let cache = Cache::open(&path, 60).unwrap();
        assert_eq!(cache.fresh("k", now).unwrap().as_deref(), Some("body"));
    }

    #[test]
    fn entries_older_than_retention_are_pruned_on_open() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("cache.db");
        {
            let cache = Cache::open(&path, 60).unwrap();
            cache
                .put("old", "body", now_seconds() - RETENTION_SECONDS - 10)
                .unwrap();
            cache.put("new", "body", now_seconds()).unwrap();
        }
        let cache = Cache::open(&path, 60).unwrap();
        assert_eq!(cache.stale("old").unwrap(), None);
        assert_eq!(cache.stale("new").unwrap().as_deref(), Some("body"));
    }

    #[test]
    fn the_cache_uses_wal_and_waits_for_a_locked_writer() {
        let directory = tempfile::tempdir().unwrap();
        let cache = Cache::open(directory.path().join("cache.db"), 60).unwrap();
        let journal: String = cache
            .connection
            .query_row("PRAGMA journal_mode", [], |row| row.get(0))
            .unwrap();
        assert_eq!(journal.to_ascii_lowercase(), "wal");
        let timeout: i64 = cache
            .connection
            .query_row("PRAGMA busy_timeout", [], |row| row.get(0))
            .unwrap();
        assert_eq!(timeout, 5_000);
    }

    #[test]
    fn a_different_schema_version_drops_old_entries() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("cache.db");
        {
            let cache = Cache::open(&path, 60).unwrap();
            cache.put("k", "body", now_seconds()).unwrap();
        }
        {
            let connection = Connection::open(&path).unwrap();
            connection.execute("PRAGMA user_version = 0", ()).unwrap();
        }
        let cache = Cache::open(&path, 60).unwrap();
        assert_eq!(cache.stale("k").unwrap(), None);
    }

    #[test]
    fn imported_rows_live_outside_http_cache_for_older_readers() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("cache.db");
        let now = now_seconds();
        {
            let connection = Connection::open(&path).unwrap();
            connection
                .execute_batch(
                    "CREATE TABLE http_cache (
                        key TEXT PRIMARY KEY,
                        body TEXT NOT NULL,
                        fetched_at INTEGER NOT NULL
                    );
                    PRAGMA user_version = 1;",
                )
                .unwrap();
            connection
                .execute(
                    "INSERT INTO http_cache (key, body, fetched_at) VALUES (?1, ?2, ?3)",
                    ("k", "origin-body", now),
                )
                .unwrap();
        }
        let cache = Cache::open(&path, 60).unwrap();
        assert_eq!(
            cache.fresh_with("k", now, 60).unwrap().as_deref(),
            Some("origin-body"),
            "the v1 http_cache shape and rows are preserved"
        );
        assert_eq!(
            cache
                .merge_entries(
                    &[
                        CacheEntry {
                            key: "imported".to_string(),
                            body: "bundle-body".to_string(),
                            fetched_at: now,
                        },
                        CacheEntry {
                            key: "k".to_string(),
                            body: "imported-older".to_string(),
                            fetched_at: now - 100,
                        },
                    ],
                    now,
                )
                .unwrap()
                .imported,
            1
        );
        // Simulate an older reader: it selects only the v1 http_cache table.
        let connection = Connection::open(&path).unwrap();
        let columns: Vec<String> = connection
            .prepare("PRAGMA table_info(http_cache)")
            .unwrap()
            .query_map([], |row| row.get(1))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert_eq!(columns, vec!["key", "body", "fetched_at"]);
        let old_reader: Option<String> = connection
            .query_row(
                "SELECT body FROM http_cache WHERE key = 'imported'",
                [],
                |row| row.get(0),
            )
            .optional()
            .unwrap();
        assert_eq!(old_reader, None, "an old reader must not see imported rows");
        assert_eq!(
            cache.entries().unwrap().len(),
            2,
            "export still includes the newest copy from both tables"
        );
    }

    #[test]
    fn future_timestamps_are_not_fresh() {
        let (_directory, cache) = cache();
        cache.put("k", "body", 2000).unwrap();
        assert_eq!(cache.fresh("k", 1000).unwrap(), None);
        assert_eq!(cache.stale("k").unwrap().as_deref(), Some("body"));
    }

    #[test]
    fn zero_ttl_never_serves_fresh_entries() {
        let directory = tempfile::tempdir().unwrap();
        let cache = Cache::open(directory.path().join("cache.db"), 0).unwrap();
        cache.put("k", "body", 1000).unwrap();
        assert_eq!(cache.fresh("k", 1000).unwrap(), None);
        assert_eq!(cache.stale("k").unwrap().as_deref(), Some("body"));
    }

    #[test]
    fn bundle_round_trip_is_gzip_and_keeps_entries() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("cache.bundle.gz");
        let entries = vec![
            CacheEntry {
                key: "a".to_string(),
                body: "one".to_string(),
                fetched_at: 100,
            },
            CacheEntry {
                key: "b".to_string(),
                body: "two".to_string(),
                fetched_at: 200,
            },
        ];
        let summary = write_bundle(&path, &entries).unwrap();
        assert_eq!(summary.entries, 2);
        let bytes = std::fs::read(&path).unwrap();
        assert_eq!(&bytes[..2], &[0x1f, 0x8b], "bundle must be gzip");
        assert_eq!(read_bundle(&path).unwrap(), entries);
    }

    #[test]
    fn bundle_reader_rejects_non_bundles_and_wrong_versions() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("bad.gz");
        std::fs::write(&path, b"not gzip").unwrap();
        assert!(matches!(read_bundle(&path), Err(BundleError::NotGzip(_))));

        let write_json = |value: serde_json::Value| {
            let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
            encoder.write_all(value.to_string().as_bytes()).unwrap();
            std::fs::write(&path, encoder.finish().unwrap()).unwrap();
        };
        write_json(serde_json::json!({
            "format": "something-else",
            "version": 1,
            "exported_at": 1,
            "entries": []
        }));
        assert!(matches!(
            read_bundle(&path),
            Err(BundleError::WrongFormat(_))
        ));
        write_json(serde_json::json!({
            "format": BUNDLE_FORMAT,
            "version": 99,
            "exported_at": 1,
            "entries": []
        }));
        assert!(matches!(
            read_bundle(&path),
            Err(BundleError::UnsupportedVersion { version: 99 })
        ));
        write_json(serde_json::json!({
            "format": BUNDLE_FORMAT,
            "version": 1,
            "exported_at": 1,
            "entries": [{"key": "", "body": "x", "fetched_at": 1}]
        }));
        assert!(matches!(read_bundle(&path), Err(BundleError::EmptyKey(0))));
    }

    #[test]
    fn bundle_reader_rejects_an_oversized_file_before_reading() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("huge.bundle.gz");
        let file = std::fs::File::create(&path).unwrap();
        file.set_len(MAX_BUNDLE_COMPRESSED_BYTES + 1).unwrap();
        drop(file);
        assert!(matches!(
            read_bundle(&path),
            Err(BundleError::TooLargeCompressed(_))
        ));
    }

    #[test]
    fn compressed_read_is_bounded_after_the_metadata_check() {
        let mut reader = Cursor::new(vec![b'x'; 64]);
        let error = read_compressed(&mut reader, 16).unwrap_err();
        assert!(matches!(error, BundleError::TooLargeCompressed(16)));
        assert!(
            reader.position() <= 17,
            "the bounded read consumed {} bytes",
            reader.position()
        );
        let exact = read_compressed(Cursor::new(vec![b'x'; 16]), 16).unwrap();
        assert_eq!(exact.len(), 16);
    }

    #[test]
    fn decompressed_read_is_bounded_with_a_small_limit() {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(&vec![b'x'; 1024]).unwrap();
        let compressed = encoder.finish().unwrap();
        let error = read_decompressed(Cursor::new(compressed), 16).unwrap_err();
        assert!(matches!(error, BundleError::TooLargeDecompressed(16)));
        let exact = read_decompressed(
            Cursor::new({
                let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
                encoder.write_all(b"1234567890123456").unwrap();
                encoder.finish().unwrap()
            }),
            16,
        )
        .unwrap();
        assert_eq!(exact, b"1234567890123456");
    }

    #[test]
    fn write_atomic_replaces_alias_without_truncating_its_hard_link_source() {
        let directory = tempfile::tempdir().unwrap();
        let original = directory.path().join("sidecar");
        let alias = directory.path().join("alias.gz");
        std::fs::write(&original, b"original-content").unwrap();
        std::fs::hard_link(&original, &alias).unwrap();
        write_atomic(&alias, b"bundle-bytes").unwrap();
        assert_eq!(std::fs::read(&original).unwrap(), b"original-content");
        assert_eq!(std::fs::read(&alias).unwrap(), b"bundle-bytes");
    }

    #[test]
    fn bundle_export_digest_is_checked_before_decode() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("cache.bundle.gz");
        let entries = vec![CacheEntry {
            key: "k".to_string(),
            body: "body".to_string(),
            fetched_at: 100,
        }];
        let summary = write_bundle(&path, &entries).unwrap();
        let bytes = std::fs::read(&path).unwrap();
        assert_eq!(summary.sha256, sha256_hex(&bytes));
        assert!(read_bundle_verified(&path, Some(&summary.sha256)).is_ok());
        let error = read_bundle_verified(&path, Some(&"0".repeat(64))).unwrap_err();
        assert!(matches!(error, BundleError::ChecksumMismatch { .. }));
    }

    #[test]
    fn imported_rows_are_isolated_from_online_lookups() {
        let directory = tempfile::tempdir().unwrap();
        let cache = Cache::open(directory.path().join("cache.db"), 60).unwrap();
        let now = now_seconds();
        let summary = cache
            .merge_entries(
                &[CacheEntry {
                    key: "k".to_string(),
                    body: "imported".to_string(),
                    fetched_at: now,
                }],
                now,
            )
            .unwrap();
        assert_eq!(summary.imported, 1);
        assert_eq!(cache.fresh_with("k", now, 60).unwrap(), None);
        assert_eq!(cache.stale_with_age("k", now).unwrap(), None);
        assert_eq!(
            cache.fresh_any_with("k", now, 60).unwrap().as_deref(),
            Some("imported")
        );
        assert_eq!(
            cache
                .stale_with_age_any("k", now)
                .unwrap()
                .map(|(body, _)| body)
                .as_deref(),
            Some("imported")
        );
        // An online fetch refreshes the row and makes it normal cache state.
        cache.put("k", "network", now + 1).unwrap();
        assert_eq!(
            cache.fresh_with("k", now + 1, 60).unwrap().as_deref(),
            Some("network")
        );
    }

    #[test]
    fn merge_entries_keeps_newer_and_skips_expired_and_future() {
        let directory = tempfile::tempdir().unwrap();
        let cache = Cache::open(directory.path().join("cache.db"), 60).unwrap();
        let now = now_seconds();
        cache.put("existing", "newer", now).unwrap();
        let summary = cache
            .merge_entries(
                &[
                    CacheEntry {
                        key: "existing".to_string(),
                        body: "older".to_string(),
                        fetched_at: now - 10,
                    },
                    CacheEntry {
                        key: "fresh".to_string(),
                        body: "body".to_string(),
                        fetched_at: now + 500,
                    },
                    CacheEntry {
                        key: "expired".to_string(),
                        body: "body".to_string(),
                        fetched_at: now - RETENTION_SECONDS - 1,
                    },
                ],
                now,
            )
            .unwrap();
        assert_eq!(summary.imported, 1);
        assert_eq!(summary.skipped, 1);
        assert_eq!(summary.expired, 1);
        assert_eq!(cache.stale("existing").unwrap().as_deref(), Some("newer"));
        assert_eq!(cache.stale("fresh").unwrap(), None);
        assert_eq!(
            cache
                .stale_with_age_any("fresh", now)
                .unwrap()
                .map(|(body, _)| body)
                .as_deref(),
            Some("body")
        );
        assert_eq!(cache.stale("expired").unwrap(), None);
        // The future timestamp was clamped, so it is not treated as fresh
        // beyond the imported instant.
        assert!(cache.fresh_any_with("fresh", now, 60).unwrap().is_some());
        assert!(cache.fresh("fresh", now).unwrap().is_none());
        assert!(
            cache
                .fresh_any_with("fresh", now - 1, 60)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn an_older_import_cannot_replace_a_newer_imported_row() {
        let directory = tempfile::tempdir().unwrap();
        let cache = Cache::open(directory.path().join("cache.db"), 60).unwrap();
        let now = now_seconds();
        let first = cache
            .merge_entries(
                &[CacheEntry {
                    key: "k".to_string(),
                    body: "newer".to_string(),
                    fetched_at: now,
                }],
                now,
            )
            .unwrap();
        assert_eq!(first.imported, 1);
        let second = cache
            .merge_entries(
                &[CacheEntry {
                    key: "k".to_string(),
                    body: "older".to_string(),
                    fetched_at: now - 1,
                }],
                now,
            )
            .unwrap();
        assert_eq!(second.imported, 0);
        assert_eq!(second.skipped, 1);
        assert_eq!(
            cache.fresh_any_with("k", now, 60).unwrap().as_deref(),
            Some("newer")
        );
    }

    #[test]
    fn concurrent_importers_keep_the_newest_row() {
        use std::sync::{Arc, Barrier};

        for _ in 0..10 {
            let directory = tempfile::tempdir().unwrap();
            let path = directory.path().join("cache.db");
            Cache::open(&path, 60).unwrap();
            let now = now_seconds();
            let barrier = Arc::new(Barrier::new(2));
            let handles: Vec<_> = [("older", now - 10), ("newer", now)]
                .into_iter()
                .map(|(body, fetched_at)| {
                    let path = path.clone();
                    let barrier = Arc::clone(&barrier);
                    std::thread::spawn(move || {
                        let cache = Cache::open(&path, 60).unwrap();
                        barrier.wait();
                        cache
                            .merge_entries(
                                &[CacheEntry {
                                    key: "k".to_string(),
                                    body: body.to_string(),
                                    fetched_at,
                                }],
                                now,
                            )
                            .unwrap()
                    })
                })
                .collect();
            for handle in handles {
                handle.join().unwrap();
            }
            let cache = Cache::open(&path, 60).unwrap();
            assert_eq!(
                cache.fresh_any_with("k", now, 60).unwrap().as_deref(),
                Some("newer")
            );
        }
    }
}

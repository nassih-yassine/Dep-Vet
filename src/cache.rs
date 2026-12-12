//! On-disk HTTP cache. Fresh entries skip the network; stale entries are the
//! fallback when the network fails, so a warmed cache works offline.

use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{Connection, OptionalExtension};

pub const DEFAULT_TTL_SECONDS: i64 = 24 * 60 * 60;
/// Entries older than this are deleted on open; the data is refetchable.
pub const RETENTION_SECONDS: i64 = 30 * 24 * 60 * 60;
/// Bump when the table shape changes; old caches are dropped, not misread.
const SCHEMA_VERSION: i64 = 1;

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
        if std::env::var_os("DEPVET_NO_CACHE").is_some_and(|value| !value.is_empty()) {
            return None;
        }
        let directory = cache_directory()?;
        std::fs::create_dir_all(&directory).ok()?;
        Self::open(directory.join("http-cache.db"), ttl_from_env()).ok()
    }

    pub fn open(path: impl AsRef<Path>, ttl_seconds: i64) -> rusqlite::Result<Self> {
        let connection = Connection::open(path)?;
        // WAL lets a second dep-vet process (an agent hook, a watch loop) read
        // while another writes, and the timeout waits instead of failing with
        // "database is locked". Both are best effort: a filesystem that cannot
        // do WAL still gets a working cache.
        let _ = connection.query_row("PRAGMA journal_mode = WAL", [], |row| {
            row.get::<_, String>(0)
        });
        connection.busy_timeout(std::time::Duration::from_secs(5))?;

        let version: i64 = connection.query_row("PRAGMA user_version", [], |row| row.get(0))?;
        if version != SCHEMA_VERSION {
            connection.execute("DROP TABLE IF EXISTS http_cache", ())?;
            connection.execute(&format!("PRAGMA user_version = {SCHEMA_VERSION}"), ())?;
        }

        connection.execute(
            "CREATE TABLE IF NOT EXISTS http_cache (
                key        TEXT PRIMARY KEY,
                body       TEXT NOT NULL,
                fetched_at INTEGER NOT NULL
            )",
            (),
        )?;
        connection.execute(
            "CREATE INDEX IF NOT EXISTS http_cache_fetched_at ON http_cache(fetched_at)",
            (),
        )?;
        connection.execute(
            "DELETE FROM http_cache WHERE fetched_at < ?1",
            (now_seconds() - RETENTION_SECONDS,),
        )?;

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

    /// Entry regardless of age, for network-failure fallback.
    pub fn stale(&self, key: &str) -> rusqlite::Result<Option<String>> {
        Ok(self
            .stale_with_age(key, now_seconds())?
            .map(|(body, _)| body))
    }

    /// A stale entry with how long ago it was fetched, so a caller can refuse
    /// advice that is too old or say exactly how old it is.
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

    pub fn ttl_seconds(&self) -> i64 {
        self.ttl_seconds
    }

    /// Row count and the oldest/newest fetch timestamps, for `cache info`.
    pub fn stats(&self) -> rusqlite::Result<Stats> {
        self.connection.query_row(
            "SELECT COUNT(*), MIN(fetched_at), MAX(fetched_at) FROM http_cache",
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
}

pub fn cache_directory() -> Option<PathBuf> {
    cache_directory_from(|name| std::env::var_os(name), cfg!(windows))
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
    std::env::var("DEPVET_CACHE_TTL_SECONDS")
        .ok()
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
}

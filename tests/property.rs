//! Property tests for the parsers that read untrusted input.
//!
//! These do not assert a particular verdict; they assert the invariants a
//! parser must never break, with arbitrary bytes rather than hand-picked
//! examples: never panic, and never return a value that escapes its sandbox.

use std::path::Path;

use proptest::prelude::*;

use dep_vet::allowlist::Allowlist;
use dep_vet::archive;
use dep_vet::cache::{CacheEntry, read_bundle, read_bundle_verified, write_bundle};
use dep_vet::lockfile::{self, Format};
use dep_vet::model::Ecosystem;
use dep_vet::netpolicy::{Overrides, validate_with};
use dep_vet::version::compare_versions;
use dep_vet::workspace;

const FORMATS: &[Format] = &[
    Format::Npm,
    Format::Bun,
    Format::Pnpm,
    Format::Yarn,
    Format::Deno,
    Format::Pip,
    Format::Poetry,
    Format::Uv,
    Format::Cargo,
    Format::Go,
    Format::Gemfile,
    Format::NugetLock,
    Format::Composer,
    Format::PubspecLock,
    Format::Gradle,
    Format::MavenTree,
];

proptest! {
    #![proptest_config(ProptestConfig::with_cases(200))]

    /// Every lockfile parser returns Ok or Err for arbitrary text, never a
    /// panic and never a hang on a pathological document.
    #[test]
    fn lockfile_parsers_never_panic(body in any::<String>(), format in prop::sample::select(FORMATS)) {
        let _ = lockfile::parse(format, &body);
    }

    /// `.depvet.toml` is attacker-controlled in a pull request, so a malformed
    /// one must be a clean error.
    #[test]
    fn allowlist_parser_never_panics(body in any::<String>()) {
        let _ = Allowlist::parse(Path::new(".depvet.toml"), &body);
    }

    /// An accepted archive entry stays inside the extraction root: relative,
    /// no `..`, no NUL, no absolute prefix.
    #[test]
    fn archive_paths_stay_relative(entry in any::<String>()) {
        if let Some(path) = archive::safe_path(&entry, 1024) {
            prop_assert!(!path.starts_with('/'));
            prop_assert!(!path.starts_with('\\'));
            prop_assert!(!path.contains('\0'));
            prop_assert!(!path.split('/').any(|part| part == ".." || part.is_empty()));
            prop_assert!(!path.is_empty());
        }
    }

    /// Without an explicit override, an accepted URL is always https and never
    /// carries credentials.
    #[test]
    fn accepted_urls_are_https_and_credential_free(raw in any::<String>()) {
        let overrides = Overrides::default();
        if let Ok(url) = validate_with(Ecosystem::Npm, &raw, &overrides) {
            prop_assert_eq!(url.scheme(), "https");
            prop_assert!(url.username().is_empty());
            prop_assert!(url.password().is_none());
            prop_assert!(url.host_str().is_some_and(|host| !host.is_empty()));
        }
    }

    #[test]
    fn version_comparisons_are_a_total_order(
        a in any::<String>(),
        b in any::<String>(),
        c in any::<String>(),
    ) {
        prop_assert_eq!(compare_versions(&a, &a), std::cmp::Ordering::Equal);
        prop_assert_eq!(
            compare_versions(&a, &b),
            compare_versions(&b, &a).reverse()
        );
        let ab = compare_versions(&a, &b);
        let bc = compare_versions(&b, &c);
        if ab != std::cmp::Ordering::Greater && bc != std::cmp::Ordering::Greater {
            prop_assert_ne!(compare_versions(&a, &c), std::cmp::Ordering::Greater);
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(50))]

    /// Arbitrary bytes handed to the bundle reader must return an error or
    /// valid entries, never panic or escape the size limits.
    #[test]
    fn cache_bundle_reader_never_panics(bytes in prop::collection::vec(any::<u8>(), 0..512)) {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("untrusted.bundle.gz");
        std::fs::write(&path, bytes).unwrap();
        let _ = read_bundle(&path);
        let _ = read_bundle_verified(&path, Some(&"ab".repeat(32)));
    }

    /// Valid bundles round-trip their entries with bounded generated values.
    #[test]
    fn cache_bundle_roundtrip_preserves_entries(
        entries in prop::collection::vec(
            (
                prop::sample::select(vec!["a", "b", "k", "nested:key"]),
                prop::collection::vec(any::<u8>(), 0..80),
                any::<i64>(),
            ),
            0..8,
        )
    ) {
        let entries: Vec<CacheEntry> = entries
            .into_iter()
            .map(|(key, body, fetched_at)| CacheEntry {
                key: key.to_string(),
                body: String::from_utf8_lossy(&body).into_owned(),
                fetched_at,
            })
            .collect();
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("roundtrip.bundle.gz");
        let summary = write_bundle(&path, &entries).unwrap();
        assert_eq!(summary.entries, entries.len());
        assert_eq!(summary.sha256.len(), 64);
        assert_eq!(read_bundle(&path).unwrap(), entries);
        assert_eq!(
            read_bundle_verified(&path, Some(&summary.sha256)).unwrap(),
            entries
        );
    }

    /// Discovery stays bounded, sorted, and inside its root for arbitrary
    /// small directory shapes, including when the file cap is tiny.
    #[test]
    fn workspace_discovery_is_contained_and_sorted(
        dirs in prop::collection::vec(
            prop::collection::vec(prop::sample::select(vec!["a", "b", "c"]), 0..4),
            0..8,
        ),
        max_files in 0usize..4,
    ) {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        for parts in &dirs {
            let mut path = root.to_path_buf();
            for part in parts {
                path.push(part);
            }
            std::fs::create_dir_all(&path).unwrap();
            std::fs::write(path.join("package-lock.json"), "{}").unwrap();
        }
        let distinct: std::collections::BTreeSet<_> = dirs.iter().collect();
        let discovery = workspace::discover_with_limits(root, max_files, 10_000, 64).unwrap();
        let mut relative: Vec<&str> = discovery
            .files
            .iter()
            .map(|file| file.relative.as_str())
            .collect();
        let sorted = relative.clone();
        relative.sort_unstable();
        assert_eq!(relative, sorted, "discovered files must be deterministic");
        assert!(discovery.files.len() <= max_files);
        for file in &discovery.files {
            assert!(file.path.starts_with(root));
            assert!(!file.relative.starts_with('/'));
            assert!(!file.relative.split('/').any(|part| part == ".."));
        }
        if distinct.len() > max_files {
            assert!(
                discovery.errors.iter().any(|error| error.contains("truncated")),
                "truncation must be reported: {:?}",
                discovery.errors
            );
        }
    }

    /// URL policy never accepts http or userinfo regardless of arbitrary input.
    #[test]
    fn accepted_urls_are_never_http_or_userinfo(raw in any::<String>()) {
        let overrides = Overrides::default();
        for ecosystem in [Ecosystem::Npm, Ecosystem::Pypi, Ecosystem::CratesIo, Ecosystem::Go] {
            if let Ok(url) = validate_with(ecosystem, &raw, &overrides) {
                prop_assert_eq!(url.scheme(), "https");
                prop_assert!(url.username().is_empty());
                prop_assert!(url.password().is_none());
                prop_assert!(url.port().is_none());
            }
        }
    }
}

#[test]
fn url_policy_refuses_private_loopback_and_credentialed_literals() {
    let overrides = Overrides::default();
    for raw in [
        "http://registry.npmjs.org/x.tgz",
        "https://127.0.0.1/x.tgz",
        "https://169.254.169.254/latest/meta-data",
        "https://[::1]/x.tgz",
        "https://user:pass@registry.npmjs.org/x.tgz",
        "https://github.com@evil.example/x.tgz",
    ] {
        assert!(
            validate_with(Ecosystem::Npm, raw, &overrides).is_err(),
            "URL policy accepted unsafe literal {raw}"
        );
    }
}

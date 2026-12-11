//! Property tests for the parsers that read untrusted input.
//!
//! These do not assert a particular verdict; they assert the invariants a
//! parser must never break, with arbitrary bytes rather than hand-picked
//! examples: never panic, and never return a value that escapes its sandbox.

use std::path::Path;

use proptest::prelude::*;

use dep_vet::allowlist::Allowlist;
use dep_vet::archive;
use dep_vet::lockfile::{self, Format};
use dep_vet::model::Ecosystem;
use dep_vet::netpolicy::{Overrides, validate_with};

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
}

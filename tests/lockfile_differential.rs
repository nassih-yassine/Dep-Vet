//! Optional differential test over a fetched pinned lockfile corpus.
//!
//! Set `DEPVET_LOCKFILE_CORPUS_DIR` after running
//! `scripts/lockfile-differential.py fetch`; default tests stay offline.

use std::path::PathBuf;

fn corpus_dir() -> Option<PathBuf> {
    std::env::var_os("DEPVET_LOCKFILE_CORPUS_DIR").map(PathBuf::from)
}

#[test]
fn fetched_lockfile_corpus_builds_graphs() {
    let Some(root) = corpus_dir() else {
        return;
    };
    let mut checked = 0;
    for ecosystem in ["npm", "pnpm", "yarn"] {
        let directory = root.join(ecosystem);
        let entries = std::fs::read_dir(&directory)
            .unwrap_or_else(|error| panic!("read {}: {error}", directory.display()));
        for entry in entries {
            let entry = entry
                .unwrap_or_else(|error| panic!("read entry in {}: {error}", directory.display()));
            let lock = entry.path().join("lockfile");
            let body = std::fs::read_to_string(&lock)
                .unwrap_or_else(|error| panic!("read {}: {error}", lock.display()));
            let format = match ecosystem {
                "npm" => dep_vet::lockfile::Format::Npm,
                "pnpm" => dep_vet::lockfile::Format::Pnpm,
                _ => dep_vet::lockfile::Format::Yarn,
            };
            let parsed = dep_vet::lockfile::parse_detailed(format, &body);
            assert!(parsed.is_ok(), "{}: {:?}", lock.display(), parsed.err());
            checked += 1;
        }
    }
    assert!(
        checked >= 30,
        "expected 30+ fetched lockfiles, found {checked}"
    );
}

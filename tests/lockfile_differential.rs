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
        let Ok(entries) = std::fs::read_dir(&directory) else {
            continue;
        };
        for entry in entries.flatten() {
            let lock = entry.path().join("lockfile");
            let Ok(body) = std::fs::read_to_string(&lock) else {
                continue;
            };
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

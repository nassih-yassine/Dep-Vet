//! Workspace discovery: find every supported lockfile under one directory.
//!
//! Walking a monorepo must be bounded and deterministic. Directory symlinks
//! are never followed, generated dependency/build trees are skipped, and
//! hitting a cap is reported as an incomplete scan instead of quietly returning
//! a partial workspace.

use std::path::{Component, Path, PathBuf};

pub const MAX_WORKSPACE_FILES: usize = 1_000;
pub const MAX_WORKSPACE_ENTRIES: usize = 100_000;
pub const MAX_WORKSPACE_DEPTH: usize = 64;

/// Directories that hold build output or installed dependencies rather than
/// project lockfiles. Keeping this list small avoids hiding real projects.
pub const SKIPPED_DIRECTORIES: &[&str] = &[
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    "target",
    ".venv",
    "venv",
    ".tox",
    ".gradle",
    "vendor",
    "__pycache__",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredLockfile {
    /// Path relative to the workspace root, using `/` on every platform.
    pub relative: String,
    pub path: PathBuf,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Discovery {
    pub files: Vec<DiscoveredLockfile>,
    /// Unreadable directories, depth overflows, or truncation; any entry makes
    /// the workspace report incomplete.
    pub errors: Vec<String>,
    pub skipped_symlinks: usize,
}

#[derive(Debug, thiserror::Error)]
pub enum WorkspaceError {
    #[error("could not read workspace {path}: {source}")]
    Read {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("{0} is not a directory")]
    NotADirectory(String),
}

pub fn discover(root: &Path) -> Result<Discovery, WorkspaceError> {
    discover_with_limits(
        root,
        MAX_WORKSPACE_FILES,
        MAX_WORKSPACE_ENTRIES,
        MAX_WORKSPACE_DEPTH,
    )
}

/// A lockfile opened and parsed from one verified file handle. The audit uses
/// this parsed body rather than reopening the pathname, so replacing the file
/// or an ancestor after verification cannot redirect the read.
pub struct OpenedLockfile {
    pub format: crate::lockfile::Format,
    pub contents: crate::lockfile::LockContents,
    pub body: String,
}

/// Open beneath the canonical workspace root without following any final or
/// ancestor symlink, bound the read, and parse from that same handle.
pub fn open_discovered_file(
    root: &Path,
    discovered: &DiscoveredLockfile,
) -> Result<OpenedLockfile, String> {
    let format = crate::lockfile::detect(&discovered.path).map_err(|error| error.to_string())?;
    let relative = discovered
        .path
        .strip_prefix(root)
        .map_err(|_| format!("{}: outside the selected workspace", discovered.relative))?;
    let file = open_beneath(root, relative)
        .map_err(|error| format!("{}: {error}", discovered.relative))?;
    let metadata = file
        .metadata()
        .map_err(|error| format!("{}: {error}", discovered.relative))?;
    if !metadata.file_type().is_file() {
        return Err(format!("{}: no longer a regular file", discovered.relative));
    }
    if metadata.len() > crate::lockfile::MAX_LOCKFILE_BYTES {
        return Err(format!(
            "{}: larger than {} bytes; refusing to read it",
            discovered.relative,
            crate::lockfile::MAX_LOCKFILE_BYTES
        ));
    }
    use std::io::Read as _;
    let mut body = String::new();
    file.take(crate::lockfile::MAX_LOCKFILE_BYTES + 1)
        .read_to_string(&mut body)
        .map_err(|error| format!("{}: {error}", discovered.relative))?;
    if body.len() as u64 > crate::lockfile::MAX_LOCKFILE_BYTES {
        return Err(format!(
            "{}: larger than {} bytes; refusing to read it",
            discovered.relative,
            crate::lockfile::MAX_LOCKFILE_BYTES
        ));
    }
    let contents = crate::lockfile::parse(format, &body)
        .map_err(|error| format!("{}: {error}", discovered.relative))?;
    Ok(OpenedLockfile {
        format,
        contents,
        body,
    })
}

#[cfg(unix)]
fn open_beneath(root: &Path, relative: &Path) -> std::io::Result<std::fs::File> {
    use rustix::fs::{Mode, OFlags, open, openat};

    let root = std::fs::canonicalize(root)?;
    let mut components = Vec::new();
    for component in relative.components() {
        match component {
            std::path::Component::Normal(name) => components.push(name),
            _ => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "workspace lockfile path is not a plain relative path",
                ));
            }
        }
    }
    let Some((file_name, parents)) = components.split_last() else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "workspace lockfile path is empty",
        ));
    };
    let directory_flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let mut directory = open(&root, directory_flags, Mode::empty())?;
    for parent in parents {
        directory = openat(&directory, *parent, directory_flags, Mode::empty())?;
    }
    let fd = openat(
        &directory,
        *file_name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    Ok(std::fs::File::from(fd))
}

#[cfg(not(unix))]
fn open_beneath(root: &Path, relative: &Path) -> std::io::Result<std::fs::File> {
    let root = std::fs::canonicalize(root)?;
    let candidate = root.join(relative);
    let metadata = std::fs::symlink_metadata(&candidate)?;
    if !metadata.file_type().is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "workspace lockfile is no longer a regular file",
        ));
    }
    let canonical = std::fs::canonicalize(&candidate)?;
    if !canonical.starts_with(&root) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "workspace lockfile resolved outside the selected root",
        ));
    }
    let file = std::fs::File::open(&candidate)?;
    if !file.metadata()?.file_type().is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "workspace lockfile is no longer a regular file",
        ));
    }
    Ok(file)
}

pub fn discover_with_limits(
    root: &Path,
    max_files: usize,
    max_entries: usize,
    max_depth: usize,
) -> Result<Discovery, WorkspaceError> {
    let metadata = std::fs::metadata(root).map_err(|source| WorkspaceError::Read {
        path: root.display().to_string(),
        source,
    })?;
    if !metadata.is_dir() {
        return Err(WorkspaceError::NotADirectory(root.display().to_string()));
    }
    let mut discovery = Discovery::default();
    let mut stack = vec![(root.to_path_buf(), 0usize)];
    let mut seen_entries = 0usize;
    let mut truncated = false;

    while let Some((directory, depth)) = stack.pop() {
        if depth > max_depth {
            discovery.errors.push(format!(
                "{}: directory depth limit reached",
                display_relative(root, &directory)
            ));
            continue;
        }
        let read_dir = match std::fs::read_dir(&directory) {
            Ok(entries) => entries,
            Err(error) => {
                discovery
                    .errors
                    .push(format!("{}: {error}", display_relative(root, &directory)));
                continue;
            }
        };
        // Bound the read itself, not just the loop over entries collected in
        // memory: a single wide directory must stop at the entry budget.
        let mut entries = Vec::new();
        let mut directory_truncated = false;
        for entry in read_dir {
            if seen_entries >= max_entries {
                directory_truncated = true;
                break;
            }
            seen_entries += 1;
            match entry {
                Ok(entry) => entries.push(entry),
                Err(error) => discovery
                    .errors
                    .push(format!("{}: {error}", directory.display())),
            }
        }
        if directory_truncated {
            // Do not publish whichever prefix read_dir happened to enumerate;
            // truncation makes the directory incomplete, not a sample.
            entries.clear();
        }
        entries.sort_by_key(|entry| entry.file_name());
        for entry in entries {
            let Ok(file_type) = entry.file_type() else {
                discovery
                    .errors
                    .push(format!("{}: file type unavailable", entry.path().display()));
                continue;
            };
            if file_type.is_symlink() {
                discovery.skipped_symlinks += 1;
                continue;
            }
            let path = entry.path();
            if file_type.is_dir() {
                let name = entry.file_name();
                if SKIPPED_DIRECTORIES
                    .iter()
                    .any(|skipped| name.to_string_lossy() == *skipped)
                {
                    continue;
                }
                stack.push((path, depth + 1));
            } else if file_type.is_file() && crate::lockfile::detect(&path).is_ok() {
                if discovery.files.len() >= max_files {
                    truncated = true;
                    break;
                }
                discovery.files.push(DiscoveredLockfile {
                    relative: display_relative(root, &path),
                    path,
                });
            }
        }
        if truncated || directory_truncated {
            truncated = true;
            break;
        }
    }
    if truncated {
        discovery.errors.push(format!(
            "workspace scan truncated at {} entries / {} lockfiles; results are incomplete",
            max_entries, max_files
        ));
    }
    discovery
        .files
        .sort_by(|left, right| left.relative.cmp(&right.relative));
    // Lossy path rendering can collide for non-UTF-8 names. Refuse ambiguous
    // attribution instead of publishing two files under one label.
    let mut unique = Vec::with_capacity(discovery.files.len());
    let mut index = 0;
    while index < discovery.files.len() {
        let start = index;
        index += 1;
        while index < discovery.files.len()
            && discovery.files[index].relative == discovery.files[start].relative
        {
            index += 1;
        }
        if index - start > 1 {
            discovery.errors.push(format!(
                "ambiguous workspace path attribution for {}; audit that lockfile directly",
                discovery.files[start].relative
            ));
        } else {
            unique.push(discovery.files[start].clone());
        }
    }
    discovery.files = unique;
    Ok(discovery)
}

fn display_relative(root: &Path, path: &Path) -> String {
    let relative = path.strip_prefix(root).unwrap_or(path);
    let parts: Vec<String> = relative
        .components()
        .filter_map(|component| match component {
            Component::CurDir | Component::RootDir | Component::Prefix(_) => None,
            other => Some(other.as_os_str().to_string_lossy().into_owned()),
        })
        .collect();
    if parts.is_empty() {
        relative.display().to_string()
    } else {
        parts.join("/")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_nested_lockfiles_sorted_and_skips_generated_trees() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        std::fs::create_dir_all(root.join("apps/b")).unwrap();
        std::fs::create_dir_all(root.join("apps/a")).unwrap();
        std::fs::create_dir_all(root.join("node_modules/pkg")).unwrap();
        std::fs::create_dir_all(root.join("target/debug")).unwrap();
        std::fs::write(root.join("apps/a/package-lock.json"), "{}").unwrap();
        std::fs::write(root.join("apps/b/Cargo.lock"), "").unwrap();
        std::fs::write(root.join("requirements-dev.txt"), "requests==2.31.0\n").unwrap();
        std::fs::write(root.join("node_modules/package-lock.json"), "{}").unwrap();
        std::fs::write(root.join("target/debug/package-lock.json"), "{}").unwrap();
        std::fs::write(root.join("README.md"), "not a lockfile").unwrap();

        let discovery = discover(root).unwrap();
        let files: Vec<&str> = discovery
            .files
            .iter()
            .map(|file| file.relative.as_str())
            .collect();
        assert_eq!(
            files,
            vec![
                "apps/a/package-lock.json",
                "apps/b/Cargo.lock",
                "requirements-dev.txt"
            ]
        );
        assert!(discovery.errors.is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn a_discovered_file_replaced_by_a_symlink_is_rejected() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        let lockfile = root.join("package-lock.json");
        let valid = r#"{"lockfileVersion":3,"packages":{"":{"name":"app"}}}"#;
        std::fs::write(&lockfile, valid).unwrap();
        let discovery = discover(root).unwrap();
        let opened = open_discovered_file(root, &discovery.files[0]).unwrap();
        assert_eq!(opened.body, valid);
        let outside = tempfile::tempdir().unwrap();
        let target = outside.path().join("package-lock.json");
        std::fs::write(&target, valid).unwrap();
        std::fs::remove_file(&lockfile).unwrap();
        std::os::unix::fs::symlink(&target, &lockfile).unwrap();
        assert!(open_discovered_file(root, &discovery.files[0]).is_err());
    }

    #[test]
    fn a_truncated_directory_does_not_publish_an_arbitrary_enumerated_sample() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        std::fs::write(root.join("package-lock.json"), "{}").unwrap();
        std::fs::write(root.join("Cargo.lock"), "").unwrap();
        let discovery = discover_with_limits(root, 10, 1, 8).unwrap();
        assert!(discovery.files.is_empty(), "{:?}", discovery.files);
        assert!(
            discovery
                .errors
                .iter()
                .any(|error| error.contains("truncated")),
            "{:?}",
            discovery.errors
        );
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_lockfiles_and_directories_are_skipped() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("package-lock.json"), "{}").unwrap();
        std::os::unix::fs::symlink(outside.path(), root.join("linked-dir")).unwrap();
        std::os::unix::fs::symlink(
            outside.path().join("package-lock.json"),
            root.join("package-lock.json"),
        )
        .unwrap();
        let discovery = discover(root).unwrap();
        assert!(discovery.files.is_empty(), "{:?}", discovery.files);
        assert_eq!(discovery.skipped_symlinks, 2);
    }

    #[test]
    fn directory_depth_limit_is_reported() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        std::fs::create_dir_all(root.join("a/b")).unwrap();
        std::fs::write(root.join("a/b/package-lock.json"), "{}").unwrap();
        let discovery = discover_with_limits(root, 10, 100, 1).unwrap();
        assert!(discovery.files.is_empty());
        assert!(
            discovery
                .errors
                .iter()
                .any(|error| error.contains("depth limit")),
            "{:?}",
            discovery.errors
        );
    }

    #[test]
    fn limits_make_the_discovery_incomplete() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        std::fs::create_dir_all(root.join("a")).unwrap();
        std::fs::create_dir_all(root.join("b")).unwrap();
        std::fs::write(root.join("a/package-lock.json"), "{}").unwrap();
        std::fs::write(root.join("b/package-lock.json"), "{}").unwrap();
        let by_files = discover_with_limits(root, 1, 100, 8).unwrap();
        assert_eq!(by_files.files.len(), 1);
        assert!(
            by_files
                .errors
                .iter()
                .any(|error| error.contains("truncated")),
            "{:?}",
            by_files.errors
        );
        let by_entries = discover_with_limits(root, 10, 1, 8).unwrap();
        assert!(by_entries.files.is_empty());
        assert!(
            by_entries
                .errors
                .iter()
                .any(|error| error.contains("truncated")),
            "{:?}",
            by_entries.errors
        );
    }
}

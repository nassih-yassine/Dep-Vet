//! Workspace discovery: find every supported lockfile under one directory.
//!
//! Walking a monorepo must be bounded and deterministic. Directory symlinks
//! are never followed, generated dependency/build trees are skipped, and
//! hitting a cap is reported as an incomplete scan instead of quietly returning
//! a partial workspace.

use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};

pub const MAX_WORKSPACE_FILES: usize = 1_000;
pub const MAX_WORKSPACE_ENTRIES: usize = 100_000;
pub const MAX_WORKSPACE_DEPTH: usize = 64;
/// Cap the number of skipped directories listed in a report; the remainder is
/// disclosed as a count so a giant generated tree cannot flood output.
pub const MAX_SKIPPED_DIRECTORIES: usize = 20;
/// Bound the extra walk used to tell whether a skipped directory contains a
/// supported lockfile. This budget is shared by every probe in one discovery.
pub const MAX_SKIPPED_PROBE_ENTRIES: usize = 10_000;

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
    /// Skipped directories whose bounded probe found a supported lockfile.
    /// Entries are relative to the workspace root and sorted.
    pub skipped_directories: Vec<String>,
    /// Skipped directories found with lockfiles beyond the display cap.
    pub skipped_directories_omitted: usize,
    /// True when a skipped-directory probe could not finish (entry budget or
    /// an unreadable path), so the disclosure itself may be incomplete.
    pub skipped_probe_truncated: bool,
    /// True when two distinct skipped directories rendered to the same lossy
    /// label, so the list cannot uniquely name them.
    pub skipped_directories_ambiguous: bool,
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
    discover_with_options(root, false)
}

/// Discover lockfiles, optionally walking only the `vendor` and `target`
/// skipped directories. `.git`, `node_modules`, and every other generated
/// directory remain skipped and are still disclosed when they hold a lockfile.
pub fn discover_with_options(
    root: &Path,
    include_vendored: bool,
) -> Result<Discovery, WorkspaceError> {
    discover_with_options_and_limits(
        root,
        include_vendored,
        MAX_WORKSPACE_FILES,
        MAX_WORKSPACE_ENTRIES,
        MAX_WORKSPACE_DEPTH,
        MAX_SKIPPED_PROBE_ENTRIES,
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
    discover_with_options_and_limits(
        root,
        false,
        max_files,
        max_entries,
        max_depth,
        max_entries.min(MAX_SKIPPED_PROBE_ENTRIES),
    )
}

fn discover_with_options_and_limits(
    root: &Path,
    include_vendored: bool,
    max_files: usize,
    max_entries: usize,
    max_depth: usize,
    max_probe_entries: usize,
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
    let mut skipped_directories: BTreeMap<String, PathBuf> = BTreeMap::new();
    let mut skipped_probe_truncated = false;
    let mut skipped_directories_ambiguous = false;
    let mut skipped_probe_budget = max_probe_entries;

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
                let name = name.to_string_lossy();
                let skipped = SKIPPED_DIRECTORIES.iter().any(|skipped| name == *skipped);
                let included = include_vendored && matches!(name.as_ref(), "vendor" | "target");
                if skipped && !included {
                    if skipped_probe_budget == 0 {
                        skipped_probe_truncated = true;
                        continue;
                    }
                    let remaining_depth = max_depth.saturating_sub(depth + 1);
                    let outcome = probe_skipped_directory(
                        root,
                        &path,
                        remaining_depth,
                        &mut skipped_probe_budget,
                    );
                    if outcome.incomplete {
                        skipped_probe_truncated = true;
                    }
                    if outcome.found {
                        let label = display_relative(root, &path);
                        if let Some(previous) = skipped_directories.insert(label, path.clone())
                            && previous != path
                        {
                            skipped_directories_ambiguous = true;
                        }
                    }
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
    let mut skipped_directories: Vec<String> = skipped_directories.into_keys().collect();
    let skipped_directories_omitted = skipped_directories
        .len()
        .saturating_sub(MAX_SKIPPED_DIRECTORIES);
    skipped_directories.truncate(MAX_SKIPPED_DIRECTORIES);
    discovery.skipped_directories = skipped_directories;
    discovery.skipped_directories_omitted = skipped_directories_omitted;
    discovery.skipped_probe_truncated = skipped_probe_truncated;
    discovery.skipped_directories_ambiguous = skipped_directories_ambiguous;
    Ok(discovery)
}

struct ProbeOutcome {
    found: bool,
    incomplete: bool,
}

/// Bounded check for a supported lockfile beneath a skipped directory. It
/// never mutates discovery errors: the probe is only for disclosure, and an
/// unreadable, depth-limited, or budget-limited path is reported as an
/// incomplete disclosure instead.
///
/// On Unix, the workspace root and every relative component down to the
/// skipped directory and its descendants are opened with
/// `O_NOFOLLOW | O_DIRECTORY`, and traversal stays on those descriptors, so a
/// path race cannot make the probe resolve a symlink outside the selected root.
/// Traversal is depth-first with descriptors bounded by the remaining depth.
/// On other platforms this is a best-effort path walk and remains race-prone
/// against local mutations.
#[cfg(unix)]
fn probe_skipped_directory(
    root: &Path,
    directory: &Path,
    remaining_depth: usize,
    budget: &mut usize,
) -> ProbeOutcome {
    if *budget == 0 {
        return ProbeOutcome {
            found: false,
            incomplete: true,
        };
    }
    let Ok(relative) = directory.strip_prefix(root) else {
        return ProbeOutcome {
            found: false,
            incomplete: true,
        };
    };
    let Ok(fd) = open_directory_beneath(root, relative) else {
        return ProbeOutcome {
            found: false,
            incomplete: true,
        };
    };
    probe_unix_directory(fd, 0, remaining_depth, budget)
}

#[cfg(unix)]
fn open_directory_beneath(root: &Path, relative: &Path) -> std::io::Result<std::os::fd::OwnedFd> {
    use rustix::fs::{Mode, OFlags, open, openat};

    let root = std::fs::canonicalize(root)?;
    let mut components = Vec::new();
    for component in relative.components() {
        match component {
            Component::Normal(name) => components.push(name),
            _ => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "workspace path is not a plain relative path",
                ));
            }
        }
    }
    let Some((last, parents)) = components.split_last() else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "workspace path is empty",
        ));
    };
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let mut directory = open(&root, flags, Mode::empty())?;
    for parent in parents {
        directory = openat(&directory, *parent, flags, Mode::empty())?;
    }
    Ok(openat(&directory, *last, flags, Mode::empty())?)
}

#[cfg(unix)]
fn probe_unix_directory(
    fd: std::os::fd::OwnedFd,
    depth: usize,
    remaining_depth: usize,
    budget: &mut usize,
) -> ProbeOutcome {
    use std::ffi::{CString, OsStr};
    use std::os::unix::ffi::OsStrExt as _;

    use rustix::fs::{Dir, FileType, Mode, OFlags, openat};

    let incomplete_outcome = || ProbeOutcome {
        found: false,
        incomplete: true,
    };
    if *budget == 0 || depth > remaining_depth {
        return incomplete_outcome();
    }
    let directory_flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let Ok(dir_fd) = fd.try_clone() else {
        return incomplete_outcome();
    };
    let Ok(mut dir) = Dir::new(fd) else {
        return incomplete_outcome();
    };
    let mut entries: Vec<(Vec<u8>, FileType)> = Vec::new();
    let mut incomplete = false;
    loop {
        match dir.next() {
            None => break,
            Some(Err(_)) => {
                incomplete = true;
                break;
            }
            Some(Ok(entry)) => {
                let name = entry.file_name().to_bytes();
                if name == b"." || name == b".." {
                    continue;
                }
                if *budget == 0 {
                    incomplete = true;
                    break;
                }
                *budget -= 1;
                let file_type = entry.file_type();
                if file_type == FileType::Unknown {
                    incomplete = true;
                    continue;
                }
                entries.push((name.to_vec(), file_type));
            }
        }
    }
    drop(dir);
    entries.sort_by(|left, right| left.0.cmp(&right.0));
    for (name, file_type) in entries {
        if file_type.is_symlink() {
            continue;
        }
        if file_type.is_dir() {
            let Ok(c_name) = CString::new(name) else {
                incomplete = true;
                continue;
            };
            match openat(&dir_fd, c_name.as_c_str(), directory_flags, Mode::empty()) {
                Ok(child_fd) => {
                    let outcome =
                        probe_unix_directory(child_fd, depth + 1, remaining_depth, budget);
                    if outcome.incomplete {
                        incomplete = true;
                    }
                    if outcome.found {
                        return ProbeOutcome {
                            found: true,
                            incomplete,
                        };
                    }
                    if *budget == 0 {
                        return incomplete_outcome();
                    }
                }
                Err(_) => incomplete = true,
            }
        } else if file_type.is_file() {
            let name = OsStr::from_bytes(&name);
            if crate::lockfile::detect(Path::new(name)).is_ok() {
                return ProbeOutcome {
                    found: true,
                    incomplete,
                };
            }
        }
    }
    ProbeOutcome {
        found: false,
        incomplete,
    }
}

#[cfg(not(unix))]
fn probe_skipped_directory(
    _root: &Path,
    directory: &Path,
    remaining_depth: usize,
    budget: &mut usize,
) -> ProbeOutcome {
    if *budget == 0 {
        return ProbeOutcome {
            found: false,
            incomplete: true,
        };
    }
    let mut stack = vec![(directory.to_path_buf(), 0usize)];
    let mut incomplete = false;
    while let Some((directory, depth)) = stack.pop() {
        if *budget == 0 {
            return ProbeOutcome {
                found: false,
                incomplete: true,
            };
        }
        if depth > remaining_depth {
            incomplete = true;
            continue;
        }
        let Ok(mut read_dir) = std::fs::read_dir(&directory) else {
            incomplete = true;
            continue;
        };
        let mut entries = Vec::new();
        loop {
            match read_dir.next() {
                None => break,
                Some(entry) => {
                    if *budget == 0 {
                        incomplete = true;
                        break;
                    }
                    *budget -= 1;
                    match entry {
                        Ok(entry) => entries.push(entry),
                        Err(_) => incomplete = true,
                    }
                }
            }
        }
        entries.sort_by_key(|entry| entry.file_name());
        for entry in entries {
            let Ok(file_type) = entry.file_type() else {
                incomplete = true;
                continue;
            };
            if file_type.is_symlink() {
                continue;
            }
            let path = entry.path();
            if file_type.is_dir() {
                stack.push((path, depth + 1));
            } else if file_type.is_file() && crate::lockfile::detect(&path).is_ok() {
                return ProbeOutcome {
                    found: true,
                    incomplete,
                };
            }
        }
    }
    ProbeOutcome {
        found: false,
        incomplete,
    }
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

    #[cfg(unix)]
    #[test]
    fn an_unreadable_directory_is_reported() {
        use std::os::unix::fs::PermissionsExt as _;

        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        let locked = root.join("locked");
        std::fs::create_dir_all(&locked).unwrap();
        std::fs::write(locked.join("package-lock.json"), "{}").unwrap();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
        let still_readable = std::fs::read_dir(&locked).is_ok();
        let discovery = discover(root).unwrap();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).unwrap();
        if still_readable {
            // Running as root can read mode 000 directories; no assertion possible.
            return;
        }
        assert!(discovery.files.is_empty(), "{:?}", discovery.files);
        assert!(
            discovery
                .errors
                .iter()
                .any(|error| error.contains("locked")),
            "{:?}",
            discovery.errors
        );
    }

    #[cfg(unix)]
    #[test]
    fn lossy_relative_path_collisions_are_rejected() {
        use std::os::unix::ffi::OsStringExt as _;

        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        for bytes in [b"dir\xff".to_vec(), b"dir\xfe".to_vec()] {
            let name = std::ffi::OsString::from_vec(bytes);
            let path = root.join(name);
            std::fs::create_dir_all(&path).unwrap();
            std::fs::write(path.join("package-lock.json"), "{}").unwrap();
        }
        let discovery = discover(root).unwrap();
        assert!(discovery.files.is_empty(), "{:?}", discovery.files);
        assert!(
            discovery
                .errors
                .iter()
                .any(|error| error.contains("ambiguous workspace path attribution")),
            "{:?}",
            discovery.errors
        );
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

        let within = discover_with_limits(root, 10, 100, 2).unwrap();
        assert_eq!(within.files.len(), 1);
        assert!(within.files[0].relative.ends_with("a/b/package-lock.json"));
        assert!(within.errors.is_empty(), "{:?}", within.errors);
    }

    #[test]
    fn a_lockfile_replaced_by_a_directory_after_discovery_is_an_error() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        let path = root.join("package-lock.json");
        std::fs::write(&path, "{}").unwrap();
        let discovery = discover(root).unwrap();
        assert_eq!(discovery.files.len(), 1);
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        let error = match open_discovered_file(root, &discovery.files[0]) {
            Ok(_) => panic!("a directory must not open as a lockfile"),
            Err(error) => error,
        };
        assert!(error.contains("no longer a regular file"), "{error}");
    }

    #[test]
    fn skipped_directories_with_lockfiles_are_disclosed_sorted_without_becoming_files() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        std::fs::create_dir_all(root.join("vendor/x")).unwrap();
        std::fs::create_dir_all(root.join("node_modules/y")).unwrap();
        std::fs::create_dir_all(root.join("target/empty")).unwrap();
        std::fs::write(root.join("vendor/x/package-lock.json"), "{}").unwrap();
        std::fs::write(root.join("node_modules/y/package-lock.json"), "{}").unwrap();

        let discovery = discover(root).unwrap();
        assert!(discovery.files.is_empty(), "{:?}", discovery.files);
        assert!(discovery.errors.is_empty(), "{:?}", discovery.errors);
        assert_eq!(
            discovery.skipped_directories,
            vec!["node_modules".to_string(), "vendor".to_string()]
        );
        assert_eq!(discovery.skipped_directories_omitted, 0);
    }

    #[test]
    fn skipped_directory_disclosure_is_sorted_and_capped_with_an_omitted_count() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        for index in 0..MAX_SKIPPED_DIRECTORIES + 2 {
            let path = root.join(format!("pkg{index:02}/target"));
            std::fs::create_dir_all(&path).unwrap();
            std::fs::write(path.join("package-lock.json"), "{}").unwrap();
        }
        let discovery = discover(root).unwrap();
        assert_eq!(discovery.skipped_directories.len(), MAX_SKIPPED_DIRECTORIES);
        assert_eq!(discovery.skipped_directories_omitted, 2);
        let mut sorted = discovery.skipped_directories.clone();
        sorted.sort();
        assert_eq!(discovery.skipped_directories, sorted);
        assert!(discovery.files.is_empty());
    }

    #[test]
    fn include_vendored_includes_only_vendor_and_target() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        for skipped in [".git", "node_modules", "target", "vendor"] {
            std::fs::create_dir_all(root.join(skipped)).unwrap();
            std::fs::write(root.join(skipped).join("package-lock.json"), "{}").unwrap();
        }
        let default = discover(root).unwrap();
        assert!(default.files.is_empty());
        assert_eq!(
            default.skipped_directories,
            vec![
                ".git".to_string(),
                "node_modules".to_string(),
                "target".to_string(),
                "vendor".to_string()
            ]
        );

        let included = discover_with_options(root, true).unwrap();
        let files: Vec<&str> = included
            .files
            .iter()
            .map(|file| file.relative.as_str())
            .collect();
        assert_eq!(
            files,
            vec!["target/package-lock.json", "vendor/package-lock.json"]
        );
        assert_eq!(
            included.skipped_directories,
            vec![".git".to_string(), "node_modules".to_string()]
        );
    }

    #[test]
    fn skipped_directory_probe_is_bounded_and_never_follows_symlinks() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        std::fs::create_dir_all(root.join("vendor")).unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("package-lock.json"), "{}").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(outside.path(), root.join("vendor/linked")).unwrap();
        let bounded = discover_with_options_and_limits(root, false, 10, 100, 8, 5).unwrap();
        assert!(bounded.skipped_directories.is_empty());
        assert!(bounded.errors.is_empty());

        std::fs::create_dir_all(root.join("vendor/nested")).unwrap();
        std::fs::write(root.join("vendor/nested/package-lock.json"), "{}").unwrap();
        let found = discover_with_options_and_limits(root, false, 10, 100, 8, 5).unwrap();
        assert_eq!(found.skipped_directories, vec!["vendor".to_string()]);

        std::fs::create_dir_all(root.join("node_modules/many")).unwrap();
        for index in 0..10 {
            std::fs::write(root.join(format!("node_modules/many/file{index}")), "x").unwrap();
        }
        let truncated = discover_with_options_and_limits(root, false, 100, 100, 8, 3).unwrap();
        assert!(truncated.skipped_probe_truncated);
        assert!(truncated.errors.is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn an_unreadable_skipped_directory_marks_the_probe_incomplete() {
        use std::os::unix::fs::PermissionsExt as _;

        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        let vendor = root.join("vendor");
        std::fs::create_dir_all(&vendor).unwrap();
        std::fs::write(vendor.join("package-lock.json"), "{}").unwrap();
        std::fs::set_permissions(&vendor, std::fs::Permissions::from_mode(0o000)).unwrap();
        let still_readable = std::fs::read_dir(&vendor).is_ok();
        let discovery = discover(root).unwrap();
        std::fs::set_permissions(&vendor, std::fs::Permissions::from_mode(0o755)).unwrap();
        if still_readable {
            return;
        }
        assert!(discovery.files.is_empty());
        assert!(discovery.errors.is_empty(), "{:?}", discovery.errors);
        assert!(
            discovery.skipped_probe_truncated,
            "an unreadable skipped directory must mark the probe incomplete"
        );
    }

    #[cfg(unix)]
    #[test]
    fn ambiguous_skipped_directory_labels_are_disclosed() {
        use std::os::unix::ffi::OsStringExt as _;

        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        for bytes in [b"dir\xff".to_vec(), b"dir\xfe".to_vec()] {
            let parent = root.join(std::ffi::OsString::from_vec(bytes));
            let skipped = parent.join("node_modules");
            std::fs::create_dir_all(&skipped).unwrap();
            std::fs::write(skipped.join("package-lock.json"), "{}").unwrap();
        }
        let discovery = discover(root).unwrap();
        assert!(discovery.files.is_empty());
        assert_eq!(discovery.skipped_directories.len(), 1);
        assert!(
            discovery.skipped_directories_ambiguous,
            "two skipped paths rendering identically must be disclosed"
        );
        assert!(discovery.errors.is_empty(), "{:?}", discovery.errors);
    }

    #[test]
    fn skipped_dir_probe_budget_truncation_is_disclosed() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        std::fs::create_dir_all(root.join("node_modules/many")).unwrap();
        for index in 0..10 {
            std::fs::write(root.join(format!("node_modules/many/file{index}")), "x").unwrap();
        }
        let truncated = discover_with_options_and_limits(root, false, 100, 100, 8, 3).unwrap();
        assert!(truncated.skipped_probe_truncated);
        assert!(truncated.errors.is_empty());
    }

    #[test]
    fn a_skipped_directory_nested_beyond_the_depth_limit_is_incomplete() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        std::fs::create_dir_all(root.join("vendor/a")).unwrap();
        std::fs::write(root.join("vendor/a/package-lock.json"), "{}").unwrap();
        let discovery = discover_with_limits(root, 10, 100, 1).unwrap();
        assert!(discovery.files.is_empty());
        assert!(discovery.skipped_directories.is_empty());
        assert!(
            discovery.skipped_probe_truncated,
            "depth-limited skipped disclosure must be marked incomplete"
        );
        assert!(discovery.errors.is_empty(), "{:?}", discovery.errors);
    }

    #[test]
    fn nested_skipped_directories_are_probed_for_lockfiles() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        std::fs::create_dir_all(root.join("vendor/node_modules/pkg")).unwrap();
        std::fs::write(root.join("vendor/node_modules/pkg/package-lock.json"), "{}").unwrap();
        let discovery = discover(root).unwrap();
        assert_eq!(discovery.skipped_directories, vec!["vendor".to_string()]);
        assert!(!discovery.skipped_probe_truncated);
    }

    #[cfg(unix)]
    #[test]
    fn probe_refuses_a_symlinked_ancestor_beneath_the_workspace() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        let outside = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(outside.path().join("nested")).unwrap();
        std::fs::write(outside.path().join("nested/package-lock.json"), "{}").unwrap();
        std::os::unix::fs::symlink(outside.path(), root.join("linked")).unwrap();
        assert!(open_directory_beneath(root, Path::new("linked/nested")).is_err());
    }

    #[test]
    fn many_sibling_directories_do_not_exhaust_descriptors_or_truncate() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        for index in 0..600 {
            std::fs::create_dir_all(root.join(format!("node_modules/pkg{index:03}"))).unwrap();
        }
        std::fs::write(root.join("node_modules/pkg599/package-lock.json"), "{}").unwrap();
        let discovery = discover(root).unwrap();
        assert_eq!(
            discovery.skipped_directories,
            vec!["node_modules".to_string()]
        );
        assert!(!discovery.skipped_probe_truncated);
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

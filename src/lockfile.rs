//! npm lockfile reading and diffing.
//!
//! Only `package-lock.json` v2/v3 is supported: v1 stores a nested dependency
//! tree that cannot be compared flatly with v2/v3, so it is rejected with the
//! upgrade command rather than guessed at.

use std::collections::BTreeMap;
use std::hash::{Hash, Hasher};
use std::io::Read as _;
use std::path::Path;
use std::process::Command;

use base64::Engine as _;
use serde::Deserialize;

/// A lockfile from a scanned repository is untrusted input. Real ones are a
/// few MB; a size check keeps a crafted file from exhausting memory before
/// the parser can reject it.
pub const MAX_LOCKFILE_BYTES: u64 = 128 * 1024 * 1024;

/// One artifact digest a lockfile recorded for a package.
///
/// The algorithm is normalised to lowercase (`sha256`, `sha512`) and the digest
/// is lowercase hex, whatever form the lockfile used (SRI base64, `sha256:hex`,
/// or a bare Cargo checksum). A digest that does not decode, or whose length
/// does not match its algorithm, is dropped: a checksum is never invented.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LockHash {
    pub algorithm: String,
    pub digest: String,
}

/// A package the lockfile resolved.
///
/// Identity is `name@version` only. `hashes` is provenance recorded for the
/// SBOM, and deliberately does not participate in equality, ordering or the
/// lock diff: re-hashing the same package is not a new dependency, and the
/// audit checks `name@version` at the registry, not the lockfile's bytes.
/// npm same-version tarball swaps are still caught by [`LockContents::sources`]
/// through [`added_with_sources`]; for other formats a hash-only change is not
/// a diff event.
#[derive(Debug, Clone)]
pub struct LockedPackage {
    pub name: String,
    pub version: String,
    /// Artifact digests the lockfile recorded, sorted and deduplicated.
    /// Empty means the format carried none: not checked, never clean.
    pub hashes: Vec<LockHash>,
}

impl LockedPackage {
    pub fn new(name: impl Into<String>, version: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            version: version.into(),
            hashes: Vec::new(),
        }
    }

    pub fn with_hashes(mut self, hashes: Vec<LockHash>) -> Self {
        self.hashes = hashes;
        self.hashes.sort();
        self.hashes.dedup();
        self
    }

    /// Union two digest lists without duplicating an algorithm/digest pair.
    fn merge_hashes(&mut self, hashes: Vec<LockHash>) {
        self.hashes.extend(hashes);
        self.hashes.sort();
        self.hashes.dedup();
    }
}

impl PartialEq for LockedPackage {
    fn eq(&self, other: &Self) -> bool {
        self.name == other.name && self.version == other.version
    }
}

impl Eq for LockedPackage {}

impl PartialOrd for LockedPackage {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for LockedPackage {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.name
            .cmp(&other.name)
            .then_with(|| self.version.cmp(&other.version))
    }
}

impl Hash for LockedPackage {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.name.hash(state);
        self.version.hash(state);
    }
}

/// The byte length a digest of `algorithm` must have. An algorithm this table
/// does not know is not emitted, so the SBOM never carries an unlabelled hash.
fn digest_length(algorithm: &str) -> Option<usize> {
    Some(match algorithm {
        "md5" => 16,
        "sha1" => 20,
        "sha224" => 28,
        "sha256" => 32,
        "sha384" => 48,
        "sha512" => 64,
        _ => return None,
    })
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// A digest with a known algorithm, lowercase hex, and the length that
/// algorithm implies. Anything else is not a checksum, so it is not recorded.
fn hex_hash(algorithm: &str, digest: &str) -> Option<LockHash> {
    let algorithm = algorithm.trim().to_ascii_lowercase();
    let expected = digest_length(&algorithm)?;
    let digest = digest.trim().to_ascii_lowercase();
    if digest.len() != expected * 2 || !digest.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    Some(LockHash { algorithm, digest })
}

/// Parse one Subresource Integrity value (`sha512-<base64>`), including the
/// space-separated alternatives npm and friends write.
fn sri_hashes(integrity: &str) -> Vec<LockHash> {
    let mut hashes = Vec::new();
    for token in integrity.split_whitespace() {
        let token = token.split('?').next().unwrap_or(token);
        let Some((algorithm, encoded)) = token.split_once('-') else {
            continue;
        };
        hashes.extend(base64_hash(algorithm, encoded));
    }
    hashes.sort();
    hashes.dedup();
    hashes
}

/// Decode a base64 digest whose algorithm implies the byte length. Used for
/// SRI and for NuGet's bare-base64 `contentHash`.
fn base64_hash(algorithm: &str, encoded: &str) -> Option<LockHash> {
    let algorithm = algorithm.trim().to_ascii_lowercase();
    let expected = digest_length(&algorithm)?;
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(encoded))
        .ok()?;
    if decoded.len() != expected {
        return None;
    }
    Some(LockHash {
        algorithm,
        digest: hex(&decoded),
    })
}

/// Parse a `algorithm:hexdigest` value (pip `--hash=`, uv, Poetry, Pipfile).
fn prefixed_hash(value: &str) -> Option<LockHash> {
    let (algorithm, digest) = value.trim().split_once(':')?;
    hex_hash(algorithm, digest)
}

/// Any digest form a lockfile uses for one value: SRI or `algorithm:hex`.
fn any_hash(value: &str) -> Vec<LockHash> {
    let mut hashes: Vec<LockHash> = prefixed_hash(value).into_iter().collect();
    hashes.extend(sri_hashes(value));
    hashes.sort();
    hashes.dedup();
    hashes
}

/// Sort by identity and fold duplicate entries' digests together, so a package
/// listed twice keeps every hash either listing recorded.
fn sorted_and_merged(mut packages: Vec<LockedPackage>) -> Vec<LockedPackage> {
    packages.sort();
    let mut merged: Vec<LockedPackage> = Vec::with_capacity(packages.len());
    for package in packages {
        if let Some(last) = merged.last_mut()
            && last.name == package.name
            && last.version == package.version
        {
            last.merge_hashes(package.hashes);
            continue;
        }
        merged.push(package);
    }
    merged
}

/// Every lockfile parser returns packages plus whatever it could not audit,
/// so an incomplete tree is never presented as a complete one.
#[derive(Debug)]
pub struct LockContents {
    pub packages: Vec<LockedPackage>,
    /// Deno lockfiles mix registries; JSR entries use their own source.
    pub jsr: Vec<LockedPackage>,
    pub skipped: Vec<(String, String)>,
    /// Things that were intentionally not audited but must not fail the run.
    pub notes: Vec<String>,
    /// Where a package's bytes came from (tarball + integrity), keyed by
    /// name and version. A same-version tarball swap is a new dependency.
    pub sources: BTreeMap<(String, String), String>,
}

/// One lockfile read shared by flat auditing and graph consumers.
#[derive(Debug)]
pub struct ParsedLock {
    pub contents: LockContents,
    pub graph: Option<crate::graph::DependencyGraph>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Npm,
    Bun,
    Pnpm,
    Yarn,
    Deno,
    Pip,
    Poetry,
    Uv,
    Cargo,
    Go,
    Gemfile,
    NugetLock,
    Composer,
    PubspecLock,
    Gradle,
    MavenTree,
    Pipfile,
    PackagesConfig,
}

impl Format {
    pub fn ecosystem(self) -> crate::model::Ecosystem {
        match self {
            Self::Npm | Self::Bun | Self::Pnpm | Self::Yarn | Self::Deno => {
                crate::model::Ecosystem::Npm
            }
            Self::Gemfile => crate::model::Ecosystem::RubyGems,
            Self::NugetLock => crate::model::Ecosystem::NuGet,
            Self::Composer => crate::model::Ecosystem::Composer,
            Self::PubspecLock => crate::model::Ecosystem::Pub,
            Self::Gradle | Self::MavenTree => crate::model::Ecosystem::Maven,
            Self::Pipfile => crate::model::Ecosystem::Pypi,
            Self::PackagesConfig => crate::model::Ecosystem::NuGet,
            Self::Pip | Self::Poetry | Self::Uv => crate::model::Ecosystem::Pypi,
            Self::Cargo => crate::model::Ecosystem::CratesIo,
            Self::Go => crate::model::Ecosystem::Go,
        }
    }
}

/// Every file name that selects a parser, in the order the unsupported-format
/// message lists them. A parser added without a name here would be
/// undetectable, so the table is the single source of truth for both.
const LOCKFILES: &[(&str, Format)] = &[
    ("package-lock.json", Format::Npm),
    ("bun.lock", Format::Bun),
    ("pnpm-lock.yaml", Format::Pnpm),
    ("yarn.lock", Format::Yarn),
    ("deno.lock", Format::Deno),
    ("Pipfile.lock", Format::Pipfile),
    ("poetry.lock", Format::Poetry),
    ("uv.lock", Format::Uv),
    ("Cargo.lock", Format::Cargo),
    ("go.mod", Format::Go),
    ("Gemfile.lock", Format::Gemfile),
    ("packages.lock.json", Format::NugetLock),
    ("packages.config", Format::PackagesConfig),
    ("composer.lock", Format::Composer),
    ("pubspec.lock", Format::PubspecLock),
    ("gradle.lockfile", Format::Gradle),
    ("buildscript-gradle.lockfile", Format::Gradle),
    ("settings-gradle.lockfile", Format::Gradle),
    ("maven-tree.txt", Format::MavenTree),
    ("dependency-tree.txt", Format::MavenTree),
    ("mvn-dependency-tree.txt", Format::MavenTree),
];

/// File name decides the parser: a name in [`LOCKFILES`], or a requirements
/// file (`requirements*.txt`, `*-requirements.txt`).
pub fn detect(path: &Path) -> Result<Format, LockError> {
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| LockError::UnsupportedFormat(path.display().to_string()))?;
    if let Some((_, format)) = LOCKFILES.iter().find(|(candidate, _)| *candidate == name) {
        return Ok(*format);
    }
    if name.ends_with(".txt") && name.contains("requirement") {
        return Ok(Format::Pip);
    }
    Err(LockError::UnsupportedFormat(name.to_string()))
}

/// Detect the parser for a path that must exist on disk. Name-only detection
/// would call a missing or mistyped path an "unsupported format" and send the
/// user to a list of formats instead of their typo.
pub fn detect_existing(path: &Path) -> Result<Format, LockError> {
    match std::fs::metadata(path) {
        Ok(metadata) if metadata.is_dir() => {
            return Err(LockError::IsDirectory(path.display().to_string()));
        }
        Ok(metadata) if !metadata.is_file() => {
            return Err(LockError::NotRegular {
                path: path.display().to_string(),
            });
        }
        Ok(_) => {}
        Err(source) if source.kind() == std::io::ErrorKind::NotFound => {
            return Err(LockError::Missing(path.display().to_string()));
        }
        Err(source) => {
            return Err(LockError::Io {
                path: path.display().to_string(),
                source,
            });
        }
    }
    if path
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name == "package.json")
    {
        return Err(LockError::Manifest(path.display().to_string()));
    }
    detect(path)
}

/// The text for an unrecognised file name: every supported name, built from
/// the same table `detect` reads so the two cannot drift apart.
fn unsupported_format_message(name: &str) -> String {
    let names: Vec<&str> = LOCKFILES.iter().map(|(candidate, _)| *candidate).collect();
    format!(
        "unsupported lockfile '{name}': use {}, or a requirements*.txt",
        names.join(", ")
    )
}

pub fn parse(format: Format, body: &str) -> Result<LockContents, LockError> {
    // Windows editors and .NET write a UTF-8 BOM; JSON parsers reject it.
    let body = body.strip_prefix('\u{feff}').unwrap_or(body);
    let tolerant = matches!(
        format,
        Format::Pnpm
            | Format::Yarn
            | Format::Gemfile
            | Format::Gradle
            | Format::Go
            | Format::Composer
            | Format::NugetLock
    );
    let parsed = match format {
        Format::Npm => parse_npm(body),
        Format::Bun => parse_bun(body),
        Format::Pnpm => parse_pnpm(body),
        Format::Yarn => Ok(parse_yarn(body)),
        Format::Deno => parse_deno(body),
        Format::Gemfile => Ok(parse_gemfile(body)),
        Format::NugetLock => parse_nuget_lock(body),
        Format::Composer => parse_composer_lock(body),
        Format::PubspecLock => parse_pubspec_lock(body),
        Format::Gradle => Ok(parse_gradle(body)),
        Format::MavenTree => parse_maven_tree(body),
        Format::Pipfile => parse_pipfile(body),
        Format::PackagesConfig => Ok(parse_packages_config(body)),
        Format::Pip => Ok(parse_pip(body)),
        Format::Poetry => parse_poetry(body),
        Format::Uv => parse_uv(body),
        Format::Cargo => parse_cargo(body),
        Format::Go => Ok(parse_go(body)),
    }?;
    // A tolerant parser must not turn garbage into a clean, empty result.
    if tolerant && !body.trim().is_empty() && !has_format_marker(format, body) {
        return Err(LockError::Malformed(
            "no recognizable package entries".to_string(),
        ));
    }
    Ok(parsed)
}

/// Parse both the flat package list and, when supported, the dependency graph
/// through one entry point. `graph::tree_from_lock` consumes this instead of
/// carrying a second set of lockfile readers.
pub fn parse_detailed(format: Format, body: &str) -> Result<ParsedLock, LockError> {
    let contents = parse(format, body)?;
    let graph = crate::graph::parse_graph_only(&format, body).map_err(LockError::Malformed)?;
    Ok(ParsedLock { contents, graph })
}

/// A cheap marker that the body is this format at all. A valid empty lockfile
/// has it; a text file with the right name does not.
fn has_format_marker(format: Format, body: &str) -> bool {
    match format {
        Format::Pnpm => body.contains("lockfileVersion") || body.contains("packages:"),
        Format::Yarn => {
            body.contains("# yarn lockfile")
                || body.contains("__metadata:")
                || body.contains("# THIS IS AN AUTOGENERATED FILE")
                || body
                    .lines()
                    .any(|line| line.contains('@') && line.trim_end().ends_with(':'))
        }
        Format::Gemfile => {
            body.contains("GEM") || body.contains("PLATFORMS") || body.contains("DEPENDENCIES")
        }
        Format::Gradle => body.contains('=') || body.contains("## "),
        Format::Go => body.contains("module ") || body.contains("require"),
        Format::Composer => body.contains("\"packages\""),
        Format::NugetLock => body.contains("\"dependencies\""),
        _ => true,
    }
}

impl LockedPackage {
    pub fn spec(&self) -> String {
        format!("{}@{}", self.name, self.version)
    }
}

#[derive(Debug, thiserror::Error)]
pub enum LockError {
    #[error("could not read {path}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("no such file: {0}")]
    Missing(String),
    #[error("{0} is a directory, not a lockfile")]
    IsDirectory(String),
    #[error("{path} is not a regular file")]
    NotRegular { path: String },
    #[error(
        "{0} is the project manifest, not a lockfile; run `dep-vet audit {0}` to vet its declared dependencies, or generate a lockfile with your package manager"
    )]
    Manifest(String),
    #[error("{path} is larger than {limit} bytes; refusing to parse it")]
    TooLarge { path: String, limit: u64 },
    #[error(
        "lockfileVersion {0} is not supported; run `npm install` to upgrade the lockfile to v2 or v3"
    )]
    UnsupportedVersion(u32),
    #[error("lockfile could not be parsed: {0}")]
    Malformed(String),
    #[error("git failed: {0}")]
    Git(String),
    #[error("base ref '{0}' was not found in this clone; run git fetch or pass --base <ref>")]
    MissingRef(String),
    #[error("{0} is not inside a git repository, so there is no base revision to compare against")]
    NotInRepository(String),
    #[error("{}", unsupported_format_message(.0))]
    UnsupportedFormat(String),
}

pub fn read(path: &Path) -> Result<LockContents, LockError> {
    read_with_body(path).map(|(contents, _)| contents)
}

/// `read` plus the body it parsed, so a caller that needs the raw lockfile
/// (the dependency graph) does not have to read and parse it again.
pub fn read_with_body(path: &Path) -> Result<(LockContents, String), LockError> {
    let format = detect_existing(path)?;
    let display = path.display().to_string();
    let file = std::fs::File::open(path).map_err(|source| LockError::Io {
        path: display.clone(),
        source,
    })?;
    let metadata = file.metadata().map_err(|source| LockError::Io {
        path: display.clone(),
        source,
    })?;
    if !metadata.is_file() {
        return Err(LockError::NotRegular { path: display });
    }
    if metadata.len() > MAX_LOCKFILE_BYTES {
        return Err(LockError::TooLarge {
            path: display,
            limit: MAX_LOCKFILE_BYTES,
        });
    }
    let mut bytes = Vec::new();
    file.take(MAX_LOCKFILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|source| LockError::Io {
            path: display.clone(),
            source,
        })?;
    if bytes.len() as u64 > MAX_LOCKFILE_BYTES {
        return Err(LockError::TooLarge {
            path: display,
            limit: MAX_LOCKFILE_BYTES,
        });
    }
    let body = String::from_utf8(bytes)
        .map_err(|_| LockError::Malformed("lockfile is not valid UTF-8".to_string()))?;
    let contents = parse(format, &body)?;
    Ok((contents, body))
}

/// Flattens the `packages` map into name/version pairs, dropping workspace
/// links (they have no version and point at local directories).
pub fn parse_npm(body: &str) -> Result<LockContents, LockError> {
    let lockfile: RawLockfile =
        serde_json::from_str(body).map_err(|error| LockError::Malformed(error.to_string()))?;

    if lockfile.lockfile_version < 2 {
        return Err(LockError::UnsupportedVersion(lockfile.lockfile_version));
    }
    if lockfile.packages.is_empty() {
        return Err(LockError::Malformed(
            "lockfile has no `packages` map; regenerate it with npm 7 or newer".to_string(),
        ));
    }

    let mut packages: Vec<LockedPackage> = Vec::new();
    let mut skipped = Vec::new();
    let mut notes = Vec::new();
    let mut sources = BTreeMap::new();
    for (path, entry) in lockfile.packages {
        if !path.contains("node_modules/") || entry.link {
            continue;
        }
        let Some(version) = entry.version else {
            skipped.push((path.clone(), "lock entry has no version".to_string()));
            continue;
        };
        // A git, file, link, or workspace dependency is not on the registry;
        // auditing its name there would inspect a different package.
        let resolved = entry.resolved.as_deref().unwrap_or_default();
        if ["git+", "file:", "link:", "workspace:"]
            .iter()
            .any(|prefix| resolved.starts_with(prefix))
        {
            notes.push(format!("non-registry dependency not audited: {path}"));
            continue;
        }
        // Aliases (`"x": "npm:real-pkg@1"`) key the path by the alias but
        // record the real package in `name`; auditing the alias would 404.
        let name = entry
            .name
            .filter(|name| !name.is_empty())
            .unwrap_or_else(|| {
                path.rsplit("node_modules/")
                    .next()
                    .unwrap_or_default()
                    .to_string()
            });
        if name.is_empty() {
            skipped.push((path.clone(), "lock entry has no package name".to_string()));
            continue;
        }
        // `name` is metadata; the tarball URL is what npm installs. When they
        // disagree, auditing `name` would vet a package the lockfile does not
        // install.
        if let Some(tarball) = tarball_name(resolved, &version) {
            let short = name.rsplit('/').next().unwrap_or(&name);
            if tarball != short {
                skipped.push((
                    path.clone(),
                    format!("resolved tarball names '{tarball}', not '{name}'"),
                ));
                continue;
            }
        }
        let integrity = entry.integrity.as_deref().unwrap_or_default();
        sources.insert(
            (name.clone(), version.clone()),
            format!("{resolved}\n{integrity}"),
        );
        packages.push(LockedPackage::new(name, version).with_hashes(sri_hashes(integrity)));
    }
    let mut contents = finish_with_notes(packages, skipped, notes);
    contents.sources = sources;
    Ok(contents)
}

/// The package name in an npm tarball URL, `.../@scope/name/-/name-1.2.3.tgz`.
/// `None` when the URL is not a tarball this parser can name.
fn tarball_name(resolved: &str, version: &str) -> Option<String> {
    let path = resolved.split(['?', '#']).next()?;
    let file = path.rsplit('/').next()?;
    let stem = file.strip_suffix(".tgz")?;
    stem.strip_suffix(&format!("-{version}"))
        .filter(|name| !name.is_empty())
        .map(str::to_string)
}

/// Packages present now that the base revision did not have. A version bump
/// counts as new: the new tarball has not been reviewed.
pub fn added(current: &[LockedPackage], base: &[LockedPackage]) -> Vec<LockedPackage> {
    added_with_sources(current, &BTreeMap::new(), base, &BTreeMap::new())
}

/// `added` plus tarball provenance: a same-version entry whose resolved URL or
/// integrity changed is new bytes and must be reviewed again.
pub fn added_with_sources(
    current: &[LockedPackage],
    current_sources: &BTreeMap<(String, String), String>,
    base: &[LockedPackage],
    base_sources: &BTreeMap<(String, String), String>,
) -> Vec<LockedPackage> {
    // `contains` on a Vec made this O(n*m); a lock diff over two thousand
    // packages is quadratic for no reason.
    let known: std::collections::HashSet<&LockedPackage> = base.iter().collect();
    let mut added: Vec<LockedPackage> = current
        .iter()
        .filter(|package| {
            if !known.contains(*package) {
                return true;
            }
            let key = (package.name.clone(), package.version.clone());
            match (current_sources.get(&key), base_sources.get(&key)) {
                (Some(current), Some(base)) => current != base,
                _ => false,
            }
        })
        .cloned()
        .collect();
    added.sort();
    added
}

/// Walks up from `start` looking for any supported lockfile. Within one
/// directory the [`LOCKFILES`] order decides (npm first), and a
/// `*requirements*.txt` file comes after the named lockfiles.
pub fn nearest(start: &Path) -> Option<std::path::PathBuf> {
    let start = start.canonicalize().ok()?;
    for directory in start.ancestors() {
        for (name, _) in LOCKFILES {
            let candidate = directory.join(name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
        if let Ok(entries) = std::fs::read_dir(directory) {
            let mut requirements: Vec<std::path::PathBuf> = entries
                .filter_map(Result::ok)
                .map(|entry| entry.path())
                .filter(|path| path.is_file())
                .filter(|path| {
                    path.file_name()
                        .and_then(|name| name.to_str())
                        .is_some_and(|name| name.ends_with(".txt") && name.contains("requirement"))
                })
                .collect();
            requirements.sort();
            if let Some(first) = requirements.into_iter().next() {
                return Some(first);
            }
        }
    }
    None
}

/// The default base for `lock`: the repository's `origin/HEAD` (for example
/// `origin/main`) when a clone knows it, otherwise `HEAD`. Hard-coding `main`
/// made the default fail on every `master`/`trunk` repository.
pub fn default_base(lockfile: &Path) -> String {
    let directory = lockfile
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    git(
        directory,
        &["symbolic-ref", "--short", "refs/remotes/origin/HEAD"],
    )
    .ok()
    .map(|name| name.trim().to_string())
    .filter(|name| !name.is_empty())
    .unwrap_or_else(|| "HEAD".to_string())
}

/// Reads the same lockfile at a git revision, so the diff needs no second
/// working tree.
pub fn at_ref(lockfile: &Path, git_ref: &str) -> Result<LockContents, LockError> {
    if git_ref.is_empty() || git_ref.starts_with('-') {
        return Err(LockError::Git(format!(
            "refusing ref '{git_ref}': a ref must not be empty or start with '-'"
        )));
    }
    let format = detect(lockfile)?;
    // `Path::new("package-lock.json").parent()` is `Some("")`, which git
    // rejects as a working directory.
    let directory = lockfile
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if !ref_exists(directory, git_ref)? {
        return Err(LockError::MissingRef(git_ref.to_string()));
    }
    let root = git(directory, &["rev-parse", "--show-toplevel"])?;
    // Canonicalize the root too: `git rev-parse` may print a Windows short
    // path (`RUNNER~1`) or a macOS `/var` alias, while canonicalize resolves
    // both to the same long/symlink-free form as the lockfile.
    let root = Path::new(root.trim())
        .canonicalize()
        .map_err(|source| LockError::Io {
            path: root.trim().to_string(),
            source,
        })?;
    let absolute = lockfile.canonicalize().map_err(|source| LockError::Io {
        path: lockfile.display().to_string(),
        source,
    })?;
    let relative = absolute
        .strip_prefix(&root)
        .map_err(|_| LockError::NotInRepository(lockfile.display().to_string()))?;

    let object = format!("{git_ref}:{}", git_path(relative));
    let blob = git_with_limit(
        directory,
        &["show", "--end-of-options", &object],
        MAX_LOCKFILE_BYTES,
    )?;
    parse(format, &blob).map_err(|error| match error {
        LockError::Io { source, .. } => LockError::Io {
            path: object,
            source,
        },
        other => other,
    })
}

/// Git object paths always use `/`, on every platform.
fn git_path(path: &Path) -> String {
    path.components()
        .filter_map(|component| match component {
            std::path::Component::Normal(part) => Some(part.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("/")
}

/// Whether `name` resolves to a commit in `directory`. Distinguishes a missing
/// base ref (exit 3 with advice) from a broken git invocation.
fn ref_exists(directory: &Path, name: &str) -> Result<bool, LockError> {
    let mut command = Command::new("git");
    command
        .args([
            "rev-parse",
            "--verify",
            "--quiet",
            "--end-of-options",
            &format!("{name}^{{commit}}"),
        ])
        .current_dir(directory);
    for variable in GIT_ENV_TO_CLEAR {
        command.env_remove(variable);
    }
    let output = command
        .output()
        .map_err(|error| LockError::Git(format!("could not run git: {error}")))?;
    if output.status.success() {
        return Ok(true);
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    if stderr.contains("not a git repository") {
        return Err(LockError::NotInRepository(directory.display().to_string()));
    }
    Ok(false)
}

/// Repo-pointer variables a surrounding git process (a hook exports
/// `GIT_DIR`) would otherwise let override discovery from `directory`.
const GIT_ENV_TO_CLEAR: &[&str] = &[
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_COMMON_DIR",
    "GIT_DIR",
    "GIT_INDEX_FILE",
    "GIT_NAMESPACE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_PREFIX",
    "GIT_WORK_TREE",
];

fn git(directory: &Path, args: &[&str]) -> Result<String, LockError> {
    let mut command = Command::new("git");
    command.args(args).current_dir(directory);
    for variable in GIT_ENV_TO_CLEAR {
        command.env_remove(variable);
    }
    let output = command
        .output()
        .map_err(|error| LockError::Git(format!("could not run git: {error}")))?;
    if !output.status.success() {
        let message = String::from_utf8_lossy(&output.stderr).trim().to_string();
        if message.contains("not a git repository") {
            return Err(LockError::NotInRepository(directory.display().to_string()));
        }
        return Err(LockError::Git(if message.is_empty() {
            format!("git {} exited with {}", args.join(" "), output.status)
        } else {
            message
        }));
    }
    String::from_utf8(output.stdout)
        .map_err(|error| LockError::Git(format!("git printed non-UTF-8 output: {error}")))
}

/// Read a git command's stdout with a byte cap. Unlike `Command::output()`,
/// a huge blob at a historical ref cannot make dep-vet allocate unbounded
/// memory; the child is killed once it passes the cap.
fn git_with_limit(directory: &Path, args: &[&str], limit: u64) -> Result<String, LockError> {
    use std::process::Stdio;
    let mut command = Command::new("git");
    command
        .args(args)
        .current_dir(directory)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for variable in GIT_ENV_TO_CLEAR {
        command.env_remove(variable);
    }
    let mut child = command
        .spawn()
        .map_err(|error| LockError::Git(format!("could not run git: {error}")))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| LockError::Git("could not read git stdout".to_string()))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| LockError::Git("could not read git stderr".to_string()))?;
    let stdout_handle = std::thread::spawn(move || {
        let mut bytes = Vec::new();
        let _ = stdout.take(limit.saturating_add(1)).read_to_end(&mut bytes);
        bytes
    });
    let stderr_handle = std::thread::spawn(move || {
        let mut kept = Vec::new();
        let mut buffer = [0u8; 4096];
        let mut reader = stderr;
        loop {
            match reader.read(&mut buffer) {
                Ok(0) | Err(_) => break,
                Ok(count) => {
                    if kept.len() < 64 * 1024 {
                        let take = count.min(64 * 1024 - kept.len());
                        kept.extend_from_slice(&buffer[..take]);
                    }
                }
            }
        }
        String::from_utf8_lossy(&kept).into_owned()
    });
    let stdout = stdout_handle.join().unwrap_or_default();
    if stdout.len() as u64 > limit {
        let _ = child.kill();
        let _ = child.wait();
        let _ = stderr_handle.join();
        return Err(LockError::TooLarge {
            path: args.last().copied().unwrap_or("git output").to_string(),
            limit,
        });
    }
    let status = child
        .wait()
        .map_err(|error| LockError::Git(format!("git wait failed: {error}")))?;
    let stderr = stderr_handle.join().unwrap_or_default();
    if !status.success() {
        let message = stderr.trim().to_string();
        if message.contains("not a git repository") {
            return Err(LockError::NotInRepository(directory.display().to_string()));
        }
        return Err(LockError::Git(if message.is_empty() {
            format!("git {} exited with {}", args.join(" "), status)
        } else {
            message
        }));
    }
    String::from_utf8(stdout)
        .map_err(|error| LockError::Git(format!("git printed non-UTF-8 output: {error}")))
}

#[cfg(test)]
mod path_tests {
    use super::{at_ref, git_path};
    use std::path::Path;
    use std::process::Command;

    fn git_command(directory: &Path) -> Command {
        let mut command = Command::new("git");
        command.current_dir(directory);
        for variable in super::GIT_ENV_TO_CLEAR {
            command.env_remove(variable);
        }
        command
    }

    fn git(directory: &Path, args: &[&str]) {
        let status = git_command(directory)
            .args(args)
            .status()
            .expect("git must be installed");
        assert!(status.success(), "git {args:?} failed");
    }

    #[test]
    fn at_ref_reads_a_nested_lockfile_on_every_platform() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        git(root, &["init", "-q"]);
        std::fs::create_dir_all(root.join("apps/web")).unwrap();
        std::fs::write(
            root.join("apps/web/package-lock.json"),
            r#"{"lockfileVersion":3,"packages":{"":{"name":"app"},"node_modules/a":{"version":"1.0.0"}}}"#,
        )
        .unwrap();
        git(root, &["add", "."]);
        git(
            root,
            &[
                "-c",
                "user.email=test@example.test",
                "-c",
                "user.name=test",
                "commit",
                "-qm",
                "fixture",
            ],
        );

        let contents =
            at_ref(&root.join("apps/web/package-lock.json"), "HEAD").expect("nested lockfile");
        assert!(
            contents
                .packages
                .iter()
                .any(|package| package.name == "a" && package.version == "1.0.0"),
            "{:?}",
            contents.packages
        );
    }

    #[test]
    fn a_ref_that_looks_like_a_flag_is_refused() {
        let directory = tempfile::tempdir().unwrap();
        let status = git_command(directory.path())
            .args(["init", "-q"])
            .status()
            .unwrap();
        assert!(status.success());
        let error = at_ref(
            &directory.path().join("package-lock.json"),
            "--upload-pack=x",
        )
        .unwrap_err();
        assert!(error.to_string().contains("refusing ref"), "{error}");
    }

    #[test]
    fn git_show_with_a_small_limit_refuses_an_oversized_blob() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        git(root, &["init", "-q"]);
        let body = format!(
            r#"{{"lockfileVersion":3,"packages":{{"":{{"name":"app"}},"node_modules/a":{{"version":"1.0.0"}}}},"padding":"{}"}}"#,
            "x".repeat(2048)
        );
        std::fs::write(root.join("package-lock.json"), &body).unwrap();
        git(root, &["add", "."]);
        git(
            root,
            &[
                "-c",
                "user.email=test@example.test",
                "-c",
                "user.name=test",
                "commit",
                "-qm",
                "fixture",
            ],
        );
        let error = super::git_with_limit(
            root,
            &["show", "--end-of-options", "HEAD:package-lock.json"],
            128,
        )
        .unwrap_err();
        assert!(
            matches!(error, super::LockError::TooLarge { limit: 128, .. }),
            "expected a bounded TooLarge error, got {error:?}"
        );
        let body = super::git_with_limit(
            root,
            &["show", "--end-of-options", "HEAD:package-lock.json"],
            4096,
        )
        .unwrap();
        assert!(body.contains("node_modules/a"));
    }

    #[test]
    fn git_object_paths_use_forward_slashes() {
        assert_eq!(
            git_path(Path::new("package-lock.json")),
            "package-lock.json"
        );
        assert_eq!(
            git_path(Path::new("apps/web/package-lock.json")),
            "apps/web/package-lock.json"
        );
        assert!(!git_path(Path::new("apps/web/package-lock.json")).contains('\\'));
    }
}

#[derive(Debug, Deserialize)]
struct RawLockfile {
    #[serde(rename = "lockfileVersion", default)]
    lockfile_version: u32,
    #[serde(default)]
    packages: BTreeMap<String, Entry>,
}

#[derive(Debug, Deserialize)]
struct Entry {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    version: Option<String>,
    #[serde(default)]
    link: bool,
    #[serde(default)]
    resolved: Option<String>,
    #[serde(default)]
    integrity: Option<String>,
}

fn parse_bun(body: &str) -> Result<LockContents, LockError> {
    let cleaned = strip_jsonc(body);
    let root: serde_json::Value =
        serde_json::from_str(&cleaned).map_err(|error| LockError::Malformed(error.to_string()))?;
    let packages = root
        .get("packages")
        .and_then(serde_json::Value::as_object)
        .ok_or_else(|| LockError::Malformed("bun.lock has no `packages` map".to_string()))?;

    let mut collected = Vec::new();
    let mut skipped = Vec::new();
    let mut notes = Vec::new();
    for value in packages.values() {
        let tuple = value.as_array();
        // The bun tuple is [resolution, registry, metadata, integrity, ...];
        // index 3 is the SRI string when the package came with one.
        let hashes = tuple
            .and_then(|tuple| tuple.get(3))
            .and_then(serde_json::Value::as_str)
            .map(sri_hashes)
            .unwrap_or_default();
        let Some(field) = tuple
            .and_then(|tuple| tuple.first())
            .and_then(serde_json::Value::as_str)
        else {
            skipped.push((
                value.to_string(),
                "unreadable bun package entry".to_string(),
            ));
            continue;
        };
        if [
            "git+",
            "git:",
            "github:",
            "file:",
            "folder:",
            "link:",
            "workspace:",
        ]
        .iter()
        .any(|marker| field.contains(marker))
        {
            notes.push(format!("non-registry dependency not audited: {field}"));
            continue;
        }
        match field.rsplit_once('@') {
            Some((name, version)) if !name.is_empty() && !version.is_empty() => {
                collected.push(LockedPackage::new(name, version).with_hashes(hashes));
            }
            _ => skipped.push((
                field.to_string(),
                "unreadable bun package entry".to_string(),
            )),
        }
    }

    Ok(finish_with_notes(collected, skipped, notes))
}

/// bun.lock is JSON with comments and trailing commas.
pub(crate) fn strip_jsonc(input: &str) -> String {
    let mut without_comments = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    let mut in_string = false;
    let mut escaped = false;
    while let Some(ch) = chars.next() {
        if in_string {
            without_comments.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_string = false;
            }
            continue;
        }
        match ch {
            '"' => {
                in_string = true;
                without_comments.push(ch);
            }
            '/' if chars.peek() == Some(&'/') => {
                chars.next();
                for next in chars.by_ref() {
                    if next == '\n' {
                        without_comments.push('\n');
                        break;
                    }
                }
            }
            '/' if chars.peek() == Some(&'*') => {
                chars.next();
                let mut previous = '\0';
                for next in chars.by_ref() {
                    if previous == '*' && next == '/' {
                        break;
                    }
                    previous = next;
                }
            }
            _ => without_comments.push(ch),
        }
    }

    let chars: Vec<char> = without_comments.chars().collect();
    let mut cleaned = String::with_capacity(without_comments.len());
    let mut in_string = false;
    let mut escaped = false;
    for (position, &ch) in chars.iter().enumerate() {
        if in_string {
            cleaned.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_string = false;
            }
            continue;
        }
        if ch == '"' {
            in_string = true;
            cleaned.push(ch);
            continue;
        }
        if ch == ',' {
            let next = chars[position + 1..]
                .iter()
                .find(|candidate| !candidate.is_whitespace());
            if matches!(next, Some('}') | Some(']')) {
                continue;
            }
        }
        cleaned.push(ch);
    }
    cleaned
}

fn parse_deno(body: &str) -> Result<LockContents, LockError> {
    let lockfile: DenoLock =
        serde_json::from_str(body).map_err(|error| LockError::Malformed(error.to_string()))?;
    let mut packages = Vec::new();
    let mut skipped = Vec::new();

    for (key, entry) in &lockfile.npm {
        match key.rsplit_once('@') {
            Some((name, version)) if !name.is_empty() && !version.is_empty() => {
                packages.push(LockedPackage::new(name, version).with_hashes(entry_hashes(entry)));
            }
            _ => skipped.push((key.clone(), "unreadable deno npm entry".to_string())),
        }
    }

    let mut jsr_packages = Vec::new();
    for (key, entry) in &lockfile.jsr {
        match key.rsplit_once('@') {
            Some((name, version)) if name.starts_with('@') && !version.is_empty() => {
                jsr_packages
                    .push(LockedPackage::new(name, version).with_hashes(entry_hashes(entry)));
            }
            _ => skipped.push((key.clone(), "unreadable deno jsr entry".to_string())),
        }
    }

    let mut contents = finish(packages, skipped);
    contents.jsr = sorted_and_merged(jsr_packages);
    Ok(contents)
}

/// A deno.lock entry's `integrity` string, as SRI hashes.
fn entry_hashes(entry: &serde_json::Value) -> Vec<LockHash> {
    entry
        .get("integrity")
        .and_then(serde_json::Value::as_str)
        .map(sri_hashes)
        .unwrap_or_default()
}

/// pnpm lockfiles are YAML, but only one section matters: the top-level
/// `packages` mapping. Reading its keys line by line avoids a YAML dependency
/// (and the unmaintained `unsafe-libyaml` it drags in).
fn parse_pnpm(body: &str) -> Result<LockContents, LockError> {
    let mut packages: Vec<LockedPackage> = Vec::new();
    let mut skipped = Vec::new();
    let mut in_packages = false;
    // The entry nested lines belong to, so a `resolution.integrity` can be
    // attached to the package above it.
    let mut current: Option<usize> = None;

    for raw in body.lines() {
        let line = raw.trim_end();
        if line.is_empty() || line.trim_start().starts_with('#') {
            continue;
        }
        if !line.starts_with(' ') {
            in_packages = line == "packages:";
            current = None;
            continue;
        }
        if !in_packages {
            continue;
        }
        let indent = line.chars().take_while(|ch| *ch == ' ').count();
        // Only direct children of `packages:` are entries; nested keys are
        // resolution details.
        if indent == 2 {
            let Some((key, rest)) = line[2..].split_once(':') else {
                current = None;
                continue;
            };
            let key = key.trim_matches(['"', '\''].as_slice());
            match split_pnpm_key(key) {
                Some((name, version)) => {
                    // v9 sometimes writes the whole resolution inline:
                    // `pkg@1: {resolution: {integrity: sha512-...}}`.
                    let hashes = pnpm_integrity(rest).map(sri_hashes).unwrap_or_default();
                    packages.push(LockedPackage::new(name, version).with_hashes(hashes));
                    current = Some(packages.len() - 1);
                }
                None => {
                    skipped.push((key.to_string(), "unrecognized pnpm package key".to_string()));
                    current = None;
                }
            }
            continue;
        }
        if let (Some(index), Some(integrity)) = (current, pnpm_integrity(line)) {
            let hashes = sri_hashes(integrity);
            if let Some(package) = packages.get_mut(index) {
                package.hashes.extend(hashes);
                package.hashes.sort();
                package.hashes.dedup();
            }
        }
    }

    Ok(finish(packages, skipped))
}

/// The SRI value after `integrity:` on a pnpm line, inline (`{integrity: x}`)
/// or nested (`integrity: x`). Quoting and the closing brace are stripped.
fn pnpm_integrity(line: &str) -> Option<&str> {
    let (_, rest) = line.split_once("integrity:")?;
    let rest = rest.trim();
    let rest = rest.trim_end_matches([',', '}']).trim();
    let rest = rest.trim_matches(['"', '\'']);
    (!rest.is_empty()).then_some(rest)
}

/// pnpm v9 keys look like `name@1.2.3`, v6 like `/name@1.2.3`, v5 like
/// `/name/1.2.3`; peer suffixes are appended as `(peer@1.0.0)`.
fn split_pnpm_key(key: &str) -> Option<(String, String)> {
    let key = key.trim_start_matches('/');
    let key = key.split('(').next().unwrap_or(key);
    if let Some((name, version)) = key.rsplit_once('@')
        && !name.is_empty()
        && starts_like_version(version)
        && (name.starts_with('@') && name.matches('/').count() == 1
            || !name.starts_with('@') && !name.contains('/'))
    {
        return Some((name.to_string(), version.to_string()));
    }
    let (name, raw_version) = key.rsplit_once('/')?;
    // pnpm v5 appends peer suffixes with `_` to the version; v6/v9 use `(...)`.
    let version = raw_version.split('_').next().unwrap_or(raw_version);
    (starts_like_version(version)).then(|| (name.to_string(), version.to_string()))
}

fn starts_like_version(candidate: &str) -> bool {
    candidate
        .chars()
        .next()
        .is_some_and(|first| first.is_ascii_digit())
}

fn parse_yarn(body: &str) -> LockContents {
    let lines: Vec<&str> = body.lines().collect();
    let mut packages = Vec::new();
    let mut skipped = Vec::new();
    let mut notes = Vec::new();
    let mut index = 0;

    while index < lines.len() {
        let line = lines[index];
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || line.starts_with([' ', '\t']) {
            index += 1;
            continue;
        }
        let Some(header) = line.trim_end().strip_suffix(':') else {
            index += 1;
            continue;
        };
        let selector = header
            .split(',')
            .next()
            .unwrap_or(header)
            .trim()
            .trim_matches('"')
            .to_string();

        let mut version = None;
        let mut hashes = Vec::new();
        let mut cursor = index + 1;
        while cursor < lines.len() && lines[cursor].starts_with([' ', '\t']) {
            let field = lines[cursor].trim();
            if let Some(rest) = field
                .strip_prefix("version ")
                .or_else(|| field.strip_prefix("version:"))
            {
                version = Some(rest.trim().trim_matches('"').to_string());
            } else if let Some(rest) = field
                .strip_prefix("integrity ")
                .or_else(|| field.strip_prefix("integrity:"))
            {
                hashes.extend(sri_hashes(rest.trim().trim_matches('"')));
            }
            cursor += 1;
        }
        index = cursor;

        let Some(version) = version else {
            skipped.push((selector, "yarn entry without a version".to_string()));
            continue;
        };
        if [
            "git+",
            "git:",
            "@file:",
            "@link:",
            "@workspace:",
            "@github:",
            "@https:",
            "@http:",
        ]
        .iter()
        .any(|marker| selector.contains(marker))
        {
            notes.push(format!("non-registry dependency not audited: {selector}"));
            continue;
        }
        // Yarn Berry workspace packages are links to local sources.
        if version.starts_with("0.0.0-use.local") {
            continue;
        }
        // Yarn Berry records its own format version here; it is not a package.
        if selector == "__metadata" {
            continue;
        }
        match yarn_package_name(&selector) {
            Some(name) => {
                packages.push(LockedPackage::new(name, version).with_hashes(hashes));
            }
            None => skipped.push((selector, "unreadable yarn selector".to_string())),
        }
    }

    finish_with_notes(packages, skipped, notes)
}

/// Split a Yarn descriptor into its declared name and range.
fn split_yarn_descriptor(raw: &str) -> Option<(String, String)> {
    let raw = raw.trim().trim_matches('"');
    if let Some(rest) = raw.strip_prefix('@') {
        let slash = rest.find('/')?;
        let after = &rest[slash + 1..];
        let at = after.find('@')?;
        let name = &raw[..1 + slash + 1 + at];
        let range = &after[at + 1..];
        return (!name.is_empty() && !range.is_empty())
            .then(|| (name.to_string(), range.to_string()));
    }
    let at = raw.find('@')?;
    let name = &raw[..at];
    let range = &raw[at + 1..];
    (!name.is_empty() && !range.is_empty()).then(|| (name.to_string(), range.to_string()))
}

/// The registry package name in a Yarn descriptor. Yarn `npm:` aliases
/// (`@alias/pkg@npm:@real/pkg@^1`) resolve to the installed package, not the
/// alias key; `patch:` keeps the patched package name.
pub(crate) fn yarn_package_name(selector: &str) -> Option<String> {
    let (alias, range) = split_yarn_descriptor(selector)?;
    if let Some(target) = range.strip_prefix("npm:")
        && let Some((real, _)) = split_yarn_descriptor(target)
    {
        return Some(real);
    }
    Some(alias)
}

/// Bundler writes `GEM` specs as `    name (version)` with nested dependencies
/// indented further. Only remote `GEM` entries are auditable; `PATH` and `GIT`
/// sections are local sources.
fn parse_gemfile(body: &str) -> LockContents {
    let mut packages: Vec<LockedPackage> = Vec::new();
    let mut skipped = Vec::new();
    let mut section = "";
    // Bundler >= 2.5 writes a CHECKSUMS section after the specs.
    let mut checksums: BTreeMap<(String, String), Vec<LockHash>> = BTreeMap::new();

    for raw in body.lines() {
        let line = raw.trim_end();
        if line.is_empty() {
            continue;
        }
        if !line.starts_with(' ') {
            section = line.trim();
            continue;
        }
        if section == "CHECKSUMS" {
            if let Some((key, hashes)) = gemfile_checksum(line.trim()) {
                checksums.entry(key).or_default().extend(hashes);
            }
            continue;
        }
        if section != "GEM" {
            continue;
        }
        let indent = line.chars().take_while(|ch| *ch == ' ').count();
        if indent != 4 {
            continue;
        }
        let entry = line.trim();
        let Some((name, rest)) = entry.split_once(" (") else {
            skipped.push((entry.to_string(), "unreadable Gemfile summary".to_string()));
            continue;
        };
        let Some(version) = rest.strip_suffix(')') else {
            skipped.push((entry.to_string(), "unreadable Gemfile summary".to_string()));
            continue;
        };
        if name.is_empty() || version.is_empty() {
            skipped.push((entry.to_string(), "unreadable Gemfile summary".to_string()));
        } else {
            packages.push(LockedPackage::new(name, version));
        }
    }
    for package in &mut packages {
        if let Some(hashes) = checksums.get(&(package.name.clone(), package.version.clone())) {
            package.hashes.extend(hashes.iter().cloned());
            package.hashes.sort();
            package.hashes.dedup();
        }
    }

    finish(packages, skipped)
}

/// One CHECKSUMS line: `rack (3.0.0) sha256=<hex>`. The label is the same
/// name and platform-suffixed version the GEM spec uses.
fn gemfile_checksum(line: &str) -> Option<((String, String), Vec<LockHash>)> {
    let (name, rest) = line.split_once(" (")?;
    let (version, digests) = rest.split_once(')')?;
    if name.trim().is_empty() || version.trim().is_empty() {
        return None;
    }
    let hashes = digests
        .split_whitespace()
        .filter_map(|token| token.split_once('='))
        .filter_map(|(algorithm, digest)| hex_hash(algorithm, digest))
        .collect();
    Some((
        (name.trim().to_string(), version.trim().to_string()),
        hashes,
    ))
}

/// Legacy NuGet `packages.config` is a small XML file whose auditable content
/// is one `<package id="..." version="..." />` element per line.
fn parse_packages_config(body: &str) -> LockContents {
    let mut packages = Vec::new();
    let mut skipped = Vec::new();

    for raw in body.lines() {
        let line = raw.trim();
        if !line.starts_with("<package ") {
            continue;
        }
        match (attribute(line, "id"), attribute(line, "version")) {
            (Some(name), Some(version)) if !name.is_empty() && !version.is_empty() => {
                packages.push(LockedPackage::new(name, version));
            }
            (Some(name), _) if !name.is_empty() => {
                skipped.push((name, "package element without a version".to_string()))
            }
            _ => skipped.push((
                line.to_string(),
                "package element without an id".to_string(),
            )),
        }
    }

    finish(packages, skipped)
}

/// Reads `name="value"` or `name='value'` from a single XML start tag. This is
/// deliberately not an XML parser: packages.config has one flat element type.
fn attribute(line: &str, name: &str) -> Option<String> {
    let needle = format!("{name}=");
    // Require a tag boundary, or `developmentDependency="true"` would look
    // like an `id` attribute.
    let mut search = 0;
    let start = loop {
        let found = line.get(search..)?.find(&needle)? + search;
        let boundary = line[..found]
            .chars()
            .next_back()
            .is_none_or(|before| before.is_whitespace() || before == '<');
        if boundary {
            break found + needle.len();
        }
        search = found + needle.len();
    };
    let rest = line.get(start..)?;
    let quote = rest.chars().next()?;
    if quote != '"' && quote != '\'' {
        return None;
    }
    let value = rest.get(1..)?;
    let end = value.find(quote)?;
    Some(value[..end].to_string())
}

/// Pipfile.lock stores `default` and `develop` tables whose entries hold a
/// pinned `version` (`==1.2.3`) or a non-registry reference (path, git, URL).
fn parse_pipfile(body: &str) -> Result<LockContents, LockError> {
    let lockfile: PipfileLock =
        serde_json::from_str(body).map_err(|error| LockError::Malformed(error.to_string()))?;
    let mut packages = Vec::new();
    let mut skipped = Vec::new();

    let entries = lockfile
        .default
        .into_iter()
        .chain(lockfile.develop)
        .collect::<Vec<_>>();

    for (name, entry) in entries {
        let PipfileEntry {
            version: raw,
            hashes,
        } = entry;
        let hashes: Vec<LockHash> = hashes.iter().flat_map(|hash| any_hash(hash)).collect();
        let Some(raw) = raw else {
            skipped.push((name, "not a registry version".to_string()));
            continue;
        };
        let version = raw.trim().trim_start_matches("==").trim();
        if version.is_empty() || version == "*" || !version.chars().all(lock_version_char) {
            skipped.push((name, "not a registry version".to_string()));
        } else {
            packages.push(LockedPackage::new(name, version).with_hashes(hashes));
        }
    }

    Ok(finish(packages, skipped))
}

fn lock_version_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '+' | '!')
}

/// Gradle's dependency lockfile is `group:artifact:version=configurations` per
/// line. The `empty=` line lists configurations with no dependencies, and the
/// header is comments.
fn parse_gradle(body: &str) -> LockContents {
    let mut packages = Vec::new();
    let mut skipped = Vec::new();

    for raw in body.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((coordinates, _configurations)) = line.split_once('=') else {
            skipped.push((line.to_string(), "unreadable Gradle lock line".to_string()));
            continue;
        };
        if coordinates == "empty" {
            continue;
        }
        let mut parts = coordinates.split(':');
        match (parts.next(), parts.next(), parts.next(), parts.next()) {
            (Some(group), Some(artifact), Some(version), None)
                if !group.is_empty() && !artifact.is_empty() && !version.is_empty() =>
            {
                packages.push(LockedPackage::new(format!("{group}:{artifact}"), version));
            }
            _ => skipped.push((
                coordinates.to_string(),
                "unreadable Gradle coordinates".to_string(),
            )),
        }
    }

    finish(packages, skipped)
}

/// Parses `mvn dependency:tree -DoutputFile=<file>` output (or the same text
/// copied from the log). Maven already resolved versions, so this never guesses
/// a range: the coordinate printed is the version that would be installed.
fn parse_maven_tree(body: &str) -> Result<LockContents, LockError> {
    let mut packages = Vec::new();
    let mut skipped = Vec::new();
    let mut root_seen = false;

    for raw in body.lines() {
        let line = raw
            .trim_end()
            .strip_prefix("[INFO] ")
            .or_else(|| raw.trim_end().strip_prefix("[WARNING] "))
            .unwrap_or(raw.trim_end());
        let line = line.trim();
        if line.is_empty()
            || line.starts_with("---")
            || line.starts_with("BUILD ")
            || line.starts_with("Total time")
            || line.starts_with("Finished at")
            || line.starts_with("[ERROR]")
        {
            continue;
        }
        let is_dependency = line.contains("+- ") || line.contains("\\- ");
        if !is_dependency {
            // The first coordinate without a tree marker is the project itself.
            if !root_seen && coordinate(line).is_some() {
                root_seen = true;
            }
            // Anything else is log chatter; ignore it, never invent a package.
            continue;
        }
        let coordinate_text = line
            .split_once("+- ")
            .or_else(|| line.split_once("\\- "))
            .map(|(_, rest)| rest.trim())
            .unwrap_or(line);
        match coordinate(coordinate_text) {
            Some((name, version)) => packages.push(LockedPackage::new(name, version)),
            None => skipped.push((
                coordinate_text.to_string(),
                "unreadable Maven dependency line".to_string(),
            )),
        }
    }

    if packages.is_empty() && skipped.is_empty() {
        skipped.push((
            "maven-tree.txt".to_string(),
            "no Maven coordinates found; run `mvn dependency:tree -DoutputFile=maven-tree.txt`"
                .to_string(),
        ));
    }
    Ok(finish(packages, skipped))
}

/// `group:artifact:type[:classifier]:version[:scope]`, with Maven's trailing
/// `(version managed from ...)` / `(optional)` annotations removed.
fn coordinate(line: &str) -> Option<(String, String)> {
    let line = line.split(" (").next().unwrap_or(line).trim();
    let parts: Vec<&str> = line.split(':').collect();
    let version_index = match parts.len() {
        4 => 3,
        5 if parts[3].starts_with(|character: char| character.is_ascii_digit()) => 3,
        5 => 4,
        6.. => 4,
        _ => return None,
    };
    let (group, artifact, version) = (parts[0], parts[1], parts[version_index]);
    if group.is_empty()
        || artifact.is_empty()
        || version.is_empty()
        || !group.chars().any(|c| c.is_ascii_alphanumeric())
    {
        return None;
    }
    Some((format!("{group}:{artifact}"), version.to_string()))
}

fn parse_composer_lock(body: &str) -> Result<LockContents, LockError> {
    let lockfile: ComposerLock =
        serde_json::from_str(body).map_err(|error| LockError::Malformed(error.to_string()))?;
    let mut packages = Vec::new();
    let mut skipped = Vec::new();

    // composer.lock splits production and dev dependencies into two arrays.
    for entry in lockfile.packages.into_iter().chain(lockfile.packages_dev) {
        if entry.name.is_empty() || entry.version.is_empty() {
            skipped.push((
                entry.name,
                "composer entry has no name or version".to_string(),
            ));
            continue;
        }
        let hashes = entry
            .dist
            .as_ref()
            .and_then(|dist| dist.shasum.as_deref())
            .and_then(|shasum| hex_hash("sha1", shasum))
            .into_iter()
            .collect();
        packages.push(LockedPackage::new(entry.name, entry.version).with_hashes(hashes));
    }

    Ok(finish(packages, skipped))
}

fn parse_nuget_lock(body: &str) -> Result<LockContents, LockError> {
    let lockfile: NugetLock =
        serde_json::from_str(body).map_err(|error| LockError::Malformed(error.to_string()))?;
    let mut packages = Vec::new();
    let mut skipped = Vec::new();

    for framework in lockfile.dependencies.values() {
        for (name, entry) in framework {
            if entry.kind.as_deref() == Some("Project") {
                continue;
            }
            match &entry.resolved {
                Some(version) if !version.is_empty() => {
                    let hashes = entry
                        .content_hash
                        .as_deref()
                        .and_then(|content_hash| base64_hash("sha512", content_hash))
                        .into_iter()
                        .collect();
                    packages.push(
                        LockedPackage::new(name.clone(), version.clone()).with_hashes(hashes),
                    );
                }
                _ => skipped.push((name.clone(), "unresolved NuGet dependency".to_string())),
            }
        }
    }

    Ok(finish(packages, skipped))
}

fn parse_pip(body: &str) -> LockContents {
    let mut packages = Vec::new();
    let mut skipped = Vec::new();
    let mut notes = Vec::new();
    // pip-compile writes one requirement across continuations, with the hashes
    // on the following lines: `flask==3.1.0 \` then `--hash=sha256:...`.
    // Join first, then parse, so a dangling continuation cannot vanish or
    // swallow the next requirement.
    let mut logical: Vec<String> = Vec::new();
    let mut continued = String::new();
    for raw in body.lines() {
        let line = raw.split(" #").next().unwrap_or("").trim();
        if let Some(head) = line.strip_suffix('\\') {
            continued.push_str(head.trim_end());
            continued.push(' ');
        } else if continued.is_empty() {
            if !line.is_empty() && !line.starts_with('#') {
                logical.push(line.to_string());
            }
        } else {
            continued.push_str(line);
            logical.push(std::mem::take(&mut continued));
        }
    }
    if !continued.is_empty() {
        skipped.push((
            continued,
            "unterminated line continuation, not auditable".to_string(),
        ));
    }

    for raw_line in &logical {
        // `--hash=` options carry the artifact digests for this requirement.
        // They are read before the options are split off the version.
        let hashes: Vec<LockHash> = raw_line
            .split_whitespace()
            .filter_map(|token| token.strip_prefix("--hash="))
            .flat_map(any_hash)
            .collect();
        // Inline options after a continuation (`flask==3.1.0 --hash=...`)
        // belong to the requirement, not to its version.
        let line = raw_line.split(" --").next().unwrap_or(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        // Options that do not name a package, or whose package is declared
        // elsewhere. Recording them as skipped would make a normal hashed or
        // `-r base.txt` file exit 3 on every run.
        if line.starts_with("--hash=")
            || line.starts_with("-r ")
            || line.starts_with("-c ")
            || line.starts_with("--index-url")
            || line.starts_with("--extra-index-url")
            || line.starts_with("--trusted-host")
            || line.starts_with("--no-index")
            || line.starts_with("--find-links")
        {
            notes.push(line.to_string());
            continue;
        }
        if line.starts_with('-') {
            skipped.push((
                line.to_string(),
                "pip option or editable install, not auditable".to_string(),
            ));
            continue;
        }
        let requirement = line.split(';').next().unwrap_or(line).trim();
        if requirement.contains("://") || requirement.contains(" @ ") {
            skipped.push((line.to_string(), "direct URL requirement".to_string()));
            continue;
        }
        // Extras sit between the name and the version: name[extra]==1.2.3.
        let without_extras = match requirement.find('[') {
            Some(start) => match requirement[start..].find(']') {
                Some(offset) => {
                    let end = start + offset;
                    format!("{}{}", &requirement[..start], &requirement[end + 1..])
                }
                None => {
                    skipped.push((line.to_string(), "malformed extras".to_string()));
                    continue;
                }
            },
            None => requirement.to_string(),
        };
        match without_extras.split_once("==") {
            Some((name, version))
                if !name.trim().is_empty()
                    && !version.trim().is_empty()
                    && !version.contains('*') =>
            {
                packages.push(LockedPackage::new(name.trim(), version.trim()).with_hashes(hashes));
            }
            _ => skipped.push((line.to_string(), "not pinned with ==".to_string())),
        }
    }

    let mut contents = finish(packages, skipped);
    contents.notes = notes;
    contents
}

/// Whether a lockfile's registry URL is PyPI itself. A private index can serve
/// public names, but auditing its name against PyPI would inspect a different
/// package, so anything else is skipped exactly like a private Cargo registry.
fn is_pypi_registry_url(raw: &str) -> bool {
    url::Url::parse(raw)
        .ok()
        .and_then(|url| url.host_str().map(str::to_string))
        .is_some_and(|host| {
            host.eq_ignore_ascii_case("pypi.org") || host.eq_ignore_ascii_case("pypi.python.org")
        })
}

fn parse_poetry(body: &str) -> Result<LockContents, LockError> {
    let lockfile: TomlPackages =
        toml::from_str(body).map_err(|error| LockError::Malformed(error.to_string()))?;
    let mut packages = Vec::new();
    let mut skipped = Vec::new();

    for package in lockfile.package {
        let is_registry = match &package.source {
            None => true,
            // `legacy` is a named index. Only PyPI's own URL is PyPI.
            Some(source) => {
                source
                    .get("type")
                    .and_then(|kind| kind.as_str())
                    .is_some_and(|kind| kind == "legacy")
                    && source
                        .get("url")
                        .and_then(|url| url.as_str())
                        .is_some_and(is_pypi_registry_url)
            }
        };
        if is_registry {
            let hashes = package.hashes();
            packages.push(LockedPackage::new(package.name, package.version).with_hashes(hashes));
        } else {
            skipped.push((
                format!("{}@{}", package.name, package.version),
                "not a PyPI package (git, path, file, or URL source)".to_string(),
            ));
        }
    }
    merge_metadata_hashes(&mut packages, lockfile.metadata.as_ref());

    Ok(finish(packages, skipped))
}

fn parse_uv(body: &str) -> Result<LockContents, LockError> {
    let lockfile: TomlPackages =
        toml::from_str(body).map_err(|error| LockError::Malformed(error.to_string()))?;
    let mut packages = Vec::new();
    let mut skipped = Vec::new();

    for package in lockfile.package {
        let hashes = package.hashes();
        let source = package.source.unwrap_or_default();
        if source.is_empty() {
            packages.push(LockedPackage::new(package.name, package.version).with_hashes(hashes));
        } else if let Some(registry) = source.get("registry").and_then(|value| value.as_str()) {
            if is_pypi_registry_url(registry) {
                packages
                    .push(LockedPackage::new(package.name, package.version).with_hashes(hashes));
            } else {
                skipped.push((
                    format!("{}@{}", package.name, package.version),
                    "private registry, not PyPI".to_string(),
                ));
            }
        } else if source.get("git").is_some() || source.get("url").is_some() {
            skipped.push((
                format!("{}@{}", package.name, package.version),
                "not a PyPI package (git or URL source)".to_string(),
            ));
        }
        // editable/virtual/directory entries are local projects; nothing to audit.
    }
    merge_metadata_hashes(&mut packages, lockfile.metadata.as_ref());

    Ok(finish(packages, skipped))
}

/// Fold any `[metadata.files]` hashes (old Poetry locks) into the packages
/// already collected. uv has no such section, so this is a no-op there.
fn merge_metadata_hashes(packages: &mut [LockedPackage], metadata: Option<&toml::Value>) {
    let Some(files) = metadata
        .and_then(|metadata| metadata.get("files"))
        .and_then(toml::Value::as_table)
    else {
        return;
    };
    for package in packages {
        let Some(value) = files.get(&package.name) else {
            continue;
        };
        let mut hashes = Vec::new();
        toml_hashes(value, &mut hashes);
        package.hashes.extend(hashes);
        package.hashes.sort();
        package.hashes.dedup();
    }
}

/// Every digest in a TOML subtree: a bare `sha256:...` string, a `hash = ...`
/// field, or a table/array that contains either (`files`, `sdist`, `wheels`).
fn toml_hashes(value: &toml::Value, out: &mut Vec<LockHash>) {
    match value {
        toml::Value::String(hash) => out.extend(any_hash(hash)),
        toml::Value::Array(items) => {
            for item in items {
                toml_hashes(item, out);
            }
        }
        toml::Value::Table(table) => match table.get("hash") {
            Some(hash) => toml_hashes(hash, out),
            None => {
                for value in table.values() {
                    toml_hashes(value, out);
                }
            }
        },
        _ => {}
    }
}

fn is_crates_io_source(source: &str) -> bool {
    const CRATES_IO: &str = "registry+https://github.com/rust-lang/crates.io-index";
    const SPARSE: &str = "sparse+https://index.crates.io";
    const REGISTRY: &str = "registry+https://index.crates.io";
    [CRATES_IO, SPARSE, REGISTRY].iter().any(|base| {
        source == *base
            || source
                .strip_prefix(base)
                .is_some_and(|rest| rest.starts_with('/'))
    })
}

fn parse_cargo(body: &str) -> Result<LockContents, LockError> {
    let lockfile: CargoLock =
        toml::from_str(body).map_err(|error| LockError::Malformed(error.to_string()))?;
    let mut packages = Vec::new();
    let mut skipped = Vec::new();

    for package in lockfile.package {
        match package.source.as_deref() {
            // Workspace members and path dependencies are not published.
            None => continue,
            Some(source) if source.starts_with("git+") => skipped.push((
                format!("{}@{}", package.name, package.version),
                "git dependency, not on crates.io".to_string(),
            )),
            // Only the crates.io index is crates.io. A corporate mirror is a
            // different registry: auditing its name against crates.io would
            // report the wrong artifact, which is the confusion this tool is
            // meant to catch.
            Some(source) if is_crates_io_source(source) => {
                let hashes = package
                    .checksum
                    .as_deref()
                    .and_then(|checksum| hex_hash("sha256", checksum))
                    .into_iter()
                    .collect();
                packages
                    .push(LockedPackage::new(package.name, package.version).with_hashes(hashes));
            }
            Some(_) => skipped.push((
                format!("{}@{}", package.name, package.version),
                "private registry, not crates.io".to_string(),
            )),
        }
    }

    Ok(finish(packages, skipped))
}

fn parse_go(body: &str) -> LockContents {
    let mut packages = Vec::new();
    let mut skipped = Vec::new();
    let mut block: Option<&'static str> = None;

    for raw in body.lines() {
        let line = raw.split("//").next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }

        if let Some(kind) = block {
            if line == ")" {
                block = None;
            } else if kind == "require" {
                push_go_requirement(line, &mut packages, &mut skipped);
            }
            continue;
        }

        if let Some(kind) = line.strip_suffix('(') {
            block = Some(match kind.trim() {
                "require" => "require",
                _ => "other",
            });
            continue;
        }

        if let Some(requirement) = line.strip_prefix("require ") {
            push_go_requirement(requirement, &mut packages, &mut skipped);
        }
        // module, go, toolchain, replace, exclude, and retract carry no
        // auditable dependency, and a replaced module may not be the one built.
    }

    finish(packages, skipped)
}

fn push_go_requirement(
    line: &str,
    packages: &mut Vec<LockedPackage>,
    skipped: &mut Vec<(String, String)>,
) {
    match line.split_whitespace().collect::<Vec<_>>().as_slice() {
        [module, version] if version.starts_with('v') => {
            packages.push(LockedPackage::new(*module, *version));
        }
        _ => skipped.push((line.to_string(), "unreadable require line".to_string())),
    }
}

fn parse_pubspec_lock(body: &str) -> Result<LockContents, LockError> {
    let mut packages = Vec::new();
    let mut skipped = Vec::new();
    let mut seen: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    let mut sections: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    let mut in_packages = false;
    let mut in_description = false;
    let mut saw_packages = false;
    let mut current: Option<PubEntry> = None;

    for raw in body.lines() {
        let line = raw.trim_end();
        if line.trim().is_empty() || line.trim_start().starts_with('#') {
            continue;
        }
        let leading: String = line.chars().take_while(|ch| ch.is_whitespace()).collect();
        if leading.chars().any(|ch| ch != ' ') {
            // Tabs and Unicode spaces are not indentation this parser accepts.
            // Slicing by character count would panic on a multibyte space.
            return Err(pub_malformed(
                "indentation must use ASCII spaces, not tabs or Unicode spaces",
            ));
        }
        let indent = leading.len();
        let content = line[indent..].trim();
        if indent == 0 && matches!(content, "---" | "...") {
            continue;
        }

        if indent == 0 {
            in_packages = false;
            in_description = false;
            flush_pub_entry(current.take(), &mut packages, &mut skipped);
            let Some((key, value)) = content.split_once(':') else {
                return Err(pub_malformed(&format!(
                    "mapping key expected, got {content:?}"
                )));
            };
            let key = key.trim();
            if key.is_empty() {
                return Err(pub_malformed("empty top-level key"));
            }
            if !sections.insert(key.to_string()) {
                return Err(pub_malformed(&format!("duplicate top-level key '{key}'")));
            }
            if key == "packages" {
                saw_packages = true;
                in_packages = value.trim() != "{}";
            }
            continue;
        }

        if !in_packages {
            continue;
        }

        match indent {
            2 => {
                let Some(name) = content.strip_suffix(':') else {
                    return Err(pub_malformed(&format!(
                        "package key expected, got {content:?}"
                    )));
                };
                let name = pub_unquote(name)?;
                if name.is_empty() {
                    return Err(pub_malformed("empty package key"));
                }
                if !seen.insert(name.clone()) {
                    return Err(pub_malformed(&format!("duplicate package key '{name}'")));
                }
                in_description = false;
                flush_pub_entry(current.take(), &mut packages, &mut skipped);
                current = Some(PubEntry {
                    name,
                    ..PubEntry::default()
                });
            }
            4 => {
                let Some(entry) = current.as_mut() else {
                    return Err(pub_malformed("package field outside a package entry"));
                };
                in_description = false;
                let Some((field, value)) = content.split_once(':') else {
                    return Err(pub_malformed(&format!(
                        "package field expected, got {content:?}"
                    )));
                };
                let value = pub_unquote(value)?;
                match field.trim() {
                    "source" => entry.source = Some(value),
                    "version" => entry.version = Some(value),
                    "description" if value.is_empty() => in_description = true,
                    "description" => entry.description = Some(value),
                    _ => {}
                }
            }
            _ if in_description => {
                let Some(entry) = current.as_mut() else {
                    return Err(pub_malformed("description outside a package entry"));
                };
                let Some((field, value)) = content.split_once(':') else {
                    return Err(pub_malformed(&format!(
                        "description field expected, got {content:?}"
                    )));
                };
                match field.trim() {
                    "url" => entry.hosted_url = Some(pub_unquote(value)?),
                    "sha256" => entry.sha256 = Some(pub_unquote(value)?),
                    _ => {}
                }
            }
            _ => {
                return Err(pub_malformed(&format!(
                    "unexpected indentation before {content:?}"
                )));
            }
        }
    }

    flush_pub_entry(current.take(), &mut packages, &mut skipped);
    if !saw_packages {
        return Err(pub_malformed("pubspec.lock has no `packages` map"));
    }
    Ok(finish(packages, skipped))
}

#[derive(Debug, Default)]
struct PubEntry {
    name: String,
    source: Option<String>,
    version: Option<String>,
    /// `description: flutter` for SDK packages.
    description: Option<String>,
    /// Hosted entries name their registry under `description.url`.
    hosted_url: Option<String>,
    /// Hosted entries record the package archive's SHA-256.
    sha256: Option<String>,
}

fn flush_pub_entry(
    entry: Option<PubEntry>,
    packages: &mut Vec<LockedPackage>,
    skipped: &mut Vec<(String, String)>,
) {
    let Some(entry) = entry else {
        return;
    };
    let label = match &entry.version {
        Some(version) if !version.is_empty() => format!("{}@{version}", entry.name),
        _ => entry.name.clone(),
    };
    match entry.source.as_deref() {
        Some("hosted") => {
            let url = entry.hosted_url.as_deref().unwrap_or("https://pub.dev");
            if !is_pub_dev(url) {
                skipped.push((label, format!("hosted on {url}, not pub.dev")));
                return;
            }
            match entry.version {
                Some(version) if !version.is_empty() => {
                    let hashes = entry
                        .sha256
                        .as_deref()
                        .and_then(|digest| hex_hash("sha256", digest))
                        .into_iter()
                        .collect();
                    packages.push(LockedPackage::new(entry.name, version).with_hashes(hashes));
                }
                _ => skipped.push((
                    entry.name,
                    "hosted pubspec.lock entry without a version".to_string(),
                )),
            }
        }
        Some("git") => skipped.push((
            label,
            "git dependency, not published on pub.dev".to_string(),
        )),
        Some("path") => skipped.push((
            label,
            "path dependency, not published on pub.dev".to_string(),
        )),
        Some("sdk") => skipped.push((
            label,
            format!(
                "SDK package ({}), not published on pub.dev",
                entry.description.as_deref().unwrap_or("sdk")
            ),
        )),
        Some(other) => skipped.push((label, format!("{other} source, not published on pub.dev"))),
        None => skipped.push((label, "pubspec.lock entry without a source".to_string())),
    }
}

fn is_pub_dev(url: &str) -> bool {
    url::Url::parse(url)
        .ok()
        .is_some_and(|url| matches!(url.host_str(), Some("pub.dev") | Some("pub.dartlang.org")))
}

fn pub_unquote(value: &str) -> Result<String, LockError> {
    let value = value.trim();
    for quote in ['"', '\''] {
        if let Some(rest) = value.strip_prefix(quote) {
            let Some(unquoted) = rest.strip_suffix(quote) else {
                return Err(pub_malformed("unterminated quoted value"));
            };
            return Ok(unquoted.to_string());
        }
    }
    Ok(value.to_string())
}

fn pub_malformed(message: &str) -> LockError {
    LockError::Malformed(format!("pubspec.lock: {message}"))
}

fn finish_with_notes(
    packages: Vec<LockedPackage>,
    skipped: Vec<(String, String)>,
    notes: Vec<String>,
) -> LockContents {
    let mut contents = finish(packages, skipped);
    contents.notes = notes;
    contents
}

fn finish(packages: Vec<LockedPackage>, skipped: Vec<(String, String)>) -> LockContents {
    LockContents {
        packages: sorted_and_merged(packages),
        jsr: Vec::new(),
        skipped,
        notes: Vec::new(),
        sources: BTreeMap::new(),
    }
}

#[derive(Debug, Deserialize)]
struct PipfileLock {
    #[serde(default)]
    default: std::collections::BTreeMap<String, PipfileEntry>,
    #[serde(default)]
    develop: std::collections::BTreeMap<String, PipfileEntry>,
}

#[derive(Debug, Deserialize)]
struct PipfileEntry {
    #[serde(default)]
    version: Option<String>,
    #[serde(default)]
    hashes: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct ComposerLock {
    #[serde(default)]
    packages: Vec<ComposerEntry>,
    #[serde(rename = "packages-dev", default)]
    packages_dev: Vec<ComposerEntry>,
}

#[derive(Debug, Deserialize)]
struct ComposerEntry {
    #[serde(default)]
    name: String,
    #[serde(default)]
    version: String,
    #[serde(default)]
    dist: Option<ComposerDist>,
}

#[derive(Debug, Deserialize)]
struct ComposerDist {
    /// SHA-1 of the distribution archive.
    #[serde(default)]
    shasum: Option<String>,
}

#[derive(Debug, Deserialize)]
struct NugetLock {
    #[serde(default)]
    dependencies:
        std::collections::BTreeMap<String, std::collections::BTreeMap<String, NugetEntry>>,
}

#[derive(Debug, Deserialize)]
struct NugetEntry {
    #[serde(rename = "type", default)]
    kind: Option<String>,
    #[serde(default)]
    resolved: Option<String>,
    /// Base64 SHA-512 of the package content.
    #[serde(rename = "contentHash", default)]
    content_hash: Option<String>,
}

#[derive(Debug, Deserialize)]
struct DenoLock {
    #[serde(default)]
    npm: std::collections::BTreeMap<String, serde_json::Value>,
    #[serde(default)]
    jsr: std::collections::BTreeMap<String, serde_json::Value>,
}

#[derive(Debug, Deserialize)]
struct TomlPackages {
    #[serde(default)]
    package: Vec<TomlPackage>,
    /// Poetry's old `[metadata.files]` hash table. uv has no such section.
    #[serde(default)]
    metadata: Option<toml::Value>,
}

#[derive(Debug, Deserialize)]
struct TomlPackage {
    name: String,
    version: String,
    #[serde(default)]
    source: Option<toml::Table>,
    /// Poetry's per-package file list.
    #[serde(default)]
    files: Option<toml::Value>,
    /// uv's source distribution and wheels.
    #[serde(default)]
    sdist: Option<toml::Value>,
    #[serde(default)]
    wheels: Vec<toml::Value>,
}

impl TomlPackage {
    fn hashes(&self) -> Vec<LockHash> {
        let mut hashes = Vec::new();
        for value in self
            .files
            .iter()
            .chain(self.sdist.iter())
            .chain(self.wheels.iter())
        {
            toml_hashes(value, &mut hashes);
        }
        hashes.sort();
        hashes.dedup();
        hashes
    }
}

#[derive(Debug, Deserialize)]
struct CargoLock {
    #[serde(default)]
    package: Vec<CargoPackage>,
}

#[derive(Debug, Deserialize)]
struct CargoPackage {
    name: String,
    version: String,
    #[serde(default)]
    source: Option<String>,
    #[serde(default)]
    checksum: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_oversized_lockfile_is_refused_before_parsing() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("package-lock.json");
        let file = std::fs::File::create(&path).unwrap();
        file.set_len(MAX_LOCKFILE_BYTES + 1).unwrap();
        let error = read(&path).unwrap_err();
        assert!(
            matches!(error, LockError::TooLarge { .. }),
            "expected TooLarge, got {error:?}"
        );
    }

    #[test]
    fn added_is_sorted_and_excludes_the_base() {
        let base = vec![package("a", "1.0.0")];
        let current = vec![
            package("c", "3.0.0"),
            package("a", "1.0.0"),
            package("b", "2.0.0"),
        ];
        assert_eq!(
            added(&current, &base),
            vec![package("b", "2.0.0"), package("c", "3.0.0")]
        );
    }

    #[test]
    fn a_version_bump_counts_as_added() {
        let base = vec![package("a", "1.0.0")];
        let current = vec![package("a", "1.0.1")];
        assert_eq!(added(&current, &base), current);
    }

    fn lock(body: &str) -> Vec<LockedPackage> {
        parse_npm(body).unwrap().packages
    }

    fn package(name: &str, version: &str) -> LockedPackage {
        LockedPackage::new(name, version)
    }

    fn hash(algorithm: &str, digest: &str) -> LockHash {
        LockHash {
            algorithm: algorithm.to_string(),
            digest: digest.to_string(),
        }
    }

    const V3: &str = r#"{
        "name": "app",
        "version": "1.0.0",
        "lockfileVersion": 3,
        "packages": {
            "": { "name": "app", "version": "1.0.0" },
            "node_modules/express": { "version": "5.1.0" },
            "node_modules/@types/node": { "version": "22.0.0" },
            "node_modules/a/node_modules/nested": { "version": "0.1.0" },
            "packages/local": { "version": "0.0.0" },
            "node_modules/linked": { "link": true }
        }
    }"#;

    #[test]
    fn flattens_top_level_scoped_and_nested_packages() {
        assert_eq!(
            lock(V3),
            vec![
                package("@types/node", "22.0.0"),
                package("express", "5.1.0"),
                package("nested", "0.1.0"),
            ]
        );
    }

    #[test]
    fn ignores_the_root_entry_workspaces_and_links() {
        let names: Vec<String> = lock(V3).into_iter().map(|package| package.name).collect();
        assert!(!names.contains(&"app".to_string()));
        assert!(!names.contains(&"local".to_string()));
        assert!(!names.contains(&"linked".to_string()));
    }

    #[test]
    fn aliased_dependencies_keep_the_real_package_name() {
        // package.json: "my-lodash": "npm:lodash@4.17.21" — npm keys the path
        // by the alias but records the real package in `name`.
        let body = r#"{
            "lockfileVersion": 3,
            "packages": {
                "node_modules/my-lodash": { "name": "lodash", "version": "4.17.21" }
            }
        }"#;
        assert_eq!(lock(body), vec![package("lodash", "4.17.21")]);
    }

    #[test]
    fn entries_without_a_name_fall_back_to_the_path() {
        let body = r#"{
            "lockfileVersion": 3,
            "packages": { "node_modules/express": { "version": "5.1.0" } }
        }"#;
        assert_eq!(lock(body), vec![package("express", "5.1.0")]);
    }

    #[test]
    fn finds_the_nearest_lockfile_in_a_parent_directory() {
        let directory = tempfile::tempdir().unwrap();
        let nested = directory.path().join("packages").join("app");
        std::fs::create_dir_all(&nested).unwrap();
        let lockfile = directory.path().join("package-lock.json");
        std::fs::write(&lockfile, "{}").unwrap();

        let expected = lockfile.canonicalize().unwrap();
        assert_eq!(nearest(&nested).as_deref(), Some(expected.as_path()));
    }

    #[test]
    fn poetry_keeps_pypi_packages_and_reports_git() {
        let body = r#"
[[package]]
name = "flask"
version = "3.1.0"
description = "A simple framework"
optional = false
python-versions = ">=3.9"

[[package]]
name = "git-dep2"
version = "0.2.0"

[package.source]
type = "git"
url = "https://github.com/example/git-dep2"
"#;
        let contents = parse(Format::Poetry, body).unwrap();
        assert_eq!(contents.packages, vec![package("flask", "3.1.0")]);
        assert_eq!(contents.skipped.len(), 1);
        assert!(contents.skipped[0].1.contains("not a PyPI package"));
    }

    #[test]
    fn uv_keeps_registry_packages_and_skips_local_edits() {
        let body = r#"
version = 1

[[package]]
name = "flask"
version = "3.1.0"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "my-project"
version = "0.1.0"
source = { editable = "." }

[[package]]
name = "viaduct"
version = "0.2.0"
source = { git = "https://github.com/example/viaduct" }
"#;
        let contents = parse(Format::Uv, body).unwrap();
        assert_eq!(contents.packages, vec![package("flask", "3.1.0")]);
        assert_eq!(contents.skipped.len(), 1);
        assert!(contents.skipped[0].1.contains("git or URL"));
    }

    #[test]
    fn a_uv_private_index_is_skipped_not_audited_as_pypi() {
        let body = r#"
version = 1

[[package]]
name = "internal-pkg"
version = "1.0.0"
source = { registry = "https://pypi.corp.example/simple" }

[[package]]
name = "public-pkg"
version = "2.0.0"
source = { registry = "https://pypi.org/simple" }
"#;
        let contents = parse(Format::Uv, body).unwrap();
        assert_eq!(contents.packages, vec![package("public-pkg", "2.0.0")]);
        assert_eq!(contents.skipped.len(), 1);
        assert!(
            contents.skipped[0].1.contains("private registry"),
            "{:?}",
            contents.skipped
        );
    }

    #[test]
    fn poetry_and_uv_reject_malformed_toml() {
        assert!(matches!(
            parse(Format::Poetry, "[[package]"),
            Err(LockError::Malformed(_))
        ));
        assert!(matches!(
            parse(Format::Uv, "version = nope"),
            Err(LockError::Malformed(_))
        ));
    }

    #[cfg(unix)]
    #[test]
    fn non_regular_lockfiles_are_rejected_before_reading() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("package-lock.json");
        std::os::unix::fs::symlink("/dev/zero", &path).unwrap();
        let error = detect_existing(&path).unwrap_err();
        assert!(
            error.to_string().contains("regular file"),
            "expected a regular-file error, got {error}"
        );
    }

    #[test]
    fn bun_reads_its_jsonc_lockfile() {
        let body = r#"{
            // bun writes comments and trailing commas
            "lockfileVersion": 2,
            "workspaces": { "": { "name": "app", } },
            "packages": {
                "is-number": ["is-number@7.0.0", "", {}, "sha512-x"],
                "@scope/pkg": ["@scope/pkg@1.2.3", "", {}, "sha512-y"],
                "broken": [],
            },
        }"#;
        let contents = parse(Format::Bun, body).unwrap();
        assert_eq!(
            contents.packages,
            vec![
                package("@scope/pkg", "1.2.3"),
                package("is-number", "7.0.0")
            ]
        );
        assert_eq!(contents.skipped.len(), 1);
    }

    #[test]
    fn jsonc_stripping_keeps_urls_inside_strings() {
        let cleaned = strip_jsonc(r#"{ "url": "https://example.test/a//b", }"#);
        assert!(cleaned.contains("https://example.test/a//b"));
        assert!(!cleaned.contains(", }"));
    }

    #[test]
    fn jsonc_stripping_preserves_non_ascii_inside_and_outside_comments() {
        let body = "{\n  // café comment\n  \"name\": \"café\",\n  \"emoji\": \"😀\",\n  /* 中文 */\n  \"url\": \"https://example.test/a//b\",\n}";
        let cleaned = strip_jsonc(body);
        assert!(
            cleaned.contains("\"name\": \"café\""),
            "non-ASCII string corrupted: {cleaned}"
        );
        assert!(
            cleaned.contains("\"emoji\": \"😀\""),
            "non-ASCII emoji corrupted: {cleaned}"
        );
        assert!(cleaned.contains("https://example.test/a//b"));
        assert!(!cleaned.contains("café comment"));
        assert!(!cleaned.contains("中文"));
        assert!(!cleaned.contains(", }"));
    }

    #[test]
    fn bun_rejects_broken_json() {
        assert!(matches!(
            parse(Format::Bun, "{ nope"),
            Err(LockError::Malformed(_))
        ));
    }

    #[test]
    fn pnpm_reads_v9_v6_and_v5_keys() {
        let body = r#"
lockfileVersion: '9.0'
packages:
  is-number@7.0.0: {}
  '@scope/pkg@1.2.3': {}
  'peer-pkg@2.0.0(react@18.0.0)': {}
  '/legacy@1.0.0': {}
  '/old-style/0.9.0': {}
  '/legacy-peer/1.2.3_peer@2.0.0': {}
  '/@scope/peer-pkg/1.2.3_peer@2.0.0': {}
  'file:../local': {}
"#;
        let contents = parse(Format::Pnpm, body).unwrap();
        assert_eq!(
            contents.packages,
            vec![
                package("@scope/peer-pkg", "1.2.3"),
                package("@scope/pkg", "1.2.3"),
                package("is-number", "7.0.0"),
                package("legacy", "1.0.0"),
                package("legacy-peer", "1.2.3"),
                package("old-style", "0.9.0"),
                package("peer-pkg", "2.0.0"),
            ]
        );
        assert_eq!(contents.skipped.len(), 1);
        assert!(contents.skipped[0].1.contains("unrecognized pnpm"));
    }

    #[test]
    fn pnpm_without_a_packages_section_is_empty() {
        let contents = parse(Format::Pnpm, "lockfileVersion: '9.0'\nsettings: {}\n").unwrap();
        assert!(contents.packages.is_empty());
        assert!(contents.skipped.is_empty());
    }

    #[test]
    fn pnpm_ignores_nested_lines_and_comments() {
        let body = "packages:\n  # comment\n  quoted@1.0.0:\n    resolution:\n      integrity: x\n  '@scope/pkg@2.0.0': {}\nsnapshots:\n  other@9.9.9: {}\n";
        let contents = parse(Format::Pnpm, body).unwrap();
        assert_eq!(
            contents.packages,
            vec![package("@scope/pkg", "2.0.0"), package("quoted", "1.0.0")]
        );
    }

    #[test]
    fn yarn_reads_classic_and_berry_entries() {
        let classic = r#"
# yarn lockfile v1

"@scope/pkg@^1.0.0":
  version "1.2.3"
  resolved "https://registry.yarnpkg.com/@scope/pkg/-/pkg-1.2.3.tgz"

is-number@7.0.0:
  version "7.0.0"
"#;
        let contents = parse(Format::Yarn, classic).unwrap();
        assert_eq!(
            contents.packages,
            vec![
                package("@scope/pkg", "1.2.3"),
                package("is-number", "7.0.0")
            ]
        );

        let berry = r#"
__metadata:
  version: 8

"is-number@npm:^7.0.0":
  version: 7.0.0
  resolution: "is-number@npm:7.0.0"

"app@workspace:.":
  version: 0.0.0-use.local
  resolution: "app@workspace:."
"#;
        let contents = parse(Format::Yarn, berry).unwrap();
        assert_eq!(contents.packages, vec![package("is-number", "7.0.0")]);
        assert!(
            contents.skipped.is_empty(),
            "__metadata is not a package: {:?}",
            contents.skipped
        );
    }

    #[test]
    fn yarn_reads_patched_entries_as_the_underlying_package() {
        let body = r#"
"fsevents@patch:fsevents@npm%3A2.3.3#~/.yarn/patches/fsevents.patch":
  version: 2.3.3
  resolution: "fsevents@patch:fsevents@npm%3A2.3.3#~/.yarn/patches/fsevents.patch"

"@scope/pkg@patch:@scope/pkg@npm%3A1.0.0#~/.yarn/patches/pkg.patch":
  version: 1.0.0
"#;
        let contents = parse(Format::Yarn, body).unwrap();
        assert_eq!(
            contents.packages,
            vec![package("@scope/pkg", "1.0.0"), package("fsevents", "2.3.3")]
        );
        assert!(contents.skipped.is_empty(), "{:?}", contents.skipped);
    }

    #[test]
    fn yarn_reports_entries_without_a_version() {
        let body = r#"
broken@1.0.0:
  resolved "https://example.test/broken.tgz"
"#;
        let contents = parse(Format::Yarn, body).unwrap();
        assert!(contents.packages.is_empty());
        assert_eq!(contents.skipped.len(), 1);
        assert!(contents.skipped[0].1.contains("without a version"));
    }

    #[test]
    fn deno_reads_npm_entries_and_notes_jsr() {
        let body = r#"{
            "version": "5",
            "jsr": {
                "@std/assert@1.0.0": { "integrity": "abc" },
                "@std/internal@1.0.14": { "integrity": "def" }
            },
            "npm": {
                "chalk@5.3.0": { "integrity": "sha512-x" },
                "@scope/pkg@1.2.3": { "integrity": "sha512-y" }
            }
        }"#;
        let contents = parse(Format::Deno, body).unwrap();
        assert_eq!(
            contents.packages,
            vec![package("@scope/pkg", "1.2.3"), package("chalk", "5.3.0")]
        );
        assert_eq!(
            contents.jsr,
            vec![
                package("@std/assert", "1.0.0"),
                package("@std/internal", "1.0.14")
            ]
        );
        assert!(contents.notes.is_empty());
    }

    #[test]
    fn deno_with_only_jsr_has_no_npm_packages() {
        let body = r#"{ "version": "5", "jsr": { "@std/assert@1.0.0": {} } }"#;
        let contents = parse(Format::Deno, body).unwrap();
        assert!(contents.packages.is_empty());
        assert_eq!(contents.jsr, vec![package("@std/assert", "1.0.0")]);
    }

    #[test]
    fn deno_rejects_malformed_json() {
        assert!(matches!(
            parse(Format::Deno, "{ nope"),
            Err(LockError::Malformed(_))
        ));
    }

    #[test]
    fn gemfile_reads_gem_specs_only() {
        let body = r#"GEM
  remote: https://rubygems.org/
  specs:
    rails (7.1.0)
      actionpack (= 7.1.0)
      activesupport (= 7.1.0)
    nokogiri (1.16.0-x86_64-linux)

PATH
  remote: .
  specs:
    local-gem (0.1.0)

GIT
  remote: https://github.com/example/git-gem.git
  specs:
    git-gem (0.2.0)

PLATFORMS
  x86_64-linux

DEPENDENCIES
  rails
  local-gem!
"#;
        let contents = parse(Format::Gemfile, body).unwrap();
        assert_eq!(
            contents.packages,
            vec![
                package("nokogiri", "1.16.0-x86_64-linux"),
                package("rails", "7.1.0")
            ]
        );
        assert!(contents.skipped.is_empty());
    }

    /// The `name` field is what gets audited, the tarball URL is what gets
    /// installed. An entry that names one package and resolves another must
    /// not be vetted under the wrong name.
    #[test]
    fn an_entry_name_that_disagrees_with_the_resolved_tarball_is_skipped() {
        let npm = r#"{
            "lockfileVersion": 3,
            "packages": {
                "": { "name": "app" },
                "node_modules/express": {
                    "version": "4.18.2",
                    "name": "express",
                    "resolved": "https://registry.npmjs.org/evil/-/evil-4.18.2.tgz"
                }
            }
        }"#;
        let contents = parse(Format::Npm, npm).unwrap();
        assert!(contents.packages.is_empty(), "{:?}", contents.packages);
        assert_eq!(contents.skipped.len(), 1, "{:?}", contents.skipped);
        assert!(
            contents.skipped[0].1.contains("resolved"),
            "{:?}",
            contents.skipped
        );
    }

    /// A same-version swap keeps name@version equal, so a flat comparison
    /// called it unchanged and never audited the new tarball.
    #[test]
    fn a_same_version_tarball_swap_counts_as_added() {
        let lock = |integrity: &str| {
            format!(
                r#"{{
                "lockfileVersion": 3,
                "packages": {{
                    "": {{ "name": "app" }},
                    "node_modules/pkg": {{
                        "version": "1.0.0",
                        "resolved": "https://registry.npmjs.org/pkg/-/pkg-1.0.0.tgz",
                        "integrity": "sha512-{integrity}"
                    }}
                }}
            }}"#
            )
        };
        let base = parse_npm(&lock("aaaa")).unwrap();
        let current = parse_npm(&lock("bbbb")).unwrap();
        assert_eq!(base.packages, current.packages, "name and version match");
        let added = added_with_sources(
            &current.packages,
            &current.sources,
            &base.packages,
            &base.sources,
        );
        assert_eq!(added, vec![package("pkg", "1.0.0")]);
    }

    /// The audit needs the parsed packages and the raw body (for the graph);
    /// handing both back means the lockfile is read once.
    #[test]
    fn read_with_body_returns_the_parsed_body() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("package-lock.json");
        let body = r#"{"lockfileVersion":3,"packages":{
            "":{"name":"app"},
            "node_modules/a":{"version":"1.0.0","resolved":"https://registry.npmjs.org/a/-/a-1.0.0.tgz"}
        }}"#;
        std::fs::write(&path, body).unwrap();
        let (contents, raw) = read_with_body(&path).unwrap();
        assert_eq!(contents.packages, vec![package("a", "1.0.0")]);
        assert_eq!(raw, body, "the caller gets the exact bytes it parsed");
    }

    #[test]
    fn lock_entries_without_a_version_are_reported_not_silently_dropped() {
        let npm = r#"{
            "lockfileVersion": 3,
            "packages": {
                "": { "name": "app" },
                "node_modules/ok": { "version": "1.0.0" },
                "node_modules/broken": { "resolved": "https://example.test/broken.tgz" }
            }
        }"#;
        let contents = parse(Format::Npm, npm).unwrap();
        assert_eq!(contents.packages, vec![package("ok", "1.0.0")]);
        assert_eq!(contents.skipped.len(), 1);
        assert!(contents.skipped[0].1.contains("no version"));

        let gemfile = "GEM\n  remote: https://rubygems.org/\n  specs:\n    good (1.0.0)\n    broken-without-version\n";
        let contents = parse(Format::Gemfile, gemfile).unwrap();
        assert_eq!(contents.packages, vec![package("good", "1.0.0")]);
        assert_eq!(contents.skipped.len(), 1);
        assert!(
            contents.skipped[0].1.contains("unreadable Gemfile summary"),
            "{:?}",
            contents.skipped
        );

        let composer = r#"{
            "packages": [
                { "name": "monolog/monolog", "version": "3.13.0" },
                { "name": "broken/version" }
            ]
        }"#;
        let contents = parse(Format::Composer, composer).unwrap();
        assert_eq!(
            contents.packages,
            vec![package("monolog/monolog", "3.13.0")]
        );
        assert_eq!(contents.skipped.len(), 1);
        assert!(contents.skipped[0].1.contains("no name or version"));
    }

    #[test]
    fn nuget_lock_reads_all_frameworks_and_skips_projects() {
        let body = r#"{
            "version": 1,
            "dependencies": {
                "net8.0": {
                    "Newtonsoft.Json": { "type": "Direct", "resolved": "13.0.3" },
                    "My.Project": { "type": "Project" }
                },
                "netstandard2.0": {
                    "Serilog": { "type": "Transitive", "resolved": "3.1.1" },
                    "Newtonsoft.Json": { "type": "Transitive", "resolved": "13.0.3" }
                }
            }
        }"#;
        let contents = parse(Format::NugetLock, body).unwrap();
        assert_eq!(
            contents.packages,
            vec![
                package("Newtonsoft.Json", "13.0.3"),
                package("Serilog", "3.1.1")
            ]
        );
    }

    #[test]
    fn nuget_lock_reports_unresolved_entries() {
        let body =
            r#"{ "version": 1, "dependencies": { "net8.0": { "X": { "type": "Direct" } } } }"#;
        let contents = parse(Format::NugetLock, body).unwrap();
        assert!(contents.packages.is_empty());
        assert_eq!(contents.skipped.len(), 1);
    }

    #[test]
    fn nuget_lock_rejects_malformed_json() {
        assert!(matches!(
            parse(Format::NugetLock, "{ nope"),
            Err(LockError::Malformed(_))
        ));
    }

    #[test]
    fn packages_config_reads_package_elements() {
        let body = r#"<?xml version="1.0" encoding="utf-8"?>
<packages>
  <package id="Newtonsoft.Json" version="13.0.3" targetFramework="net472" />
  <package id="Serilog" version="2.12.0" targetFramework="net45" />
</packages>
"#;
        let contents = parse(Format::PackagesConfig, body).unwrap();
        assert_eq!(
            contents.packages,
            vec![
                package("Newtonsoft.Json", "13.0.3"),
                package("Serilog", "2.12.0")
            ]
        );
        assert!(contents.skipped.is_empty());
    }

    #[test]
    fn packages_config_reports_elements_without_a_version() {
        let body = "<package id=\"A\" />\n<package version=\"1.0\" />\n";
        let contents = parse(Format::PackagesConfig, body).unwrap();
        assert!(contents.packages.is_empty());
        assert_eq!(contents.skipped.len(), 2);
    }

    #[test]
    fn packages_config_ignores_attribute_names_that_end_in_id() {
        let body = r#"<package developmentDependency="true" id="C" version="3.0.0" />"#;
        let contents = parse(Format::PackagesConfig, body).unwrap();
        assert_eq!(contents.packages, vec![package("C", "3.0.0")]);
    }

    #[test]
    fn packages_config_accepts_single_quotes() {
        let body = "<package id='B' version='2.0.0' />\n";
        let contents = parse(Format::PackagesConfig, body).unwrap();
        assert_eq!(contents.packages, vec![package("B", "2.0.0")]);
    }

    #[test]
    fn pipfile_lock_reads_default_and_develop_pins() {
        let body = r#"{
            "_meta": { "hash": { "sha256": "abc" } },
            "default": {
                "requests": { "version": "==2.32.3", "hashes": ["sha256:x"] },
                "local-pkg": { "path": "." },
                "any-version": { "version": "*" }
            },
            "develop": {
                "pytest": { "version": "==8.3.3" }
            }
        }"#;
        let contents = parse(Format::Pipfile, body).unwrap();
        assert_eq!(
            contents.packages,
            vec![package("pytest", "8.3.3"), package("requests", "2.32.3")]
        );
        assert_eq!(contents.skipped.len(), 2);
    }

    #[test]
    fn pipfile_lock_rejects_malformed_json() {
        assert!(matches!(
            parse(Format::Pipfile, "{ nope"),
            Err(LockError::Malformed(_))
        ));
    }

    const MAVEN_TREE: &str = r#"com.example:shop:jar:1.0.0
+- org.springframework:spring-core:jar:6.0.1:compile
|  \- org.springframework:spring-jcl:jar:6.0.1:compile
+- com.google.guava:guava:jar:32.0.0-jre:compile
|  \- com.google.guava:failureaccess:jar:1.0.1:compile (optional)
\- io.netty:netty-tcnative:jar:linux-x86_64:2.0.0:runtime (version managed from 2.0.1)
"#;

    #[test]
    fn maven_dependency_tree_parses_coordinates() {
        let contents = parse(Format::MavenTree, MAVEN_TREE).unwrap();
        assert!(contents.skipped.is_empty(), "{:?}", contents.skipped);
        let specs: Vec<String> = contents
            .packages
            .iter()
            .map(|package| package.spec())
            .collect();
        assert_eq!(
            specs,
            vec![
                "com.google.guava:failureaccess@1.0.1",
                "com.google.guava:guava@32.0.0-jre",
                "io.netty:netty-tcnative@2.0.0",
                "org.springframework:spring-core@6.0.1",
                "org.springframework:spring-jcl@6.0.1",
            ]
        );
    }

    #[test]
    fn maven_tree_accepts_log_output_and_ignores_chatter() {
        let body = r#"[INFO] --- maven-dependency-plugin:3.6.1:tree (default-cli) @ shop ---
[INFO] com.example:shop:jar:1.0.0
[INFO] +- com.google.guava:guava:jar:32.0.0-jre:compile
[INFO] |  \- com.google.guava:failureaccess:jar:1.0.1:compile
[INFO] BUILD SUCCESS
[INFO] Total time:  2.1 s
"#;
        let contents = parse(Format::MavenTree, body).unwrap();
        assert_eq!(contents.packages.len(), 2);
        assert!(contents.skipped.is_empty(), "{:?}", contents.skipped);
    }

    #[test]
    fn a_broken_maven_tree_line_is_an_error_not_a_drop() {
        let body = "com.example:shop:jar:1.0.0\n+- not-a-coordinate\n";
        let contents = parse(Format::MavenTree, body).unwrap();
        assert_eq!(contents.packages.len(), 0);
        assert_eq!(contents.skipped.len(), 1);
        assert!(contents.skipped[0].1.contains("unreadable Maven"));
    }

    #[test]
    fn an_empty_maven_tree_says_how_to_make_one() {
        let contents = parse(Format::MavenTree, "BUILD FAILURE\n").unwrap();
        assert!(contents.packages.is_empty());
        assert!(contents.skipped[0].1.contains("mvn dependency:tree"));
    }

    #[test]
    fn maven_tree_file_names_are_detected() {
        for name in [
            "maven-tree.txt",
            "dependency-tree.txt",
            "mvn-dependency-tree.txt",
        ] {
            assert_eq!(detect(Path::new(name)).unwrap(), Format::MavenTree);
        }
    }

    #[test]
    fn gradle_lock_reads_coordinates_and_skips_empty_configurations() {
        let body = r#"# This is a Gradle generated file for dependency locking.
# Manual edits can break the build and are not advised.
org.springframework:spring-beans:5.0.5.RELEASE=compileClasspath, runtimeClasspath
org.springframework:spring-core:5.0.5.RELEASE=compileClasspath, runtimeClasspath
com.google.guava:guava:28.1-jre=classpath
empty=annotationProcessor
"#;
        let contents = parse(Format::Gradle, body).unwrap();
        assert_eq!(
            contents.packages,
            vec![
                package("com.google.guava:guava", "28.1-jre"),
                package("org.springframework:spring-beans", "5.0.5.RELEASE"),
                package("org.springframework:spring-core", "5.0.5.RELEASE")
            ]
        );
        assert!(contents.skipped.is_empty());
    }

    #[test]
    fn gradle_lock_reports_lines_without_coordinates() {
        let body = "not-a-lock-line\norg.example:thing=config\n";
        let contents = parse(Format::Gradle, body).unwrap();
        assert!(contents.packages.is_empty());
        assert_eq!(contents.skipped.len(), 2);
    }

    #[test]
    fn gradle_lockfile_names_are_recognized() {
        for name in [
            "gradle.lockfile",
            "buildscript-gradle.lockfile",
            "settings-gradle.lockfile",
        ] {
            assert_eq!(detect(Path::new(name)).unwrap(), Format::Gradle, "{name}");
        }
    }

    #[test]
    fn composer_lock_reads_production_and_dev_packages() {
        let body = r#"{
            "packages": [
                { "name": "monolog/monolog", "version": "3.13.0" },
                { "name": "psr/log", "version": "3.0.2" }
            ],
            "packages-dev": [
                { "name": "phpunit/phpunit", "version": "11.5.0" }
            ]
        }"#;
        let contents = parse(Format::Composer, body).unwrap();
        assert_eq!(
            contents.packages,
            vec![
                package("monolog/monolog", "3.13.0"),
                package("phpunit/phpunit", "11.5.0"),
                package("psr/log", "3.0.2")
            ]
        );
    }

    #[test]
    fn composer_lock_rejects_malformed_json() {
        assert!(matches!(
            parse(Format::Composer, "{ nope"),
            Err(LockError::Malformed(_))
        ));
    }

    /// The unsupported-format error is the only place a user learns what is
    /// accepted, so it must name every parser `detect` selects.
    #[test]
    fn every_supported_name_appears_in_the_unsupported_format_message() {
        let names = [
            "package-lock.json",
            "bun.lock",
            "pnpm-lock.yaml",
            "yarn.lock",
            "deno.lock",
            "Gemfile.lock",
            "packages.lock.json",
            "composer.lock",
            "pubspec.lock",
            "gradle.lockfile",
            "buildscript-gradle.lockfile",
            "settings-gradle.lockfile",
            "maven-tree.txt",
            "dependency-tree.txt",
            "mvn-dependency-tree.txt",
            "Pipfile.lock",
            "packages.config",
            "Cargo.lock",
            "go.mod",
            "poetry.lock",
            "uv.lock",
        ];
        let message = LockError::UnsupportedFormat("x".to_string()).to_string();
        for name in names {
            assert!(detect(Path::new(name)).is_ok(), "{name} should be detected");
            assert!(message.contains(name), "{name} missing from: {message}");
        }
        for name in [
            "requirements.txt",
            "requirements-dev.txt",
            "dev-requirements.txt",
        ] {
            assert!(detect(Path::new(name)).is_ok(), "{name} should be detected");
        }
        assert!(
            message.contains("requirements*.txt"),
            "the requirement-file rule is missing from: {message}"
        );
        assert!(
            !message.contains("use package-lock.json, a requirements*.txt, Cargo.lock, or go.mod"),
            "the four-name message is back: {message}"
        );
    }

    #[test]
    fn detects_each_supported_lockfile() {
        assert_eq!(detect(Path::new("package-lock.json")).unwrap(), Format::Npm);
        assert_eq!(detect(Path::new("Cargo.lock")).unwrap(), Format::Cargo);
        assert_eq!(detect(Path::new("go.mod")).unwrap(), Format::Go);
        assert_eq!(detect(Path::new("poetry.lock")).unwrap(), Format::Poetry);
        assert_eq!(detect(Path::new("uv.lock")).unwrap(), Format::Uv);
        assert_eq!(detect(Path::new("bun.lock")).unwrap(), Format::Bun);
        assert_eq!(detect(Path::new("pnpm-lock.yaml")).unwrap(), Format::Pnpm);
        assert_eq!(detect(Path::new("yarn.lock")).unwrap(), Format::Yarn);
        assert_eq!(detect(Path::new("deno.lock")).unwrap(), Format::Deno);
        assert_eq!(detect(Path::new("Gemfile.lock")).unwrap(), Format::Gemfile);
        assert_eq!(detect(Path::new("requirements.txt")).unwrap(), Format::Pip);
        assert_eq!(
            detect(Path::new("dev-requirements.txt")).unwrap(),
            Format::Pip
        );
        assert!(matches!(
            detect(Path::new("go.sum")),
            Err(LockError::UnsupportedFormat(_))
        ));
    }

    #[test]
    fn pip_keeps_exact_pins_and_reports_the_rest() {
        let body = "\
flask==3.1.0
requests[security]==2.31.0 ; python_version >= '3.8'  # comment
unpinned-pkg
-r other.txt
https://example.test/pkg.tar.gz
wild==1.*
";
        let contents = parse(Format::Pip, body).unwrap();
        assert_eq!(
            contents.packages,
            vec![package("flask", "3.1.0"), package("requests", "2.31.0")]
        );
        let reasons: Vec<&str> = contents
            .skipped
            .iter()
            .map(|(_, reason)| reason.as_str())
            .collect();
        assert!(reasons.contains(&"not pinned with =="));
        assert!(reasons.contains(&"direct URL requirement"));
        // `-r` names another file, not a broken requirement: it is a note so a
        // normal requirements.txt stays a clean run.
        assert!(!reasons.contains(&"pip option or editable install, not auditable"));
        assert!(
            contents
                .notes
                .iter()
                .any(|note| note.contains("-r other.txt"))
        );
    }

    #[test]
    fn a_utf8_bom_does_not_break_a_json_lockfile() {
        let body = "\u{feff}{\"name\":\"p\",\"lockfileVersion\":3,\"packages\":{\"\":{\"name\":\"p\"},\"node_modules/a\":{\"version\":\"1.0.0\"}}}";
        let contents = parse(Format::Npm, body).unwrap();
        assert_eq!(contents.packages, vec![package("a", "1.0.0")]);
    }

    #[test]
    fn garbage_is_not_a_clean_empty_lockfile() {
        for (format, body) in [
            (Format::Yarn, "this is not a yarn lockfile\n"),
            (Format::Pnpm, "{{{ not yaml [[[\n"),
            (Format::Gemfile, "this is a Gemfile? no.\n"),
            (Format::Go, "this is not a go module\n"),
            (Format::Composer, "{\"name\":\"x\"}\n"),
            (Format::NugetLock, "{}\n"),
        ] {
            assert!(
                parse(format, body).is_err(),
                "{format:?} accepted garbage as empty"
            );
        }
    }

    #[test]
    fn pip_line_continuations_keep_the_pinned_version() {
        let body = "\
flask==3.1.0 \\
    --hash=sha256:abc123
-r base.txt
";
        let contents = parse(Format::Pip, body).unwrap();
        assert_eq!(contents.packages, vec![package("flask", "3.1.0")]);
        assert!(contents.skipped.is_empty(), "{:?}", contents.skipped);
        assert!(contents.notes.iter().any(|note| note.contains("base.txt")));
    }

    /// sha512 of the empty string, base64: a valid SRI digest with a known hex.
    const EMPTY_SHA512: &str = "sha512-z4PhNX7vuL3xVChQ1m2AB9Yg5AULVxXcg/SpIdNs6c5H0NE8XYXysP+DGNKHfuwvY7kxvUdBeoGlODJ6+SfaPg==";
    /// sha256 of the empty string, base64.
    const EMPTY_SHA256: &str = "sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=";

    fn one_hash(packages: &[LockedPackage], algorithm: &str) -> LockHash {
        let hashes = &packages[0].hashes;
        assert_eq!(hashes.len(), 1, "{packages:?}");
        assert_eq!(hashes[0].algorithm, algorithm);
        assert!(
            hashes[0]
                .digest
                .chars()
                .all(|character| character.is_ascii_hexdigit()),
            "{hashes:?}"
        );
        hashes[0].clone()
    }

    #[test]
    fn npm_integrity_is_recorded_on_the_package() {
        let body = format!(
            r#"{{"lockfileVersion":3,"packages":{{
                "node_modules/a":{{"version":"1.0.0","integrity":"{EMPTY_SHA512}"}}
            }}}}"#
        );
        let packages = parse_npm(&body).unwrap().packages;
        let hash = one_hash(&packages, "sha512");
        assert_eq!(hash.digest.len(), 128);
        assert!(hash.digest.starts_with("cf83e135"), "{hash:?}");
    }

    /// `LockedPackage` identity is name@version: a re-hashed package is not a
    /// new dependency, so the flat diff stays empty. npm tarball swaps are
    /// still caught through `sources`.
    #[test]
    fn a_hash_only_change_is_not_a_new_dependency() {
        let lock = |integrity: &str| {
            format!(
                r#"{{"lockfileVersion":3,"packages":{{
                    "node_modules/a":{{"version":"1.0.0","integrity":"{integrity}"}}
                }}}}"#
            )
        };
        let base = parse_npm(&lock(EMPTY_SHA512)).unwrap();
        let current = parse_npm(&lock(EMPTY_SHA256)).unwrap();
        assert_eq!(base.packages, current.packages, "identity ignores hashes");
        assert_ne!(
            base.packages[0].hashes, current.packages[0].hashes,
            "the hashes themselves differ"
        );
        assert!(added(&current.packages, &base.packages).is_empty());
    }

    #[test]
    fn duplicate_entries_merge_their_hashes() {
        let body = format!(
            r#"{{"lockfileVersion":3,"packages":{{
                "node_modules/a":{{"version":"1.0.0","integrity":"{EMPTY_SHA512}"}},
                "node_modules/x/node_modules/a":{{"version":"1.0.0"}}
            }}}}"#
        );
        let packages = parse_npm(&body).unwrap().packages;
        assert_eq!(packages.len(), 1);
        one_hash(&packages, "sha512");
    }

    #[test]
    fn a_malformed_hash_is_not_recorded() {
        let body = r#"{"lockfileVersion":3,"packages":{
            "node_modules/a":{"version":"1.0.0","integrity":"sha512-not base64!"},
            "node_modules/b":{"version":"2.0.0","integrity":"sha512-AAAA"}
        }}"#;
        let packages = parse_npm(body).unwrap().packages;
        assert!(
            packages.iter().all(|package| package.hashes.is_empty()),
            "{packages:?}"
        );
    }

    #[test]
    fn pnpm_reads_inline_and_nested_integrity() {
        let body = format!(
            "packages:\n  inline@1.0.0:\n    resolution: {{integrity: {EMPTY_SHA512}}}\n  nested@2.0.0:\n    resolution:\n      integrity: {EMPTY_SHA512}\n"
        );
        let contents = parse(Format::Pnpm, &body).unwrap();
        assert_eq!(contents.packages.len(), 2);
        for package in &contents.packages {
            assert_eq!(package.hashes.len(), 1, "{}", package.name);
        }
    }

    #[test]
    fn yarn_records_integrity() {
        let body = format!(
            "# yarn lockfile v1\n\nis-number@7.0.0:\n  version \"7.0.0\"\n  integrity {EMPTY_SHA512}\n"
        );
        let contents = parse(Format::Yarn, &body).unwrap();
        one_hash(&contents.packages, "sha512");
    }

    #[test]
    fn bun_records_integrity_from_its_tuple() {
        let body = format!(r#"{{"packages":{{"a":["a@1.0.0","",{{}},"{EMPTY_SHA512}"]}}}}"#);
        let contents = parse(Format::Bun, &body).unwrap();
        one_hash(&contents.packages, "sha512");
    }

    #[test]
    fn deno_keeps_integrity_for_npm_and_jsr() {
        let body = format!(
            r#"{{"version":"5",
                "npm":{{"chalk@5.3.0":{{"integrity":"{EMPTY_SHA512}"}}}},
                "jsr":{{"@std/assert@1.0.0":{{"integrity":"{EMPTY_SHA256}"}}}}}}"#
        );
        let contents = parse(Format::Deno, &body).unwrap();
        one_hash(&contents.packages, "sha512");
        one_hash(&contents.jsr, "sha256");
    }

    #[test]
    fn cargo_records_the_checksum() {
        let checksum = "ab".repeat(32);
        let body = format!(
            "[[package]]\nname = \"serde\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"{checksum}\"\n"
        );
        let contents = parse(Format::Cargo, &body).unwrap();
        assert_eq!(contents.packages[0].hashes, vec![hash("sha256", &checksum)]);
    }

    #[test]
    fn composer_records_the_dist_shasum() {
        let sha1 = "ab".repeat(20);
        let body = format!(
            r#"{{"packages":[{{"name":"a/b","version":"1.0.0","dist":{{"shasum":"{sha1}"}}}}]}}"#
        );
        let contents = parse(Format::Composer, &body).unwrap();
        assert_eq!(contents.packages[0].hashes, vec![hash("sha1", &sha1)]);
    }

    #[test]
    fn nuget_records_the_content_hash() {
        let encoded = EMPTY_SHA512.trim_start_matches("sha512-");
        let body = format!(
            r#"{{"version":1,"dependencies":{{"net8.0":{{
                "A":{{"type":"Direct","resolved":"1.0.0","contentHash":"{encoded}"}}
            }}}}}}"#
        );
        let contents = parse(Format::NugetLock, &body).unwrap();
        let hash = one_hash(&contents.packages, "sha512");
        assert!(hash.digest.starts_with("cf83e135"), "{hash:?}");
    }

    #[test]
    fn pubspec_records_the_hosted_sha256() {
        let digest = "ab".repeat(32);
        let body = format!(
            "packages:\n  http:\n    description:\n      sha256: \"{digest}\"\n      url: \"https://pub.dev\"\n    source: hosted\n    version: \"1.2.2\"\n"
        );
        let contents = parse(Format::PubspecLock, &body).unwrap();
        assert_eq!(contents.packages[0].hashes, vec![hash("sha256", &digest)]);
    }

    #[test]
    fn gemfile_checksums_attach_to_the_gem_specs() {
        let digest = "ab".repeat(32);
        let body = format!(
            "GEM\n  remote: https://rubygems.org/\n  specs:\n    rack (3.0.0)\n\nCHECKSUMS\n  rack (3.0.0) sha256={digest}\n"
        );
        let contents = parse(Format::Gemfile, &body).unwrap();
        assert_eq!(contents.packages[0].hashes, vec![hash("sha256", &digest)]);
    }

    #[test]
    fn uv_records_sdist_and_wheel_hashes() {
        let digest = "ab".repeat(32);
        let body = format!(
            r#"
[[package]]
name = "flask"
version = "3.1.0"
source = {{ registry = "https://pypi.org/simple" }}
sdist = {{ url = "https://example.test/flask.tar.gz", hash = "sha256:{digest}" }}
wheels = [{{ url = "https://example.test/flask.whl", hash = "sha256:{digest}" }}]
"#
        );
        let contents = parse(Format::Uv, &body).unwrap();
        assert_eq!(contents.packages[0].hashes, vec![hash("sha256", &digest)]);
    }

    #[test]
    fn poetry_records_file_hashes_old_and_new() {
        let digest = "ab".repeat(32);
        let modern = format!(
            r#"
[[package]]
name = "flask"
version = "3.1.0"
files = [
    {{file = "flask.tar.gz", hash = "sha256:{digest}"}},
]
"#
        );
        let contents = parse(Format::Poetry, &modern).unwrap();
        assert_eq!(contents.packages[0].hashes, vec![hash("sha256", &digest)]);

        let legacy = format!(
            r#"
[[package]]
name = "flask"
version = "3.1.0"

[metadata]
lock-version = "1.1"

[metadata.files]
flask = [
    {{file = "flask.tar.gz", hash = "sha256:{digest}"}},
]
"#
        );
        let contents = parse(Format::Poetry, &legacy).unwrap();
        assert_eq!(contents.packages[0].hashes, vec![hash("sha256", &digest)]);
    }

    #[test]
    fn pipfile_records_hashes() {
        let digest = "ab".repeat(32);
        let body = format!(
            r#"{{"default":{{"requests":{{"version":"==2.32.3","hashes":["sha256:{digest}"]}}}}}}"#
        );
        let contents = parse(Format::Pipfile, &body).unwrap();
        assert_eq!(contents.packages[0].hashes, vec![hash("sha256", &digest)]);
    }

    #[test]
    fn pip_hashes_stay_with_their_requirement() {
        let digest = "ab".repeat(32);
        let other = "cd".repeat(32);
        let body =
            format!("flask==3.1.0 \\\n    --hash=sha256:{digest} \\\n    --hash=sha256:{other}\n");
        let contents = parse(Format::Pip, &body).unwrap();
        assert_eq!(
            contents.packages[0].hashes,
            vec![hash("sha256", &digest), hash("sha256", &other)]
        );
    }

    #[test]
    fn cargo_keeps_registry_packages_and_skips_git_and_path() {
        let body = r#"
version = 3

[[package]]
name = "serde"
version = "1.0.229"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "local-dep"
version = "0.1.0"

[[package]]
name = "git-dep"
version = "0.2.0"
source = "git+https://github.com/example/git-dep#abc123"
"#;
        let contents = parse(Format::Cargo, body).unwrap();
        assert_eq!(contents.packages, vec![package("serde", "1.0.229")]);
        assert_eq!(contents.skipped.len(), 1);
        assert!(contents.skipped[0].1.contains("git dependency"));
    }

    #[test]
    fn cargo_rejects_malformed_toml() {
        assert!(matches!(
            parse(Format::Cargo, "not = [valid"),
            Err(LockError::Malformed(_))
        ));
    }

    #[test]
    fn go_reads_require_blocks_and_single_lines() {
        let body = "\
module example.com/app

go 1.22

require github.com/gin-gonic/gin v1.9.1

require (
	golang.org/x/text v0.3.0 // indirect
	example.com/broken
)

replace example.com/old => example.com/new v1.0.0
";
        let contents = parse(Format::Go, body).unwrap();
        assert_eq!(
            contents.packages,
            vec![
                package("github.com/gin-gonic/gin", "v1.9.1"),
                package("golang.org/x/text", "v0.3.0")
            ]
        );
        assert_eq!(contents.skipped.len(), 1, "{:?}", contents.skipped);
    }

    #[test]
    fn version_one_lockfiles_are_rejected_with_guidance() {
        let error = parse_npm(r#"{ "lockfileVersion": 1, "dependencies": {} }"#).unwrap_err();
        assert!(matches!(error, LockError::UnsupportedVersion(1)));
        assert!(error.to_string().contains("npm install"));
    }

    #[test]
    fn v2_lockfiles_are_accepted() {
        let body =
            r#"{ "lockfileVersion": 2, "packages": { "node_modules/x": { "version": "1.0.0" } } }"#;
        assert_eq!(lock(body), vec![package("x", "1.0.0")]);
    }

    #[test]
    fn missing_packages_map_is_a_clear_error() {
        let error = parse_npm(r#"{ "lockfileVersion": 3 }"#).unwrap_err();
        assert!(error.to_string().contains("packages"));
    }

    #[test]
    fn malformed_json_is_rejected() {
        assert!(matches!(parse_npm("nope"), Err(LockError::Malformed(_))));
    }

    #[test]
    fn diff_reports_additions_and_version_bumps() {
        let base = vec![package("kept", "1.0.0"), package("bumped", "1.0.0")];
        let current = vec![
            package("kept", "1.0.0"),
            package("bumped", "2.0.0"),
            package("added", "0.1.0"),
        ];
        assert_eq!(
            added(&current, &base),
            vec![package("added", "0.1.0"), package("bumped", "2.0.0")]
        );
    }

    #[test]
    fn diff_is_empty_when_nothing_changed() {
        let packages = vec![package("a", "1.0.0")];
        assert!(added(&packages, &packages).is_empty());
    }

    #[test]
    fn non_registry_dependencies_are_noted_not_audited() {
        let yarn =
            "\"my-lib@git+ssh://git@github.com/me/my-lib.git#v1.0.0\":\n  version \"1.0.0\"\n";
        let contents = parse(Format::Yarn, yarn).unwrap();
        assert!(contents.packages.is_empty(), "{:?}", contents.packages);
        assert!(
            contents
                .notes
                .iter()
                .any(|note| note.contains("non-registry")),
            "{:?}",
            contents.notes
        );

        let npm = r#"{"lockfileVersion":3,"packages":{"":{"name":"p"},"node_modules/local":{"version":"0.0.1","resolved":"file:../local"}}}"#;
        let contents = parse(Format::Npm, npm).unwrap();
        assert!(contents.packages.is_empty(), "{:?}", contents.packages);
        assert!(
            contents
                .notes
                .iter()
                .any(|note| note.contains("non-registry"))
        );

        let bun =
            r#"{"lockfileVersion":1,"packages":{"my-lib":["github:me/my-lib#v1.0.0",{},"sha"]}}"#;
        let contents = parse(Format::Bun, bun).unwrap();
        assert!(contents.packages.is_empty(), "{:?}", contents.packages);
        assert!(
            contents
                .notes
                .iter()
                .any(|note| note.contains("non-registry"))
        );
    }

    #[test]
    fn a_private_cargo_registry_is_skipped_not_audited_as_crates_io() {
        let body = r#"
version = 3

[[package]]
name = "serde"
version = "1.0.229"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "internal-lib"
version = "1.0.0"
source = "registry+https://corp.example/index"

[[package]]
name = "sparse-ok"
version = "2.0.0"
source = "sparse+https://index.crates.io/"
"#;
        let contents = parse(Format::Cargo, body).unwrap();
        let names: Vec<&str> = contents.packages.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names, vec!["serde", "sparse-ok"]);
        assert_eq!(contents.skipped.len(), 1);
        assert_eq!(contents.skipped[0].0, "internal-lib@1.0.0");
        assert!(contents.skipped[0].1.contains("private registry"));
    }

    #[test]
    fn a_poetry_legacy_source_is_only_pypi_when_it_points_at_pypi() {
        let body = r#"
[[package]]
name = "flatbuffers"
version = "24.3.25"
description = ""
optional = false
python-versions = "*"

[package.source]
type = "legacy"
url = "https://pypi.org/simple"
reference = "PyPI"

[[package]]
name = "internal"
version = "1.0.0"
description = ""
optional = false
python-versions = "*"

[package.source]
type = "legacy"
url = "https://pypi.corp.example/simple"
reference = "corp"
"#;
        let contents = parse(Format::Poetry, body).unwrap();
        let names: Vec<&str> = contents.packages.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names, vec!["flatbuffers"]);
        assert_eq!(contents.skipped.len(), 1);
        assert!(contents.skipped[0].1.contains("not a PyPI package"));
    }

    #[test]
    fn pubspec_lock_with_multibyte_indent_is_an_error_not_a_panic() {
        let body = "packages:\n  \u{00a0}http:\n    source: hosted\n    version: \"1.2.2\"\n";
        let error = parse(Format::PubspecLock, body).unwrap_err();
        assert!(
            format!("{error}").contains("ASCII spaces"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn pubspec_lock_keeps_hosted_entries_and_reports_local_sources() {
        let body = r#"# Generated by pub
packages:
  http:
    dependency: "direct main"
    description:
      name: http
      sha256: "abc123"
      url: "https://pub.dev"
    source: hosted
    version: "1.2.2"
  flutter_bloc:
    dependency: transitive
    description:
      name: flutter_bloc
      sha256: "def456"
      url: "https://pub.dev"
    source: hosted
    version: "8.1.6"
  local_pkg:
    dependency: "direct main"
    description:
      path: "../local_pkg"
      relative: true
    source: path
    version: "0.1.0"
  git_pkg:
    dependency: "direct main"
    description:
      ref: main
      resolved-ref: "0123456789abcdef"
      url: "https://github.com/example/git_pkg.git"
    source: git
    version: "1.0.0"
  flutter:
    dependency: "direct main"
    description: flutter
    source: sdk
    version: "0.0.0"
sdks:
  dart: ">=3.0.0 <4.0.0"
"#;
        let contents = parse(Format::PubspecLock, body).unwrap();
        assert_eq!(
            contents.packages,
            vec![package("flutter_bloc", "8.1.6"), package("http", "1.2.2")]
        );
        assert_eq!(contents.skipped.len(), 3, "{:?}", contents.skipped);
        let reasons = contents
            .skipped
            .iter()
            .map(|(_, reason)| reason.as_str())
            .collect::<Vec<_>>()
            .join(" | ");
        assert!(reasons.contains("path dependency"), "{reasons}");
        assert!(reasons.contains("git dependency"), "{reasons}");
        assert!(reasons.contains("SDK package (flutter)"), "{reasons}");
    }

    #[test]
    fn pubspec_lock_skips_a_private_hosted_registry() {
        let body = r#"packages:
  internal_pkg:
    dependency: "direct main"
    description:
      name: internal_pkg
      url: "https://packages.example.test"
    source: hosted
    version: "1.0.0"
"#;
        let contents = parse(Format::PubspecLock, body).unwrap();
        assert!(contents.packages.is_empty());
        assert_eq!(contents.skipped.len(), 1);
        assert!(
            contents.skipped[0]
                .1
                .contains("hosted on https://packages.example.test")
        );
    }

    #[test]
    fn pubspec_lock_rejects_duplicate_package_keys() {
        let body = r#"packages:
  http:
    source: hosted
    version: "1.2.2"
  http:
    source: hosted
    version: "1.2.1"
"#;
        let error = parse(Format::PubspecLock, body).unwrap_err();
        assert!(
            error.to_string().contains("duplicate package key 'http'"),
            "{error}"
        );
    }

    #[test]
    fn pubspec_lock_rejects_malformed_yaml() {
        for body in [
            "packages:\n  http:\n    source: hosted\n    version: \"1.2.2\n",
            "packages:\n  http:\n   source: hosted\n",
            "packages:\n\thttp:\n\t\tsource: hosted\n",
            "not a lockfile\n",
        ] {
            assert!(
                matches!(
                    parse(Format::PubspecLock, body),
                    Err(LockError::Malformed(_))
                ),
                "accepted {body:?}"
            );
        }
    }

    #[test]
    fn io_errors_keep_the_cause_once_when_chained() {
        let error = LockError::Io {
            path: "Cargo.lock".to_string(),
            source: std::io::Error::new(std::io::ErrorKind::PermissionDenied, "denied"),
        };
        assert_eq!(error.to_string(), "could not read Cargo.lock");
        let chained = anyhow::Error::from(error);
        assert_eq!(format!("{chained:#}"), "could not read Cargo.lock: denied");
    }

    #[test]
    fn an_empty_pubspec_lock_is_valid_and_empty() {
        let contents = parse(Format::PubspecLock, "packages: {}\n").unwrap();
        assert!(contents.packages.is_empty());
        assert!(contents.skipped.is_empty());
    }
    #[test]
    fn yarn_aliases_resolve_to_the_installed_package() {
        assert_eq!(
            yarn_package_name("@typescript-eslint/parser-v2@npm:@typescript-eslint/parser@^2.26.0")
                .as_deref(),
            Some("@typescript-eslint/parser")
        );
        assert_eq!(
            yarn_package_name("alias@npm:real@^1.0.0").as_deref(),
            Some("real")
        );
        assert_eq!(
            yarn_package_name("pkg@patch:pkg@npm%3A1.2.3").as_deref(),
            Some("pkg")
        );
    }
}

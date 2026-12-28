//! Dependency graphs parsed from lockfiles. The graph is evidence, not a
//! resolver: every node and edge comes from a lockfile the package manager
//! already resolved, and nothing here fetches or executes anything.

use std::collections::{BTreeMap, HashMap};

use serde::Serialize;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct DependencyNode {
    pub name: String,
    pub version: String,
    /// npm install path, e.g. `node_modules/a/node_modules/b`.
    pub path: String,
    pub direct: bool,
    pub dev: bool,
    pub optional: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum EdgeKind {
    Normal,
    Dev,
    Optional,
    Peer,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct DependencyEdge {
    pub from: String,
    pub to: String,
    pub name: String,
    pub kind: EdgeKind,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct DependencyGraph {
    pub nodes: Vec<DependencyNode>,
    pub edges: Vec<DependencyEdge>,
    /// Paths of the root package's direct dependencies.
    pub roots: Vec<String>,
    /// Source-less workspace packages present as nodes (Cargo.lock).
    /// They are displayed as the project root, not as a dependency level.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub project_roots: Vec<String>,
    /// `from:name` pairs named in the lockfile but absent from it.
    pub unresolved: Vec<String>,
}

impl DependencyGraph {
    /// True when an entry could not be read well enough to become a node. A
    /// normal unresolved edge is still a complete graph; this is not.
    pub fn has_missing_versions(&self) -> bool {
        self.unresolved
            .iter()
            .any(|entry| entry.ends_with("(missing version)"))
    }
}

/// Build the graph for an npm `package-lock.json` v2/v3.
pub fn npm_from_package_lock(body: &str) -> Result<DependencyGraph, String> {
    let lockfile: serde_json::Value = serde_json::from_str(body)
        .map_err(|error| format!("invalid package-lock.json: {error}"))?;
    let version = lockfile["lockfileVersion"].as_u64().unwrap_or(0);
    if version < 2 {
        return Err(format!(
            "package-lock.json v{version} has no `packages` map; regenerate with npm 7 or newer"
        ));
    }
    let packages = lockfile["packages"]
        .as_object()
        .ok_or_else(|| "package-lock.json has no `packages` map".to_string())?;

    // npm records a workspace as a link entry at `node_modules/<name>` that
    // points at the directory holding the real package. The link has no
    // version; the target does. Resolve edges through this map so the target
    // is reachable instead of being reported missing and orphaned.
    let mut links: HashMap<String, String> = HashMap::new();
    for (path, entry) in packages {
        if path.is_empty() || entry["link"].as_bool() != Some(true) {
            continue;
        }
        let Some(target) = entry["resolved"].as_str() else {
            continue;
        };
        let target = link_target(path, target);
        if packages.contains_key(&target) {
            links.insert(path.clone(), target);
        }
    }

    let mut nodes: BTreeMap<String, DependencyNode> = BTreeMap::new();
    let mut unresolved = Vec::new();
    for (path, entry) in packages {
        if path.is_empty() || entry["link"].as_bool() == Some(true) {
            continue;
        }
        let Some(version) = entry["version"].as_str() else {
            unresolved.push(format!("{path} (missing version)"));
            continue;
        };
        let name = entry["name"]
            .as_str()
            .filter(|name| !name.is_empty())
            .map(str::to_string)
            .or_else(|| path.rsplit("node_modules/").next().map(str::to_string))
            .unwrap_or_default();
        if name.is_empty() {
            continue;
        }
        nodes.insert(
            path.clone(),
            DependencyNode {
                name,
                version: version.to_string(),
                path: path.clone(),
                direct: false,
                dev: entry["dev"].as_bool().unwrap_or(false),
                optional: entry["optional"].as_bool().unwrap_or(false),
            },
        );
    }

    let mut edges = Vec::new();
    let mut roots = Vec::new();
    for (from, entry) in packages {
        if !from.is_empty() && !nodes.contains_key(from) {
            continue;
        }
        let bases = resolution_bases(from);
        for (field, kind) in [
            ("dependencies", EdgeKind::Normal),
            ("devDependencies", EdgeKind::Dev),
            ("optionalDependencies", EdgeKind::Optional),
            ("peerDependencies", EdgeKind::Peer),
        ] {
            let Some(dependencies) = entry[field].as_object() else {
                continue;
            };
            for name in dependencies.keys() {
                match resolve(packages, &bases, name, &links) {
                    Some(to) if nodes.contains_key(&to) => {
                        if from.is_empty() {
                            roots.push(to.clone());
                        }
                        edges.push(DependencyEdge {
                            from: from.clone(),
                            to,
                            name: name.clone(),
                            kind,
                        });
                    }
                    _ => {
                        let bounded = bases.len() >= MAX_NODE_MODULES_DEPTH;
                        unresolved.push(format!(
                            "{}:{name}{}",
                            if from.is_empty() { "(root)" } else { from },
                            if bounded {
                                " (resolution search bounded at 128 levels)"
                            } else {
                                ""
                            }
                        ));
                    }
                }
            }
        }
    }
    // A lockfile whose root entry lists no dependencies still has a graph;
    // start from every package nothing depends on.
    if roots.is_empty() {
        let reached: std::collections::HashSet<&str> =
            edges.iter().map(|edge| edge.to.as_str()).collect();
        roots = nodes
            .keys()
            .filter(|path| !reached.contains(path.as_str()))
            .cloned()
            .collect();
    }
    roots.sort();
    roots.dedup();
    for path in &roots {
        if let Some(node) = nodes.get_mut(path) {
            node.direct = true;
        }
    }
    edges.sort_by(|left, right| {
        left.from
            .cmp(&right.from)
            .then(left.name.cmp(&right.name))
            .then(left.to.cmp(&right.to))
    });
    unresolved.sort();
    unresolved.dedup();

    Ok(DependencyGraph {
        nodes: nodes.into_values().collect(),
        edges,
        roots,
        project_roots: Vec::new(),
        unresolved,
    })
}

/// Node resolution: a dependency starts next to its dependent, then walks up
/// through `node_modules` to the root. The depth cap keeps a hostile nested
/// path from turning every dependency lookup into a quadratic scan.
const MAX_NODE_MODULES_DEPTH: usize = 128;

fn resolution_bases(from: &str) -> Vec<&str> {
    let mut bases = Vec::new();
    let mut base = from;
    loop {
        bases.push(base);
        if base.is_empty() || bases.len() >= MAX_NODE_MODULES_DEPTH {
            break;
        }
        base = match base.rfind("/node_modules/") {
            Some(index) => &base[..index],
            None => "",
        };
    }
    bases
}

fn resolve(
    packages: &serde_json::Map<String, serde_json::Value>,
    bases: &[&str],
    name: &str,
    links: &HashMap<String, String>,
) -> Option<String> {
    for base in bases {
        let candidate = if base.is_empty() {
            format!("node_modules/{name}")
        } else {
            format!("{base}/node_modules/{name}")
        };
        if packages.contains_key(&candidate) {
            return Some(
                links
                    .get(&candidate)
                    .cloned()
                    .unwrap_or_else(|| candidate.clone()),
            );
        }
    }
    None
}

/// The lockfile path a link points at. npm writes a repository-relative path
/// (`packages/x`); a path starting with `..` is relative to the link's parent.
fn link_target(link_path: &str, resolved: &str) -> String {
    if !resolved.starts_with('.') {
        return resolved.trim_start_matches("./").to_string();
    }
    let base = link_path
        .rsplit_once('/')
        .map(|(directory, _)| directory)
        .unwrap_or("");
    let mut parts: Vec<&str> = base.split('/').filter(|part| !part.is_empty()).collect();
    for part in resolved.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    parts.join("/")
}

/// Build the graph for a `Cargo.lock` (v3/v4).
///
/// Cargo records dependencies by name, optionally with a version and source.
/// A name with one version resolves directly; a name with several needs the
/// version Cargo wrote, otherwise the edge is reported unresolved rather than
/// guessed.
pub fn cargo_from_lock(body: &str) -> Result<DependencyGraph, String> {
    #[derive(serde::Deserialize)]
    struct Document {
        #[serde(default)]
        package: Vec<Package>,
    }
    #[derive(serde::Deserialize)]
    struct Package {
        name: String,
        version: String,
        #[serde(default)]
        source: Option<String>,
        #[serde(default)]
        dependencies: Vec<String>,
    }

    let document: Document =
        toml::from_str(body).map_err(|error| format!("invalid Cargo.lock: {error}"))?;
    if document.package.is_empty() {
        return Err("Cargo.lock has no packages".to_string());
    }

    let mut nodes = Vec::new();
    let mut by_key: std::collections::HashMap<(String, String), String> =
        std::collections::HashMap::new();
    let mut versions: std::collections::HashMap<String, Vec<String>> =
        std::collections::HashMap::new();
    let mut roots = Vec::new();
    let mut project_roots = Vec::new();
    for package in &document.package {
        let path = format!("{}@{}", package.name, package.version);
        by_key.insert(
            (package.name.clone(), package.version.clone()),
            path.clone(),
        );
        versions
            .entry(package.name.clone())
            .or_default()
            .push(package.version.clone());
        if package.source.is_none() {
            roots.push(path.clone());
            project_roots.push(path.clone());
        }
        nodes.push(DependencyNode {
            name: package.name.clone(),
            version: package.version.clone(),
            path,
            direct: false,
            dev: false,
            optional: false,
        });
    }

    let mut edges = Vec::new();
    let mut unresolved = Vec::new();
    for package in &document.package {
        let from = format!("{}@{}", package.name, package.version);
        for dependency in &package.dependencies {
            let mut parts = dependency.split_whitespace();
            let Some(name) = parts.next() else {
                continue;
            };
            let version = parts.next().filter(|part| !part.starts_with('('));
            let target = match version {
                Some(version) => by_key
                    .get(&(name.to_string(), version.to_string()))
                    .cloned(),
                None => match versions.get(name).map(Vec::as_slice) {
                    Some([only]) => by_key.get(&(name.to_string(), only.clone())).cloned(),
                    _ => None,
                },
            };
            match target {
                Some(to) => edges.push(DependencyEdge {
                    from: from.clone(),
                    to,
                    name: name.to_string(),
                    kind: EdgeKind::Normal,
                }),
                None => unresolved.push(format!("{from}:{dependency}")),
            }
        }
    }

    // A lockfile without a source-less root (unusual) gets every node that
    // nothing depends on, so the tree still shows something.
    if roots.is_empty() {
        let reached: std::collections::HashSet<&str> =
            edges.iter().map(|edge| edge.to.as_str()).collect();
        roots = nodes
            .iter()
            .filter(|node| !reached.contains(node.path.as_str()))
            .map(|node| node.path.clone())
            .collect();
    }
    let root_set: std::collections::HashSet<&str> = roots.iter().map(String::as_str).collect();
    for node in &mut nodes {
        node.direct = root_set.contains(node.path.as_str());
    }

    Ok(DependencyGraph {
        nodes,
        edges,
        roots,
        project_roots,
        unresolved,
    })
}

/// Build the graph part for a lockfile format that records edges.
pub(crate) fn parse_graph_only(
    format: &crate::lockfile::Format,
    body: &str,
) -> Result<Option<DependencyGraph>, String> {
    use crate::lockfile::Format;
    let graph = match format {
        Format::Npm => npm_from_package_lock(body)?,
        Format::Cargo => cargo_from_lock(body)?,
        Format::Yarn => yarn_from_lock(body)?,
        Format::Composer => composer_from_lock(body)?,
        Format::Poetry => poetry_from_lock(body)?,
        Format::Uv => uv_from_lock(body)?,
        Format::NugetLock => nuget_from_lock(body)?,
        Format::Gemfile => gemfile_from_lock(body)?,
        _ => return Ok(None),
    };
    Ok(Some(graph))
}

/// Build a graph for a lockfile format that records dependency edges.
/// Formats without edges (go.mod, gradle) return an explicit error.
pub fn tree_from_lock(
    format: &crate::lockfile::Format,
    body: &str,
) -> Result<DependencyGraph, String> {
    let parsed =
        crate::lockfile::parse_detailed(*format, body).map_err(|error| error.to_string())?;
    parsed
        .graph
        .ok_or_else(|| format!("{format:?} records no dependency edges; tree cannot graph it"))
}

fn graph_from(nodes: Vec<DependencyNode>, edges: Vec<DependencyEdge>) -> DependencyGraph {
    let reached: std::collections::HashSet<&str> =
        edges.iter().map(|edge| edge.to.as_str()).collect();
    let mut roots: Vec<String> = nodes
        .iter()
        .filter(|node| !reached.contains(node.path.as_str()))
        .map(|node| node.path.clone())
        .collect();
    roots.sort();
    let root_set: std::collections::HashSet<&str> = roots.iter().map(String::as_str).collect();
    let mut nodes = nodes;
    for node in &mut nodes {
        node.direct = root_set.contains(node.path.as_str());
    }
    DependencyGraph {
        nodes,
        edges,
        roots,
        project_roots: Vec::new(),
        unresolved: Vec::new(),
    }
}

fn node(name: &str, version: &str) -> DependencyNode {
    DependencyNode {
        name: name.to_string(),
        version: version.to_string(),
        path: format!("{name}@{version}"),
        direct: false,
        dev: false,
        optional: false,
    }
}

fn composer_from_lock(body: &str) -> Result<DependencyGraph, String> {
    #[derive(serde::Deserialize)]
    struct Document {
        #[serde(default)]
        packages: Vec<Package>,
        #[serde(default, rename = "packages-dev")]
        packages_dev: Vec<Package>,
    }
    #[derive(serde::Deserialize)]
    struct Package {
        name: String,
        version: String,
        #[serde(default)]
        require: std::collections::BTreeMap<String, String>,
    }

    let document: Document =
        serde_json::from_str(body).map_err(|error| format!("invalid composer.lock: {error}"))?;
    // packages-dev is Composer's dev scope; the edge keeps that scope.
    let packages: Vec<(&Package, bool)> = document
        .packages
        .iter()
        .map(|package| (package, false))
        .chain(document.packages_dev.iter().map(|package| (package, true)))
        .collect();
    if packages.is_empty() {
        return Err("composer.lock has no packages".to_string());
    }
    let mut by_name: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    for (package, _) in &packages {
        by_name.insert(package.name.to_ascii_lowercase(), package.version.clone());
    }
    let mut nodes = Vec::new();
    for (package, dev) in &packages {
        let mut item = node(&package.name, &package.version);
        item.dev = *dev;
        nodes.push(item);
    }
    let mut edges = Vec::new();
    for (package, dev) in &packages {
        let from = format!("{}@{}", package.name, package.version);
        for required in package.require.keys() {
            let Some(version) = by_name.get(&required.to_ascii_lowercase()) else {
                continue;
            };
            edges.push(DependencyEdge {
                from: from.clone(),
                to: format!("{required}@{version}"),
                name: required.clone(),
                kind: if *dev {
                    EdgeKind::Dev
                } else {
                    EdgeKind::Normal
                },
            });
        }
    }
    Ok(graph_from(nodes, edges))
}

fn poetry_from_lock(body: &str) -> Result<DependencyGraph, String> {
    #[derive(serde::Deserialize)]
    struct Document {
        #[serde(default)]
        package: Vec<Package>,
    }
    #[derive(serde::Deserialize)]
    struct Package {
        name: String,
        version: String,
        #[serde(default)]
        dependencies: std::collections::BTreeMap<String, toml::Value>,
        /// Poetry < 1.2 scope.
        #[serde(default)]
        category: Option<String>,
        /// Poetry >= 1.2 scope (`main`, `dev`, ...).
        #[serde(default)]
        groups: Vec<String>,
        #[serde(default)]
        optional: bool,
    }

    let document: Document =
        toml::from_str(body).map_err(|error| format!("invalid poetry.lock: {error}"))?;
    if document.package.is_empty() {
        return Err("poetry.lock has no packages".to_string());
    }
    let by_name: std::collections::HashMap<String, String> = document
        .package
        .iter()
        .map(|package| (package.name.to_ascii_lowercase(), package.version.clone()))
        .collect();
    let nodes = document
        .package
        .iter()
        .map(|package| {
            let mut item = node(&package.name, &package.version);
            item.dev = poetry_dev(package.category.as_deref(), &package.groups);
            item.optional = package.optional;
            item
        })
        .collect();
    let mut edges = Vec::new();
    for package in &document.package {
        let from = format!("{}@{}", package.name, package.version);
        let source_dev = poetry_dev(package.category.as_deref(), &package.groups);
        for (required, requirement) in &package.dependencies {
            let Some(version) = by_name.get(&required.to_ascii_lowercase()) else {
                continue;
            };
            let optional = requirement
                .as_table()
                .and_then(|table| table.get("optional"))
                .and_then(toml::Value::as_bool)
                .unwrap_or(false);
            edges.push(DependencyEdge {
                from: from.clone(),
                to: format!("{required}@{version}"),
                name: required.clone(),
                kind: if optional {
                    EdgeKind::Optional
                } else if source_dev {
                    EdgeKind::Dev
                } else {
                    EdgeKind::Normal
                },
            });
        }
    }
    Ok(graph_from(nodes, edges))
}

/// A Poetry package is dev scope when it is in the `dev` category or has
/// groups and none of them is `main`.
fn poetry_dev(category: Option<&str>, groups: &[String]) -> bool {
    category == Some("dev") || (!groups.is_empty() && !groups.iter().any(|group| group == "main"))
}

fn uv_from_lock(body: &str) -> Result<DependencyGraph, String> {
    #[derive(serde::Deserialize)]
    struct Document {
        #[serde(default)]
        package: Vec<Package>,
    }
    #[derive(serde::Deserialize)]
    struct Package {
        name: String,
        version: String,
        #[serde(default)]
        source: Option<toml::Value>,
        #[serde(default)]
        dependencies: Vec<Dependency>,
        /// `[package.dev-dependencies]`, one list per group.
        #[serde(default, rename = "dev-dependencies")]
        dev_dependencies: std::collections::BTreeMap<String, Vec<Dependency>>,
    }
    #[derive(serde::Deserialize)]
    struct Dependency {
        name: String,
        /// Present when uv locked multiple versions of one name under
        /// different environment markers.
        #[serde(default)]
        version: Option<String>,
        #[serde(default)]
        source: Option<toml::Value>,
    }

    let document: Document =
        toml::from_str(body).map_err(|error| format!("invalid uv.lock: {error}"))?;
    if document.package.is_empty() {
        return Err("uv.lock has no packages".to_string());
    }
    let resolve = |dependency: &Dependency| -> Option<(String, String)> {
        let mut candidates: Vec<&Package> = document
            .package
            .iter()
            .filter(|package| package.name.eq_ignore_ascii_case(&dependency.name))
            .collect();
        if let Some(source) = &dependency.source {
            candidates.retain(|package| package.source.as_ref() == Some(source));
        }
        if let Some(version) = &dependency.version {
            candidates.retain(|package| &package.version == version);
        } else if candidates.len() != 1 {
            // A name-only reference is safe only when it is unambiguous.
            return None;
        }
        candidates
            .first()
            .map(|package| (package.name.clone(), package.version.clone()))
    };
    let nodes = document
        .package
        .iter()
        .map(|package| node(&package.name, &package.version))
        .collect();
    let mut edges = Vec::new();
    for package in &document.package {
        let from = format!("{}@{}", package.name, package.version);
        for dependency in &package.dependencies {
            let Some((name, version)) = resolve(dependency) else {
                continue;
            };
            edges.push(DependencyEdge {
                from: from.clone(),
                to: format!("{name}@{version}"),
                name: dependency.name.clone(),
                kind: EdgeKind::Normal,
            });
        }
        // Dev group dependencies are resolved by uv but are not runtime scope.
        for dependencies in package.dev_dependencies.values() {
            for dependency in dependencies {
                let Some((name, version)) = resolve(dependency) else {
                    continue;
                };
                edges.push(DependencyEdge {
                    from: from.clone(),
                    to: format!("{name}@{version}"),
                    name: dependency.name.clone(),
                    kind: EdgeKind::Dev,
                });
            }
        }
    }
    Ok(graph_from(nodes, edges))
}

fn nuget_from_lock(body: &str) -> Result<DependencyGraph, String> {
    let document: serde_json::Value = serde_json::from_str(body)
        .map_err(|error| format!("invalid packages.lock.json: {error}"))?;
    let Some(frameworks) = document
        .get("dependencies")
        .and_then(serde_json::Value::as_object)
    else {
        return Err("packages.lock.json has no `dependencies` map".to_string());
    };
    let mut versions: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    for framework in frameworks.values() {
        let Some(packages) = framework.as_object() else {
            continue;
        };
        for (name, entry) in packages {
            let version = entry
                .get("resolved")
                .and_then(serde_json::Value::as_str)
                .or_else(|| entry.get("requested").and_then(serde_json::Value::as_str))
                .unwrap_or("unknown");
            versions
                .entry(name.clone())
                .or_insert_with(|| version.to_string());
        }
    }
    if versions.is_empty() {
        return Err("packages.lock.json has no resolved packages".to_string());
    }
    let nodes: Vec<DependencyNode> = versions
        .iter()
        .map(|(name, version)| node(name, version))
        .collect();
    let mut edges = Vec::new();
    for framework in frameworks.values() {
        let Some(packages) = framework.as_object() else {
            continue;
        };
        for (name, entry) in packages {
            let Some(version) = versions.get(name) else {
                continue;
            };
            let from = format!("{name}@{version}");
            let Some(dependencies) = entry
                .get("dependencies")
                .and_then(serde_json::Value::as_object)
            else {
                continue;
            };
            for dependency in dependencies.keys() {
                let Some(dep_version) = versions.get(dependency) else {
                    continue;
                };
                edges.push(DependencyEdge {
                    from: from.clone(),
                    to: format!("{dependency}@{dep_version}"),
                    name: dependency.clone(),
                    kind: EdgeKind::Normal,
                });
            }
        }
    }
    Ok(graph_from(nodes, edges))
}

fn yarn_from_lock(body: &str) -> Result<DependencyGraph, String> {
    fn descriptor(raw: &str) -> Option<(String, String)> {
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
    fn dependency(raw: &str) -> Option<(String, String)> {
        let raw = raw.trim();
        let colon = raw.find(':');
        let space = raw.find(char::is_whitespace);
        if colon.is_some() && (space.is_none() || colon < space) {
            let (name, rest) = raw.split_once(':')?;
            let name = name.trim().trim_matches('"');
            let range = rest.trim().trim_matches('"');
            return (!name.is_empty() && !range.is_empty())
                .then(|| (name.to_string(), range.to_string()));
        }
        let mut parts = raw.splitn(2, char::is_whitespace);
        let name = parts.next()?.trim_matches('"');
        let range = parts.next()?.trim().trim_matches('"');
        (!name.is_empty() && !range.is_empty()).then(|| (name.to_string(), range.to_string()))
    }
    struct Entry {
        selectors: Vec<(String, String)>,
        name: String,
        version: String,
        dependencies: Vec<(String, String)>,
    }

    let lines: Vec<&str> = body.lines().collect();
    let mut entries = Vec::new();
    let mut index = 0;
    while index < lines.len() {
        let line = lines[index];
        if line.trim().is_empty()
            || line.trim_start().starts_with('#')
            || line.starts_with([' ', '\t'])
        {
            index += 1;
            continue;
        }
        let Some(header) = line.trim_end().strip_suffix(':') else {
            index += 1;
            continue;
        };
        let selectors_raw: Vec<String> = header
            .split(',')
            .map(|selector| selector.trim().trim_matches('"').to_string())
            .collect();
        let selector = selectors_raw.first().cloned().unwrap_or_default();
        let mut version = None;
        let mut dependencies: Vec<(String, String)> = Vec::new();
        let mut cursor = index + 1;
        let mut in_dependencies = false;
        while cursor < lines.len() && lines[cursor].starts_with([' ', '\t']) {
            let field = lines[cursor].trim();
            let indent = lines[cursor].len() - lines[cursor].trim_start().len();
            if field.starts_with("version ") || field.starts_with("version:") {
                version = Some(
                    field
                        .split_once(' ')
                        .or_else(|| field.split_once(':'))
                        .map(|(_, rest)| rest.trim().trim_matches('"').to_string())
                        .unwrap_or_default(),
                );
            } else if field.starts_with("dependencies:") {
                in_dependencies = true;
            } else if in_dependencies && indent >= 4 {
                if let Some(dep) = dependency(field) {
                    dependencies.push(dep);
                }
            } else if indent <= 2 {
                in_dependencies = false;
            }
            cursor += 1;
        }
        index = cursor;
        let Some(version) = version else { continue };
        if version.starts_with("0.0.0-use.local") || selector == "__metadata" {
            continue;
        }
        if [
            "git+",
            "git:",
            "@file:",
            "@link:",
            "@workspace:",
            "@github:",
            "@http",
        ]
        .iter()
        .any(|marker| selector.contains(marker))
        {
            continue;
        }
        let Some((_declared, _)) = descriptor(&selector) else {
            continue;
        };
        let Some(name) = crate::lockfile::yarn_package_name(&selector) else {
            continue;
        };
        entries.push(Entry {
            selectors: selectors_raw
                .iter()
                .filter_map(|raw| descriptor(raw))
                .collect(),
            name,
            version,
            dependencies,
        });
    }
    if entries.is_empty() {
        return Err("yarn.lock has no readable entries".to_string());
    }
    let mut nodes = Vec::new();
    let mut selector_map: std::collections::HashMap<(String, String), (String, String)> =
        std::collections::HashMap::new();
    for entry in &entries {
        nodes.push(node(&entry.name, &entry.version));
        for (name, range) in &entry.selectors {
            selector_map.insert(
                (name.clone(), range.clone()),
                (entry.name.clone(), entry.version.clone()),
            );
        }
    }
    let mut edges = Vec::new();
    let mut unresolved = Vec::new();
    for entry in &entries {
        let from = format!("{}@{}", entry.name, entry.version);
        for (name, range) in &entry.dependencies {
            let lookup = selector_map
                .get(&(name.clone(), range.clone()))
                .or_else(|| selector_map.get(&(name.clone(), format!("npm:{range}"))));
            match lookup {
                Some((to_name, to_version)) => edges.push(DependencyEdge {
                    from: from.clone(),
                    to: format!("{to_name}@{to_version}"),
                    name: to_name.clone(),
                    kind: EdgeKind::Normal,
                }),
                None => unresolved.push(format!("{from}:{name}@{range}")),
            }
        }
    }
    let mut graph = graph_from(nodes, edges);
    graph.unresolved = unresolved;
    Ok(graph)
}

fn gemfile_from_lock(body: &str) -> Result<DependencyGraph, String> {
    let mut nodes = Vec::new();
    let mut edges = Vec::new();
    let mut direct: Vec<String> = Vec::new();
    let mut section = "";
    let mut current: Option<(String, String)> = None;
    for raw in body.lines() {
        let line = raw.trim_end();
        if line.trim().is_empty() {
            continue;
        }
        let indent = line.len() - line.trim_start().len();
        if indent == 0 {
            section = line.trim();
            current = None;
            continue;
        }
        match section {
            "GEM" | "GIT" | "PATH" => {
                if indent == 4 {
                    let trimmed = line.trim();
                    let (name, version) = trimmed
                        .split_once('(')
                        .map(|(name, version)| (name.trim(), version.trim_end_matches(')').trim()))
                        .unwrap_or((trimmed, "unknown"));
                    let version = version.split_whitespace().next().unwrap_or(version);
                    nodes.push(node(name, version));
                    current = Some((name.to_string(), version.to_string()));
                } else if indent >= 6
                    && let Some((name, _)) = line.trim().split_once(' ')
                    && let Some((from_name, from_version)) = &current
                {
                    edges.push(DependencyEdge {
                        from: format!("{from_name}@{from_version}"),
                        to: format!("{name}@unknown"),
                        name: name.to_string(),
                        kind: EdgeKind::Normal,
                    });
                }
            }
            "DEPENDENCIES" => {
                let name = line
                    .trim()
                    .split([' ', '(', '!'])
                    .next()
                    .unwrap_or_default()
                    .to_string();
                if !name.is_empty() {
                    direct.push(name);
                }
            }
            _ => {}
        }
    }
    if nodes.is_empty() {
        return Err("Gemfile.lock has no specs".to_string());
    }
    let by_name: std::collections::HashMap<String, String> = nodes
        .iter()
        .map(|node| (node.name.clone(), node.version.clone()))
        .collect();
    let mut resolved = Vec::new();
    for edge in edges {
        let Some(version) = by_name.get(&edge.name) else {
            continue;
        };
        resolved.push(DependencyEdge {
            to: format!("{}@{version}", edge.name),
            ..edge
        });
    }
    let mut graph = graph_from(nodes, resolved);
    if !direct.is_empty() {
        let paths: Vec<String> = direct
            .iter()
            .filter_map(|name| by_name.get(name).map(|version| format!("{name}@{version}")))
            .collect();
        if !paths.is_empty() {
            graph.roots = paths;
            let roots: std::collections::HashSet<&str> =
                graph.roots.iter().map(String::as_str).collect();
            for node in &mut graph.nodes {
                node.direct = roots.contains(node.path.as_str());
            }
        }
    }
    Ok(graph)
}

/// Render a readable tree. Cycles (possible through peer edges) are cut with a
/// visited set, and both depth and line count are bounded.
pub fn render_tree(graph: &DependencyGraph, lockfile: &str) -> String {
    render_tree_with_depth(graph, lockfile, Some(MAX_TREE_DEPTH + 1))
}

/// Render the tree limited to `max_depth` dependency levels (1 = direct
/// dependencies only; `None` = the full tree).
pub fn render_tree_with_depth(
    graph: &DependencyGraph,
    lockfile: &str,
    max_depth: Option<usize>,
) -> String {
    const MAX_LINES: usize = 2_000;

    let by_path: HashMap<&str, &DependencyNode> = graph
        .nodes
        .iter()
        .map(|node| (node.path.as_str(), node))
        .collect();
    let mut children: HashMap<&str, Vec<&DependencyEdge>> = HashMap::new();
    for edge in &graph.edges {
        children.entry(edge.from.as_str()).or_default().push(edge);
    }
    for list in children.values_mut() {
        list.sort_by(|left, right| left.name.cmp(&right.name));
    }

    let mut out = format!(
        "{lockfile}: {} packages, {} direct\n",
        graph.nodes.len(),
        graph.nodes.iter().filter(|node| node.direct).count()
    );
    let project_roots: std::collections::HashSet<&str> =
        graph.project_roots.iter().map(String::as_str).collect();
    let mut lines = 0;
    let mut stack: Vec<String> = Vec::new();
    for (index, root) in graph.roots.iter().enumerate() {
        let depth = if project_roots.contains(root.as_str()) {
            0
        } else {
            1
        };
        walk(
            root,
            "",
            index + 1 == graph.roots.len(),
            depth,
            &by_path,
            &children,
            &mut stack,
            &mut out,
            &mut lines,
            MAX_LINES,
            max_depth,
        );
    }
    if lines >= MAX_LINES {
        out.push_str("  … tree truncated\n");
    }
    if !graph.unresolved.is_empty() {
        out.push_str("not in the lockfile: ");
        let shown = graph
            .unresolved
            .iter()
            .take(10)
            .cloned()
            .collect::<Vec<_>>()
            .join(", ");
        out.push_str(&shown);
        if graph.unresolved.len() > 10 {
            out.push_str(&format!(" (+{} more)", graph.unresolved.len() - 10));
        }
        out.push('\n');
    }
    out
}

/// Maximum depth used by callers that still ask for the full graph.
const MAX_TREE_DEPTH: usize = 20;

#[allow(clippy::too_many_arguments)]
fn walk(
    path: &str,
    prefix: &str,
    last: bool,
    depth: usize,
    nodes: &HashMap<&str, &DependencyNode>,
    children: &HashMap<&str, Vec<&DependencyEdge>>,
    stack: &mut Vec<String>,
    out: &mut String,
    lines: &mut usize,
    max_lines: usize,
    max_depth: Option<usize>,
) {
    if *lines >= max_lines || max_depth.is_some_and(|limit| depth > limit) {
        return;
    }
    let Some(node) = nodes.get(path) else {
        return;
    };
    let connector = if last { "└── " } else { "├── " };
    if stack.iter().any(|seen| seen == path) {
        out.push_str(&format!(
            "{prefix}{connector}{}@{} (cycle)\n",
            node.name, node.version
        ));
        *lines += 1;
        return;
    }
    let mut marker = String::new();
    if node.dev {
        marker.push_str(" [dev]");
    }
    if node.optional {
        marker.push_str(" [optional]");
    }
    out.push_str(&format!(
        "{prefix}{connector}{}@{}{marker}\n",
        node.name, node.version
    ));
    *lines += 1;
    stack.push(path.to_string());
    let child_prefix = format!("{prefix}{}", if last { "    " } else { "│   " });
    if let Some(edges) = children.get(path) {
        let count = edges.len();
        for (index, edge) in edges.iter().enumerate() {
            walk(
                &edge.to,
                &child_prefix,
                index + 1 == count,
                depth + 1,
                nodes,
                children,
                stack,
                out,
                lines,
                max_lines,
                max_depth,
            );
        }
    }
    stack.pop();
}

/// Up to `max_paths` shortest root-to-package chains, each rendered as
/// `name@version`. Empty when the node is absent or no root reaches it.
pub fn paths_to(
    graph: &DependencyGraph,
    target: &str,
    max_paths: usize,
    max_depth: usize,
) -> Vec<Vec<String>> {
    paths_with(&GraphIndex::new(graph), target, max_paths, max_depth)
}

/// The reverse edges and root set, built once for a batch of targets.
struct GraphIndex<'a> {
    nodes: std::collections::HashMap<&'a str, &'a DependencyNode>,
    parents: std::collections::HashMap<&'a str, Vec<&'a str>>,
    roots: std::collections::HashSet<&'a str>,
}

impl<'a> GraphIndex<'a> {
    fn new(graph: &'a DependencyGraph) -> Self {
        let nodes: std::collections::HashMap<&str, &DependencyNode> = graph
            .nodes
            .iter()
            .map(|node| (node.path.as_str(), node))
            .collect();
        let roots: std::collections::HashSet<&str> =
            graph.roots.iter().map(String::as_str).collect();
        let mut parents: std::collections::HashMap<&str, Vec<&str>> =
            std::collections::HashMap::new();
        for edge in &graph.edges {
            parents
                .entry(edge.to.as_str())
                .or_default()
                .push(edge.from.as_str());
        }
        for list in parents.values_mut() {
            list.sort_unstable();
            list.dedup();
        }
        Self {
            nodes,
            parents,
            roots,
        }
    }
}

fn paths_with(
    index: &GraphIndex<'_>,
    target: &str,
    max_paths: usize,
    max_depth: usize,
) -> Vec<Vec<String>> {
    use std::collections::{HashSet, VecDeque};

    if max_paths == 0 {
        return Vec::new();
    }
    if !index.nodes.contains_key(target) {
        return Vec::new();
    }

    // Breadth-first backwards from the target, so the shortest chain wins and
    // cycles are cut by refusing to revisit a node already on this chain.
    //
    // A dense graph can reach the same node through thousands of chains, and
    // cloning every one is what made a crafted lockfile cost minutes of CPU.
    // Expanding each (node, depth) once and capping total expansions keeps the
    // worst case bounded while still finding the shortest paths.
    const MAX_EXPANSIONS: usize = 20_000;
    let mut seen: HashSet<(String, usize)> = HashSet::new();
    let mut expansions = 0usize;
    let mut queue = VecDeque::from([vec![target]]);
    let mut found: Vec<Vec<String>> = Vec::new();
    while let Some(chain) = queue.pop_front() {
        let Some(current) = chain.last() else {
            continue;
        };
        if index.roots.contains(current) {
            let mut path = chain.clone();
            path.reverse();
            let rendered: Vec<String> = path
                .iter()
                .filter_map(|path| index.nodes.get(path))
                .map(|node| format!("{}@{}", node.name, node.version))
                .collect();
            if !found.contains(&rendered) {
                found.push(rendered);
                if found.len() >= max_paths {
                    break;
                }
            }
            continue;
        }
        if chain.len() > max_depth {
            continue;
        }
        if expansions >= MAX_EXPANSIONS {
            break;
        }
        if !seen.insert((current.to_string(), chain.len())) {
            continue;
        }
        expansions += 1;
        for parent in index.parents.get(current).into_iter().flatten() {
            if chain.iter().any(|seen| seen == parent) {
                continue;
            }
            let mut next = chain.clone();
            next.push(parent);
            queue.push_back(next);
        }
    }
    found.sort_by(|left, right| left.len().cmp(&right.len()).then(left.cmp(right)));
    found
}

/// Fill `dependency_paths` on reports whose name and version appear in the
/// graph. Reports for packages the lockfile does not place are left empty, so
/// nothing is invented.
pub fn attach_dependency_paths(
    graph: &DependencyGraph,
    reports: &mut [crate::model::PackageReport],
) {
    use std::collections::HashMap;

    const MAX_PATHS: usize = 3;
    const MAX_DEPTH: usize = 20;

    let mut by_package: HashMap<(&str, &str), Vec<&str>> = HashMap::new();
    for node in &graph.nodes {
        by_package
            .entry((node.name.as_str(), node.version.as_str()))
            .or_default()
            .push(node.path.as_str());
    }
    // One index for the whole batch, and one result per node path: rebuilding
    // the reverse edges per report was O(N*E) on large lockfiles.
    let index = GraphIndex::new(graph);
    let mut cache: HashMap<&str, Vec<Vec<String>>> = HashMap::new();
    for report in reports {
        let key = (report.name.as_str(), report.version.as_str());
        let Some(node_paths) = by_package.get(&key) else {
            continue;
        };
        let mut paths: Vec<Vec<String>> = Vec::new();
        for node_path in node_paths {
            let found = cache
                .entry(node_path)
                .or_insert_with(|| paths_with(&index, node_path, MAX_PATHS, MAX_DEPTH));
            for path in found.iter() {
                if !paths.contains(path) {
                    paths.push(path.clone());
                }
            }
        }
        paths.sort_by(|left, right| left.len().cmp(&right.len()).then(left.cmp(right)));
        paths.truncate(MAX_PATHS);
        report.dependency_paths = paths;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NESTED: &str = r#"{
      "lockfileVersion": 3,
      "packages": {
        "": {"dependencies": {"a": "^1"}},
        "node_modules/a": {"version": "1.0.0", "dependencies": {"b": "^1"}},
        "node_modules/a/node_modules/b": {"version": "2.0.0"},
        "node_modules/b": {"version": "1.0.0"}
      }
    }"#;

    #[test]
    fn nested_versions_resolve_to_the_nearest_node_modules() {
        let graph = npm_from_package_lock(NESTED).unwrap();
        assert!(graph.edges.iter().any(|edge| {
            edge.from == "node_modules/a"
                && edge.to == "node_modules/a/node_modules/b"
                && edge.kind == EdgeKind::Normal
        }));
        assert_eq!(
            graph
                .edges
                .iter()
                .filter(|edge| edge.from == "node_modules/a")
                .count(),
            1,
            "a resolves b to its nested copy, not the root copy: {graph:?}"
        );
        assert!(
            graph
                .nodes
                .iter()
                .any(|node| node.path == "node_modules/b" && node.version == "1.0.0"),
            "the root b is still a node: {graph:?}"
        );
    }

    #[test]
    fn a_package_entry_without_a_version_is_reported_unresolved() {
        let body = r#"{
            "lockfileVersion": 3,
            "packages": {
                "": {"dependencies": {"a": "^1"}},
                "node_modules/a": {"version": "1.0.0"},
                "node_modules/broken": {"resolved": "https://example.test/broken.tgz"}
            }
        }"#;
        let graph = npm_from_package_lock(body).unwrap();
        assert!(
            graph
                .unresolved
                .iter()
                .any(|entry| entry.contains("missing version")),
            "{:?}",
            graph.unresolved
        );
        let tree = render_tree(&graph, "package-lock.json");
        assert!(tree.contains("missing version"), "{tree}");
    }

    #[test]
    fn v1_lockfiles_are_refused_with_an_explanation() {
        let error = npm_from_package_lock(r#"{"lockfileVersion":1}"#).unwrap_err();
        assert!(error.contains("npm 7"), "{error}");
    }

    #[test]
    fn paths_start_at_the_root_and_use_the_nearest_copy() {
        let graph = npm_from_package_lock(NESTED).unwrap();
        assert_eq!(
            paths_to(&graph, "node_modules/a", 3, 20),
            vec![vec!["a@1.0.0".to_string()]]
        );
        assert_eq!(
            paths_to(&graph, "node_modules/a/node_modules/b", 3, 20),
            vec![vec!["a@1.0.0".to_string(), "b@2.0.0".to_string()]]
        );
        // The root-level b is present but no root dependency reaches it.
        assert!(paths_to(&graph, "node_modules/b", 3, 20).is_empty());
        assert!(paths_to(&graph, "node_modules/missing", 3, 20).is_empty());
    }

    #[test]
    fn paths_are_capped_and_cycles_terminate() {
        let graph = DependencyGraph {
            nodes: vec![
                DependencyNode {
                    name: "a".into(),
                    version: "1".into(),
                    path: "node_modules/a".into(),
                    direct: true,
                    dev: false,
                    optional: false,
                },
                DependencyNode {
                    name: "b".into(),
                    version: "1".into(),
                    path: "node_modules/b".into(),
                    direct: false,
                    dev: false,
                    optional: false,
                },
                DependencyNode {
                    name: "c".into(),
                    version: "1".into(),
                    path: "node_modules/c".into(),
                    direct: false,
                    dev: false,
                    optional: false,
                },
            ],
            edges: vec![
                DependencyEdge {
                    from: "node_modules/a".into(),
                    to: "node_modules/b".into(),
                    name: "b".into(),
                    kind: EdgeKind::Normal,
                },
                DependencyEdge {
                    from: "node_modules/b".into(),
                    to: "node_modules/c".into(),
                    name: "c".into(),
                    kind: EdgeKind::Normal,
                },
                DependencyEdge {
                    from: "node_modules/c".into(),
                    to: "node_modules/a".into(),
                    name: "a".into(),
                    kind: EdgeKind::Peer,
                },
            ],
            roots: vec!["node_modules/a".into()],
            project_roots: Vec::new(),
            unresolved: vec![],
        };
        let paths = paths_to(&graph, "node_modules/c", 3, 20);
        assert_eq!(
            paths,
            vec![vec![
                "a@1".to_string(),
                "b@1".to_string(),
                "c@1".to_string()
            ]]
        );
    }

    #[test]
    fn every_format_with_edges_builds_a_tree() {
        let cases: &[(&str, &str, &str, &str)] = &[
            (
                "composer",
                r#"{"packages":[{"name":"a/b","version":"1.0.0","require":{"c/d":"^1"}},{"name":"c/d","version":"2.0.0"}]}"#,
                "a/b@1.0.0",
                "c/d@2.0.0",
            ),
            (
                "poetry",
                "[[package]]\nname = \"a\"\nversion = \"1.0.0\"\n[package.dependencies]\nb = \"^1\"\n[[package]]\nname = \"b\"\nversion = \"1.0.0\"\n",
                "a@1.0.0",
                "b@1.0.0",
            ),
            (
                "uv",
                "[[package]]\nname = \"a\"\nversion = \"1.0.0\"\ndependencies = [{ name = \"b\" }]\n[[package]]\nname = \"b\"\nversion = \"1.0.0\"\n",
                "a@1.0.0",
                "b@1.0.0",
            ),
            (
                "nuget",
                r#"{"version":1,"dependencies":{"net8.0":{"A":{"type":"Direct","resolved":"1.0.0","dependencies":{"B":"2.0.0"}},"B":{"type":"Transitive","resolved":"2.0.0"}}}}"#,
                "A@1.0.0",
                "B@2.0.0",
            ),
            (
                "yarn",
                "# yarn lockfile v1\na@^1.0.0:\n  version \"1.0.0\"\n  dependencies:\n    b \"^1.0.0\"\nb@^1.0.0:\n  version \"2.0.0\"\n",
                "a@1.0.0",
                "b@2.0.0",
            ),
            (
                "gem",
                "GEM\n  remote: https://rubygems.org/\n  specs:\n    a (1.0.0)\n      b (>= 1)\n    b (2.0.0)\n\nDEPENDENCIES\n  a\n",
                "a@1.0.0",
                "b@2.0.0",
            ),
        ];
        for (name, body, root, child) in cases {
            let format = match *name {
                "composer" => crate::lockfile::Format::Composer,
                "poetry" => crate::lockfile::Format::Poetry,
                "uv" => crate::lockfile::Format::Uv,
                "nuget" => crate::lockfile::Format::NugetLock,
                "yarn" => crate::lockfile::Format::Yarn,
                _ => crate::lockfile::Format::Gemfile,
            };
            let graph =
                tree_from_lock(&format, body).unwrap_or_else(|error| panic!("{name}: {error}"));
            assert_eq!(graph.nodes.len(), 2, "{name}");
            assert_eq!(graph.roots, vec![root.to_string()], "{name}");
            assert_eq!(graph.edges.len(), 1, "{name}: {:?}", graph.edges);
            assert_eq!(graph.edges[0].to, child.to_string(), "{name}");
        }
    }

    #[test]
    fn formats_without_edges_say_so() {
        assert!(tree_from_lock(&crate::lockfile::Format::Go, "module x\n").is_err());
        assert!(tree_from_lock(&crate::lockfile::Format::Gradle, "a:b:1=1\n").is_err());
    }

    #[test]
    fn cargo_lock_builds_edges_and_roots() {
        let body = r#"
version = 4

[[package]]
name = "app"
version = "0.1.0"
dependencies = ["left", "right 2.0.0"]

[[package]]
name = "left"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
dependencies = ["shared"]

[[package]]
name = "right"
version = "2.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
dependencies = ["shared"]

[[package]]
name = "shared"
version = "3.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
"#;
        let graph = cargo_from_lock(body).unwrap();
        assert_eq!(graph.nodes.len(), 4);
        assert_eq!(graph.roots, vec!["app@0.1.0"]);
        assert_eq!(graph.edges.len(), 4, "{:?}", graph.edges);
        assert!(graph.unresolved.is_empty(), "{:?}", graph.unresolved);
        assert!(graph.nodes.iter().find(|n| n.name == "app").unwrap().direct);
        let tree = render_tree(&graph, "Cargo.lock");
        assert!(tree.contains("left@1.0.0"), "{tree}");
        assert!(tree.contains("shared@3.0.0"), "{tree}");
    }

    #[test]
    fn cargo_lock_reports_an_ambiguous_dependency() {
        let body = r#"
version = 4
[[package]]
name = "app"
version = "0.1.0"
dependencies = ["dup"]
[[package]]
name = "dup"
version = "1.0.0"
[[package]]
name = "dup"
version = "2.0.0"
"#;
        let graph = cargo_from_lock(body).unwrap();
        assert_eq!(graph.unresolved, vec!["app@0.1.0:dup".to_string()]);
    }

    #[test]
    fn a_dense_graph_cannot_blow_up_the_path_search() {
        // 300 nodes, each depending on the next ten: without an expansion cap
        // the chain cloning made this take minutes of CPU (measured 258 s at
        // 1000 nodes on a deep graph). The search must still be bounded and
        // return at most the requested number of paths.
        let count = 300;
        let mut nodes = Vec::new();
        for index in 0..count {
            nodes.push(DependencyNode {
                name: format!("p{index}"),
                version: "1".into(),
                path: format!("node_modules/p{index}"),
                direct: index + 10 >= count,
                dev: false,
                optional: false,
            });
        }
        let mut edges = Vec::new();
        for index in 0..count {
            for step in 1..=10 {
                // Edges point from a parent to its child; the search walks
                // backwards, so this creates many converging chains.
                let to = (index + step) % count;
                edges.push(DependencyEdge {
                    from: format!("node_modules/p{index}"),
                    to: format!("node_modules/p{to}"),
                    name: format!("p{to}"),
                    kind: EdgeKind::Normal,
                });
            }
        }
        let graph = DependencyGraph {
            nodes,
            edges,
            roots: (0..10)
                .map(|index| format!("node_modules/p{index}"))
                .collect(),
            project_roots: Vec::new(),
            unresolved: vec![],
        };
        let started = std::time::Instant::now();
        let paths = paths_to(&graph, "node_modules/p1", 3, 20);
        assert!(paths.len() <= 3);
        assert!(
            started.elapsed() < std::time::Duration::from_secs(2),
            "path search took {:?}, the expansion cap is not working",
            started.elapsed()
        );
    }

    #[test]
    fn the_tree_renderer_survives_a_cycle() {
        let graph = DependencyGraph {
            nodes: vec![
                DependencyNode {
                    name: "a".into(),
                    version: "1".into(),
                    path: "node_modules/a".into(),
                    direct: true,
                    dev: false,
                    optional: false,
                },
                DependencyNode {
                    name: "b".into(),
                    version: "1".into(),
                    path: "node_modules/b".into(),
                    direct: false,
                    dev: false,
                    optional: false,
                },
            ],
            edges: vec![
                DependencyEdge {
                    from: "node_modules/a".into(),
                    to: "node_modules/b".into(),
                    name: "b".into(),
                    kind: EdgeKind::Peer,
                },
                DependencyEdge {
                    from: "node_modules/b".into(),
                    to: "node_modules/a".into(),
                    name: "a".into(),
                    kind: EdgeKind::Peer,
                },
            ],
            roots: vec!["node_modules/a".into()],
            project_roots: Vec::new(),
            unresolved: vec![],
        };
        let rendered = render_tree(&graph, "package-lock.json");
        assert!(rendered.contains("a@1"));
        assert!(rendered.contains("b@1"));
        assert!(rendered.contains("cycle"));
    }

    #[test]
    fn composer_dev_packages_keep_their_scope() {
        let body = r#"{"packages":[
            {"name":"a/b","version":"1.0.0","require":{"c/d":"^1"}},
            {"name":"c/d","version":"2.0.0"}
        ],"packages-dev":[
            {"name":"dev/e","version":"3.0.0","require":{"c/d":"^1"}}
        ]}"#;
        let graph = tree_from_lock(&crate::lockfile::Format::Composer, body).unwrap();
        let dev = graph
            .nodes
            .iter()
            .find(|node| node.name == "dev/e")
            .unwrap();
        assert!(dev.dev);
        assert!(
            graph
                .edges
                .iter()
                .any(|edge| edge.from == "dev/e@3.0.0" && edge.kind == EdgeKind::Dev),
            "{:?}",
            graph.edges
        );
        assert!(
            graph
                .edges
                .iter()
                .any(|edge| edge.from == "a/b@1.0.0" && edge.kind == EdgeKind::Normal)
        );
    }

    #[test]
    fn poetry_groups_and_optional_requirements_map_scope() {
        let body = r#"
[[package]]
name = "app"
version = "1.0.0"
dependencies = { extra = { version = "^1", optional = true } }

[[package]]
name = "extra"
version = "1.0.0"

[[package]]
name = "pytest"
version = "8.0.0"
category = "dev"
dependencies = { pluggy = "^1" }

[[package]]
name = "pluggy"
version = "1.0.0"

[[package]]
name = "docs"
version = "2.0.0"
groups = ["docs"]
"#;
        let graph = tree_from_lock(&crate::lockfile::Format::Poetry, body).unwrap();
        let find = |name: &str| graph.nodes.iter().find(|node| node.name == name).unwrap();
        assert!(find("pytest").dev);
        assert!(find("docs").dev, "a non-main group is dev scope");
        assert!(!find("app").dev);
        assert!(
            graph
                .edges
                .iter()
                .any(|edge| edge.from == "app@1.0.0" && edge.kind == EdgeKind::Optional),
            "{:?}",
            graph.edges
        );
        assert!(
            graph
                .edges
                .iter()
                .any(|edge| edge.from == "pytest@8.0.0" && edge.kind == EdgeKind::Dev)
        );
    }

    #[test]
    fn uv_dev_dependencies_are_dev_edges() {
        let body = r#"
[[package]]
name = "app"
version = "0.1.0"
dependencies = [{ name = "runtime" }]

[package.dev-dependencies]
dev = [{ name = "pytest" }]

[[package]]
name = "runtime"
version = "1.0.0"

[[package]]
name = "pytest"
version = "8.0.0"
"#;
        let graph = tree_from_lock(&crate::lockfile::Format::Uv, body).unwrap();
        assert!(
            graph
                .edges
                .iter()
                .any(|edge| edge.name == "pytest" && edge.kind == EdgeKind::Dev),
            "{:?}",
            graph.edges
        );
        assert!(
            graph
                .edges
                .iter()
                .any(|edge| edge.name == "runtime" && edge.kind == EdgeKind::Normal)
        );
    }

    #[test]
    fn uv_edges_keep_explicit_versions_under_markers() {
        let body = r#"
[[package]]
name = "app"
version = "0.1.0"
dependencies = [
  { name = "lib", version = "1.0.0", marker = "python_version < '3.12'" },
  { name = "lib", version = "2.0.0", marker = "python_version >= '3.12'" },
]

[package.dev-dependencies]
dev = [
  { name = "lib", version = "1.0.0", marker = "python_version < '3.12'" },
  { name = "devtool" },
]

[[package]]
name = "lib"
version = "1.0.0"

[[package]]
name = "lib"
version = "2.0.0"

[[package]]
name = "devtool"
version = "3.0.0"
"#;
        let graph = tree_from_lock(&crate::lockfile::Format::Uv, body).unwrap();
        let targets: Vec<&str> = graph
            .edges
            .iter()
            .filter(|edge| edge.name == "lib" && edge.kind == EdgeKind::Normal)
            .map(|edge| edge.to.as_str())
            .collect();
        assert!(targets.contains(&"lib@1.0.0"), "{targets:?}");
        assert!(targets.contains(&"lib@2.0.0"), "{targets:?}");
        assert!(graph.edges.iter().any(|edge| {
            edge.name == "devtool" && edge.kind == EdgeKind::Dev && edge.to == "devtool@3.0.0"
        }));
    }

    #[test]
    fn uv_graph_builds_many_edges_within_deadline() {
        let mut body = String::new();
        for index in 0..5_000 {
            body.push_str(&format!(
                "[[package]]\nname = \"p{index}\"\nversion = \"1.0.0\"\ndependencies = [{{ name = \"p4999\" }}]\n"
            ));
        }
        let started = std::time::Instant::now();
        let graph = uv_from_lock(&body).unwrap();
        let elapsed = started.elapsed();
        assert_eq!(graph.edges.len(), 5_000);
        assert!(
            elapsed < std::time::Duration::from_secs(10),
            "uv graph build took {elapsed:?}"
        );
    }

    #[test]
    fn yarn_edges_follow_the_matching_range_when_multiple_versions_exist() {
        let body = r#"
a@^1.0.0:
  version "1.0.0"
  dependencies:
    b "1.0.0"

a@^2.0.0:
  version "2.0.0"
  dependencies:
    b "2.0.0"

b@1.0.0:
  version "1.0.0"

b@2.0.0:
  version "2.0.0"
"#;
        let graph = yarn_from_lock(body).unwrap();
        let edges: Vec<(&str, &str)> = graph
            .edges
            .iter()
            .map(|edge| (edge.from.as_str(), edge.to.as_str()))
            .collect();
        assert!(edges.contains(&("a@1.0.0", "b@1.0.0")), "{edges:?}");
        assert!(edges.contains(&("a@2.0.0", "b@2.0.0")), "{edges:?}");
        assert!(!edges.contains(&("a@1.0.0", "b@2.0.0")), "{edges:?}");
    }

    /// npm records a workspace as a `link` entry pointing at the directory
    /// that holds the real package. Dropping the link turned the dependency
    /// into "not in the lockfile" and left the real entry orphaned.
    #[test]
    fn a_workspace_link_resolves_to_its_entry() {
        let body = r#"{
            "lockfileVersion": 3,
            "packages": {
                "": {
                    "name": "app",
                    "version": "1.0.0",
                    "workspaces": ["packages/x"],
                    "dependencies": { "x": "*" }
                },
                "node_modules/x": { "resolved": "packages/x", "link": true },
                "packages/x": {
                    "name": "x",
                    "version": "2.0.0",
                    "dependencies": { "left-pad": "^1.0.0" }
                },
                "node_modules/left-pad": { "version": "1.3.0" }
            }
        }"#;
        let graph = npm_from_package_lock(body).unwrap();
        assert!(
            graph.unresolved.is_empty(),
            "a workspace link must resolve: {:?}",
            graph.unresolved
        );
        let rendered = render_tree(&graph, "package-lock.json");
        assert!(!rendered.contains("not in the lockfile"), "{rendered}");
        assert!(rendered.contains("x@2.0.0"), "{rendered}");
        assert!(rendered.contains("left-pad@1.3.0"), "{rendered}");
    }
    #[test]
    fn yarn_bare_ranges_match_npm_protocol_selectors() {
        let body = "\"a@npm:1.0.0\":\n  version: 1.0.0\n  dependencies:\n    b: ^1.0.0\n\n\"b@npm:^1.0.0\":\n  version: 1.1.0\n";
        let graph = yarn_from_lock(body).unwrap();
        assert!(graph.unresolved.is_empty(), "{:?}", graph.unresolved);
        assert!(
            graph
                .edges
                .iter()
                .any(|edge| { edge.from == "a@1.0.0" && edge.to == "b@1.1.0" && edge.name == "b" })
        );
    }
}

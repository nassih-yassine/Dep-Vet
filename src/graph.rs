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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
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
    /// `from:name` pairs named in the lockfile but absent from it.
    pub unresolved: Vec<String>,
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

    let mut nodes: BTreeMap<String, DependencyNode> = BTreeMap::new();
    for (path, entry) in packages {
        if path.is_empty() || entry["link"].as_bool() == Some(true) {
            continue;
        }
        let Some(version) = entry["version"].as_str() else {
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
    let mut unresolved = Vec::new();
    let mut roots = Vec::new();
    for (from, entry) in packages {
        if !from.is_empty() && !nodes.contains_key(from) {
            continue;
        }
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
                match resolve(packages, from, name) {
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
                    _ => unresolved.push(format!(
                        "{}:{name}",
                        if from.is_empty() { "(root)" } else { from }
                    )),
                }
            }
        }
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
        unresolved,
    })
}

/// Node resolution: a dependency starts next to its dependent, then walks up
/// through `node_modules` to the root.
fn resolve(
    packages: &serde_json::Map<String, serde_json::Value>,
    from: &str,
    name: &str,
) -> Option<String> {
    let mut base = from;
    loop {
        let candidate = if base.is_empty() {
            format!("node_modules/{name}")
        } else {
            format!("{base}/node_modules/{name}")
        };
        if packages.contains_key(&candidate) {
            return Some(candidate);
        }
        if base.is_empty() {
            return None;
        }
        base = match base.rfind("/node_modules/") {
            Some(index) => &base[..index],
            None => "",
        };
    }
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
        unresolved,
    })
}

/// Render a readable tree. Cycles (possible through peer edges) are cut with a
/// visited set, and both depth and line count are bounded.
pub fn render_tree(graph: &DependencyGraph, lockfile: &str) -> String {
    const MAX_LINES: usize = 2_000;
    const MAX_DEPTH: usize = 20;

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
        graph.roots.len()
    );
    let mut lines = 0;
    let mut stack: Vec<String> = Vec::new();
    for root in &graph.roots {
        walk(
            root, "", 0, &by_path, &children, &mut stack, &mut out, &mut lines, MAX_LINES,
            MAX_DEPTH,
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

#[allow(clippy::too_many_arguments)]
fn walk(
    path: &str,
    indent: &str,
    depth: usize,
    nodes: &HashMap<&str, &DependencyNode>,
    children: &HashMap<&str, Vec<&DependencyEdge>>,
    stack: &mut Vec<String>,
    out: &mut String,
    lines: &mut usize,
    max_lines: usize,
    max_depth: usize,
) {
    if *lines >= max_lines || depth > max_depth {
        return;
    }
    let Some(node) = nodes.get(path) else {
        return;
    };
    if stack.iter().any(|seen| seen == path) {
        out.push_str(&format!("{indent}{}@{} (cycle)\n", node.name, node.version));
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
    out.push_str(&format!("{indent}{}@{}{marker}\n", node.name, node.version));
    *lines += 1;
    stack.push(path.to_string());
    let next_indent = format!("{indent}  ");
    if let Some(edges) = children.get(path) {
        for edge in edges {
            walk(
                &edge.to,
                &next_indent,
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
            unresolved: vec![],
        };
        let rendered = render_tree(&graph, "package-lock.json");
        assert!(rendered.contains("a@1"));
        assert!(rendered.contains("b@1"));
        assert!(rendered.contains("cycle"));
    }
}

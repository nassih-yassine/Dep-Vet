//! npm dependency planning from registry metadata.
//!
//! `plan` resolves version ranges by reading packuments, never by installing:
//! no lifecycle script runs, no tarball is downloaded, and the resolver is
//! bounded in nodes and depth. It records every range it could not resolve
//! instead of pretending the tree is complete.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};

use semver::{Version, VersionReq};
use serde::Serialize;

use crate::graph::{DependencyEdge, DependencyGraph, DependencyNode, EdgeKind};
use crate::model::{Ecosystem, PackageSpec};
use crate::registry::{PlanPackument, RegistryClient};

pub const MAX_NODES: usize = 2_000;
pub const MAX_DEPTH: usize = 50;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct PlannedNode {
    pub id: String,
    /// Real registry package name. For an npm alias this is the aliased
    /// package, never the alias key.
    pub name: String,
    pub version: String,
    pub direct: bool,
    pub optional: bool,
    pub peer: bool,
    /// Manifest or dependency-map keys that install this real package under an
    /// alias, sorted and deduplicated. Empty for unaliased nodes.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub aliases: Vec<String>,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum PlanEdgeKind {
    Normal,
    Optional,
    Peer,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct PlannedEdge {
    pub from: String,
    pub to: String,
    /// Spec as declared by the parent (`npm:<real>@<range>` for an alias).
    pub range: String,
    pub kind: PlanEdgeKind,
    /// Dependency key when it differs from the real package name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alias: Option<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Conflict {
    pub name: String,
    pub versions: Vec<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Unresolved {
    pub from: String,
    pub name: String,
    pub range: String,
    /// Optional and peer dependencies are allowed to be absent.
    pub required: bool,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct PlanReport {
    pub ecosystem: Ecosystem,
    pub requested: String,
    pub root: String,
    pub nodes: Vec<PlannedNode>,
    pub edges: Vec<PlannedEdge>,
    /// Names resolved to more than one version. npm allows this; it is
    /// reported as context, not a failure.
    pub conflicts: Vec<Conflict>,
    pub unresolved: Vec<Unresolved>,
    pub truncated: bool,
    /// Honesty notes about what a resolver could not evaluate (for example a
    /// Maven profile whose JDK activation needs a JVM we do not have).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

impl PlanReport {
    /// A plan is complete when it was not cut off and every required edge
    /// resolved. Optional and peer misses do not make it incomplete.
    pub fn complete(&self) -> bool {
        !self.truncated && self.unresolved.iter().all(|entry| !entry.required)
    }

    pub fn exit_code(&self) -> u8 {
        if self.complete() { 0 } else { 3 }
    }
}

/// Split `name@range` without rejecting semver operators the audit command
/// does not accept. The name still goes through the normal validator.
pub fn split_spec(input: &str) -> Result<(String, String), String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err("package name is empty".to_string());
    }
    let (name, range) = match trimmed.split_once('@') {
        Some(("", rest)) => match rest.find('@') {
            Some(index) => (&trimmed[..index + 1], Some(&trimmed[index + 2..])),
            None => (trimmed, None),
        },
        Some((name, range)) => (name, Some(range)),
        None => (trimmed, None),
    };
    let name = PackageSpec::new(name, None)
        .map_err(|error| error.to_string())?
        .name;
    let range = range
        .map(str::trim)
        .filter(|range| !range.is_empty())
        .unwrap_or("latest")
        .to_string();
    Ok((name, range))
}

/// npm allows `||`; the semver crate models Cargo requirements, which do not.
/// Each alternative is tried separately. Any empty `||` alternative means
/// `"*"` in npm semver; malformed ranges without an empty alternative never
/// become wildcards.
pub(crate) fn range_matches(range: &str, version: &Version) -> bool {
    let matches = |part: &str| {
        npm_requirement(part)
            .and_then(|requirement| VersionReq::parse(&requirement).ok())
            .is_some_and(|requirement| requirement.matches(version))
    };
    let parts: Vec<&str> = range.split("||").map(str::trim).collect();
    if parts.iter().any(|part| part.is_empty()) {
        return matches("*");
    }
    parts.into_iter().any(matches)
}

/// Translate npm range syntax into Cargo's: space-separated comparators,
/// hyphen ranges, and partial bare versions (`1.2` means 1.2.x, not `^1.2`).
fn npm_requirement(part: &str) -> Option<String> {
    let tokens: Vec<&str> = part.split_whitespace().collect();
    if tokens.is_empty() {
        return None;
    }
    if tokens.len() == 3 && tokens[1] == "-" {
        return Some(format!(
            ">={}, <={}",
            npm_version(">=", tokens[0])?,
            npm_version("<=", tokens[2])?
        ));
    }

    let mut comparators: Vec<String> = Vec::new();
    let mut index = 0;
    while index < tokens.len() {
        let (operator, rest) = split_operator(tokens[index]);
        let version = if rest.is_empty() {
            index += 1;
            *tokens.get(index)?
        } else {
            rest
        };
        comparators.push(format!("{operator}{}", npm_version(operator, version)?));
        index += 1;
    }
    Some(comparators.join(", "))
}

fn split_operator(token: &str) -> (&str, &str) {
    for operator in [">=", "<=", ">", "<", "=", "~", "^"] {
        if let Some(rest) = token.strip_prefix(operator) {
            return (operator, rest);
        }
    }
    ("", token)
}

fn npm_version(operator: &str, raw: &str) -> Option<String> {
    let raw = raw.strip_prefix('v').unwrap_or(raw);
    if raw.is_empty() {
        return None;
    }
    let raw = raw.replace(['x', 'X'], "*");
    let (core, suffix) = match raw.find(['-', '+']) {
        Some(index) => (&raw[..index], &raw[index..]),
        None => (raw.as_str(), ""),
    };
    let segments: Vec<&str> = core.split('.').collect();
    if segments.is_empty() || segments.len() > 3 || segments.iter().any(|part| part.is_empty()) {
        return None;
    }
    let wildcard = segments.iter().position(|segment| *segment == "*");
    let version = match wildcard {
        Some(index) => {
            if segments[index..].iter().any(|segment| *segment != "*") {
                return None;
            }
            let mut prefix = segments[..index].to_vec();
            prefix.push("*");
            prefix.join(".")
        }
        None if operator.is_empty() || operator == "=" => {
            if segments.len() < 3 {
                format!("{core}.*")
            } else {
                core.to_string()
            }
        }
        None => core.to_string(),
    };
    Some(format!("{version}{suffix}"))
}

fn parsed_versions(packument: &PlanPackument) -> Vec<(Version, &String)> {
    packument
        .versions
        .keys()
        .filter_map(|key| Version::parse(key).ok().map(|version| (version, key)))
        .collect()
}

/// Exact key, then dist-tag, then the highest matching semver version.
fn choose_version<'a>(packument: &'a PlanPackument, requested: &str) -> Option<&'a String> {
    if let Some(version) = packument.versions.get_key_value(requested) {
        return Some(version.0);
    }
    if let Some(tagged) = packument.dist_tags.get(requested)
        && packument.versions.contains_key(tagged)
    {
        return Some(packument.versions.get_key_value(tagged)?.0);
    }
    parsed_versions(packument)
        .into_iter()
        .filter(|(version, _)| range_matches(requested, version))
        .max_by(|(left, _), (right, _)| left.cmp(right))
        .map(|(_, key)| key)
}

/// Fetch one BFS frontier with the worker pool. Results keep the queue's
/// order, so conflict resolution stays deterministic.
fn fetch_frontier<F>(fetch: &F, names: &[String], jobs: usize) -> Vec<Result<PlanPackument, String>>
where
    F: Fn(&str) -> Result<PlanPackument, String> + Sync,
{
    let slots = crate::pool::run(names.len(), jobs, |index| fetch(&names[index]), || {});
    slots
        .into_iter()
        .map(|slot| slot.unwrap_or_else(|| Err("packument fetch panicked".to_string())))
        .collect()
}

#[derive(Debug, Clone)]
struct RawDependency {
    from: usize,
    name: String,
    spec: String,
    kind: PlanEdgeKind,
    depth: usize,
}

#[derive(Debug, Clone)]
struct ReadyDependency {
    from: usize,
    declared_name: String,
    declared_spec: String,
    registry_name: String,
    range: String,
    alias: Option<String>,
    kind: PlanEdgeKind,
    depth: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ResolvedDependencySpec {
    registry_name: String,
    range: String,
    alias: Option<String>,
}

/// Classify one declared dependency without touching the network: reject
/// non-registry specs, parse npm aliases to their real package, and validate
/// the package name a registry request would use.
fn resolve_dependency_spec(
    declared_name: &str,
    raw_spec: &str,
) -> Result<ResolvedDependencySpec, String> {
    let declared = PackageSpec::new(declared_name, None)
        .map_err(|error| format!("invalid package name: {error}"))?
        .name;
    if let Some(reason) = non_registry_reason(raw_spec) {
        return Err(reason);
    }
    if let Some(alias) = parse_npm_alias(raw_spec)? {
        let alias_key = (declared != alias.name).then_some(declared);
        return Ok(ResolvedDependencySpec {
            registry_name: alias.name,
            range: alias.range,
            alias: alias_key,
        });
    }
    Ok(ResolvedDependencySpec {
        registry_name: declared,
        range: raw_spec.trim().to_string(),
        alias: None,
    })
}

fn record_alias(node: &mut PlannedNode, alias: Option<&str>) {
    let Some(alias) = alias else {
        return;
    };
    if !node.aliases.iter().any(|existing| existing == alias) {
        node.aliases.push(alias.to_string());
        node.aliases.sort();
    }
}

/// Distinct registry names in a frontier, in first-seen order, so one level
/// fetches each package once even when several parents require it through
/// different aliases.
fn frontier_names(frontier: &[ReadyDependency]) -> Vec<String> {
    let mut seen = std::collections::HashSet::new();
    frontier
        .iter()
        .filter(|entry| seen.insert(entry.registry_name.clone()))
        .map(|entry| entry.registry_name.clone())
        .collect()
}

fn resolve(
    client: &RegistryClient,
    spec: &PackageSpec,
    requested: &str,
    jobs: usize,
) -> Result<PlanReport, String> {
    let raw_name = spec.name.clone();
    // Packuments can be tens of megabytes; keeping every one would defeat the
    // node cap. Reuse comes from the on-disk HTTP cache instead.
    let fetch = |name: &str| {
        client
            .plan_packument(name)
            .map_err(|error| error.to_string())
    };

    let root_document = fetch(&raw_name)?;
    let root_version = choose_version(&root_document, requested).ok_or_else(|| {
        format!(
            "no version of '{raw_name}' matches '{requested}' (plan does not resolve non-semver or git/URL specs)"
        )
    })?;
    let root_id = format!("{raw_name}@{root_version}");
    let mut nodes = vec![PlannedNode {
        id: root_id.clone(),
        name: raw_name.clone(),
        version: root_version.clone(),
        direct: true,
        optional: false,
        peer: false,
        aliases: Vec::new(),
    }];
    let mut edges = Vec::new();
    let mut unresolved = Vec::new();
    let mut truncated = false;
    let mut seen: HashMap<String, usize> = HashMap::from([(root_id.clone(), 0)]);
    let mut queue: VecDeque<RawDependency> = VecDeque::new();

    enqueue_dependencies(&mut queue, 0, &root_document.versions[root_version], 1);

    'frontier: while !queue.is_empty() {
        let mut frontier: Vec<ReadyDependency> = Vec::new();
        for entry in queue.drain(..) {
            let parent_id = nodes[entry.from].id.clone();
            match resolve_dependency_spec(&entry.name, &entry.spec) {
                Ok(resolved) => frontier.push(ReadyDependency {
                    from: entry.from,
                    declared_name: entry.name,
                    declared_spec: entry.spec,
                    registry_name: resolved.registry_name,
                    range: resolved.range,
                    alias: resolved.alias,
                    kind: entry.kind,
                    depth: entry.depth,
                }),
                Err(reason) => unresolved.push(Unresolved {
                    from: parent_id,
                    name: entry.name,
                    range: entry.spec,
                    required: entry.kind == PlanEdgeKind::Normal,
                    reason,
                }),
            }
        }
        if frontier.is_empty() {
            continue;
        }
        // The cap bounds work, not just inserted nodes: never fetch more than
        // there is room to store.
        let remaining = MAX_NODES.saturating_sub(nodes.len());
        if frontier.len() > remaining {
            frontier.truncate(remaining);
            truncated = true;
        }
        let names = frontier_names(&frontier);
        let fetched = fetch_frontier(&fetch, &names, jobs);
        let documents: HashMap<String, Result<PlanPackument, String>> =
            names.into_iter().zip(fetched).collect();
        for entry in frontier {
            let ReadyDependency {
                from,
                declared_name,
                declared_spec,
                registry_name,
                range,
                alias,
                kind,
                depth,
            } = entry;
            let parent_id = nodes[from].id.clone();
            // One fetch per registry name: many parents can require the same
            // package, even under different aliases.
            let document = match documents.get(&registry_name) {
                Some(Ok(document)) => Ok(document.clone()),
                Some(Err(error)) => Err(error.clone()),
                None => fetch(&registry_name),
            };
            let required = kind == PlanEdgeKind::Normal;
            if nodes.len() >= MAX_NODES {
                truncated = true;
                break 'frontier;
            }
            if depth > MAX_DEPTH {
                truncated = true;
                unresolved.push(Unresolved {
                    from: parent_id,
                    name: declared_name,
                    range: declared_spec,
                    required,
                    reason: format!("depth limit ({MAX_DEPTH}) reached"),
                });
                continue;
            }
            let document = match document {
                Ok(document) => document,
                Err(error) => {
                    unresolved.push(Unresolved {
                        from: parent_id,
                        name: declared_name,
                        range: declared_spec,
                        required,
                        reason: error,
                    });
                    continue;
                }
            };
            let Some(version) = choose_version(&document, &range) else {
                unresolved.push(Unresolved {
                    from: parent_id,
                    name: declared_name,
                    range: declared_spec,
                    required,
                    reason: "no published version matches this range".to_string(),
                });
                continue;
            };
            let id = format!("{registry_name}@{version}");
            let to = if let Some(position) = seen.get(&id) {
                *position
            } else {
                let position = nodes.len();
                nodes.push(PlannedNode {
                    id: id.clone(),
                    name: registry_name.clone(),
                    version: version.clone(),
                    direct: from == 0,
                    optional: kind == PlanEdgeKind::Optional,
                    peer: kind == PlanEdgeKind::Peer,
                    aliases: Vec::new(),
                });
                seen.insert(id.clone(), position);
                enqueue_dependencies(&mut queue, position, &document.versions[version], depth + 1);
                position
            };
            record_alias(&mut nodes[to], alias.as_deref());
            if from == 0 {
                // A direct dependency can already exist as a transitive node.
                nodes[to].direct = true;
            }
            edges.push(PlannedEdge {
                from: parent_id,
                to: id,
                range: declared_spec,
                kind,
                alias,
            });
        }
    }

    sort_plan_parts(&mut edges, &mut unresolved);
    let conflicts = collect_conflicts(&nodes);

    Ok(PlanReport {
        ecosystem: Ecosystem::Npm,
        requested: requested.to_string(),
        root: root_id,
        nodes,
        edges,
        conflicts,
        unresolved,
        truncated,
        notes: Vec::new(),
    })
}

pub fn plan(client: &RegistryClient, input: &str) -> Result<PlanReport, String> {
    plan_with_jobs(client, input, crate::jobs::DEFAULT_JOBS)
}

pub fn plan_with_jobs(
    client: &RegistryClient,
    input: &str,
    jobs: usize,
) -> Result<PlanReport, String> {
    let (name, range) = split_spec(input)?;
    let spec = PackageSpec::new(name, None).map_err(|error| error.to_string())?;
    resolve(client, &spec, &range, jobs)
}

/// A manifest is not a package root, so its resolved nodes and edges have no
/// single `PlanReport.root`. Direct declarations carry `direct: true`; their
/// transitive children connect through edges.
#[derive(Debug, Clone, Default)]
pub struct ManifestPlan {
    pub nodes: Vec<PlannedNode>,
    pub edges: Vec<PlannedEdge>,
    pub conflicts: Vec<Conflict>,
    pub unresolved: Vec<Unresolved>,
    pub truncated: bool,
}

const VIRTUAL_ROOT: usize = usize::MAX;

fn enqueue_dependencies(
    queue: &mut VecDeque<RawDependency>,
    from: usize,
    version: &crate::registry::PlanVersion,
    depth: usize,
) {
    for (name, range) in &version.dependencies {
        queue.push_back(RawDependency {
            from,
            name: name.clone(),
            spec: range.clone(),
            kind: PlanEdgeKind::Normal,
            depth,
        });
    }
    for (name, range) in &version.optional_dependencies {
        queue.push_back(RawDependency {
            from,
            name: name.clone(),
            spec: range.clone(),
            kind: PlanEdgeKind::Optional,
            depth,
        });
    }
    for (name, range) in &version.peer_dependencies {
        queue.push_back(RawDependency {
            from,
            name: name.clone(),
            spec: range.clone(),
            kind: PlanEdgeKind::Peer,
            depth,
        });
    }
}

fn collect_conflicts(nodes: &[PlannedNode]) -> Vec<Conflict> {
    let mut by_name: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for node in nodes {
        by_name
            .entry(node.name.clone())
            .or_default()
            .insert(node.version.clone());
    }
    by_name
        .into_iter()
        .filter(|(_, versions)| versions.len() > 1)
        .map(|(name, versions)| Conflict {
            name,
            versions: versions.into_iter().collect(),
        })
        .collect()
}

fn sort_plan_parts(edges: &mut [PlannedEdge], unresolved: &mut [Unresolved]) {
    unresolved.sort_by(|left, right| {
        left.from
            .cmp(&right.from)
            .then(left.name.cmp(&right.name))
            .then(left.range.cmp(&right.range))
    });
    edges.sort_by(|left, right| {
        left.from
            .cmp(&right.from)
            .then(left.to.cmp(&right.to))
            .then(left.range.cmp(&right.range))
    });
}

/// Resolve every dependency a `package.json` declares and its transitive
/// ranges, using the same bounded planner as `plan`. Anything that cannot be
/// fetched or matched stays in `unresolved`, never silently dropped.
pub fn plan_manifest(
    client: &RegistryClient,
    manifest: &crate::manifest::Manifest,
    jobs: usize,
) -> ManifestPlan {
    let fetch = |name: &str| {
        client
            .plan_packument(name)
            .map_err(|error| error.to_string())
    };
    plan_manifest_with_fetch(&fetch, manifest, jobs)
}

fn plan_manifest_with_fetch<F>(
    fetch: &F,
    manifest: &crate::manifest::Manifest,
    jobs: usize,
) -> ManifestPlan
where
    F: Fn(&str) -> Result<PlanPackument, String> + Sync,
{
    let mut nodes: Vec<PlannedNode> = Vec::new();
    let mut edges: Vec<PlannedEdge> = Vec::new();
    let mut unresolved: Vec<Unresolved> = Vec::new();
    let mut truncated = false;
    let mut seen: HashMap<String, usize> = HashMap::new();
    let mut queue: VecDeque<RawDependency> = VecDeque::new();
    for dependency in &manifest.dependencies {
        let kind = dependency.section.edge_kind();
        if let Err(error) = PackageSpec::new(&dependency.name, None) {
            unresolved.push(Unresolved {
                from: "package.json".to_string(),
                name: dependency.name.clone(),
                range: dependency.range.clone(),
                required: kind == PlanEdgeKind::Normal,
                reason: format!("invalid package name: {error}"),
            });
            continue;
        }
        queue.push_back(RawDependency {
            from: VIRTUAL_ROOT,
            name: dependency.name.clone(),
            spec: dependency.range.clone(),
            kind,
            depth: 1,
        });
    }

    while !queue.is_empty() {
        let mut frontier: Vec<ReadyDependency> = Vec::new();
        for entry in queue.drain(..) {
            let parent_label = if entry.from == VIRTUAL_ROOT {
                "package.json".to_string()
            } else {
                nodes[entry.from].id.clone()
            };
            match resolve_dependency_spec(&entry.name, &entry.spec) {
                Ok(resolved) => frontier.push(ReadyDependency {
                    from: entry.from,
                    declared_name: entry.name,
                    declared_spec: entry.spec,
                    registry_name: resolved.registry_name,
                    range: resolved.range,
                    alias: resolved.alias,
                    kind: entry.kind,
                    depth: entry.depth,
                }),
                Err(reason) => unresolved.push(Unresolved {
                    from: parent_label,
                    name: entry.name,
                    range: entry.spec,
                    required: entry.kind == PlanEdgeKind::Normal,
                    reason,
                }),
            }
        }
        if frontier.is_empty() {
            continue;
        }
        let remaining = MAX_NODES.saturating_sub(nodes.len());
        if frontier.len() > remaining {
            frontier.truncate(remaining);
            truncated = true;
        }
        let names = frontier_names(&frontier);
        let fetched = fetch_frontier(fetch, &names, jobs);
        let documents: HashMap<String, Result<PlanPackument, String>> =
            names.into_iter().zip(fetched).collect();
        for entry in frontier {
            let ReadyDependency {
                from,
                declared_name,
                declared_spec,
                registry_name,
                range,
                alias,
                kind,
                depth,
            } = entry;
            let direct = from == VIRTUAL_ROOT;
            let parent_label = if direct {
                "package.json".to_string()
            } else {
                nodes[from].id.clone()
            };
            let required = kind == PlanEdgeKind::Normal;
            if nodes.len() >= MAX_NODES {
                truncated = true;
                break;
            }
            if depth > MAX_DEPTH {
                truncated = true;
                unresolved.push(Unresolved {
                    from: parent_label,
                    name: declared_name,
                    range: declared_spec,
                    required,
                    reason: format!("depth limit ({MAX_DEPTH}) reached"),
                });
                continue;
            }
            let document = match documents.get(&registry_name) {
                Some(Ok(document)) => Ok(document.clone()),
                Some(Err(error)) => Err(error.clone()),
                None => fetch(&registry_name),
            };
            let document = match document {
                Ok(document) => document,
                Err(error) => {
                    unresolved.push(Unresolved {
                        from: parent_label,
                        name: declared_name,
                        range: declared_spec,
                        required,
                        reason: error,
                    });
                    continue;
                }
            };
            let Some(version) = choose_version(&document, &range) else {
                unresolved.push(Unresolved {
                    from: parent_label,
                    name: declared_name,
                    range: declared_spec,
                    required,
                    reason: "no published version matches this range".to_string(),
                });
                continue;
            };
            let id = format!("{registry_name}@{version}");
            let to = if let Some(position) = seen.get(&id) {
                *position
            } else {
                let position = nodes.len();
                nodes.push(PlannedNode {
                    id: id.clone(),
                    name: registry_name.clone(),
                    version: version.clone(),
                    direct,
                    optional: kind == PlanEdgeKind::Optional,
                    peer: kind == PlanEdgeKind::Peer,
                    aliases: Vec::new(),
                });
                seen.insert(id.clone(), position);
                enqueue_dependencies(&mut queue, position, &document.versions[version], depth + 1);
                position
            };
            record_alias(&mut nodes[to], alias.as_deref());
            if direct {
                nodes[to].direct = true;
            }
            if !direct {
                edges.push(PlannedEdge {
                    from: nodes[from].id.clone(),
                    to: id,
                    range: declared_spec,
                    kind,
                    alias,
                });
            }
        }
    }

    sort_plan_parts(&mut edges, &mut unresolved);
    ManifestPlan {
        conflicts: collect_conflicts(&nodes),
        nodes,
        edges,
        unresolved,
        truncated,
    }
}

/// A parsed npm alias: `npm:<real-name>@<range>`. The alias key lives in the
/// manifest or parent dependency map; this only carries the real package and
/// the range to resolve against its packument.
#[derive(Debug, Clone, PartialEq, Eq)]
struct NpmAlias {
    name: String,
    range: String,
}

/// Parse `npm:<real-name>@<range>` into the real registry name and range.
///
/// Returns `Ok(None)` when the spec is not an npm alias. Any spec starting
/// with `npm:` must be a complete, valid alias: a missing real package, a
/// missing/empty range, extra `@` separators, or an invalid range is an
/// explicit error and is never defaulted to a wildcard.
fn parse_npm_alias(spec: &str) -> Result<Option<NpmAlias>, String> {
    let trimmed = spec.trim();
    let Some(body) = trimmed.strip_prefix("npm:") else {
        return Ok(None);
    };
    let (name, range) = if let Some(scoped) = body.strip_prefix('@') {
        let Some(separator) = scoped.find('@') else {
            return Err("invalid npm alias: expected npm:<package>@<range>".to_string());
        };
        (
            format!("@{}", &scoped[..separator]),
            &scoped[separator + 1..],
        )
    } else {
        let Some((name, range)) = body.split_once('@') else {
            return Err("invalid npm alias: expected npm:<package>@<range>".to_string());
        };
        (name.to_string(), range)
    };
    if name.is_empty() || range.contains('@') {
        return Err("invalid npm alias: expected npm:<package>@<range>".to_string());
    }
    let name = PackageSpec::new(name, None)
        .map_err(|error| format!("invalid npm alias package name: {error}"))?
        .name;
    let range = range.trim();
    if range.is_empty() {
        return Err("invalid npm alias: missing version range".to_string());
    }
    if !valid_npm_alias_range(range) {
        return Err(format!("invalid npm alias version range '{range}'"));
    }
    Ok(Some(NpmAlias {
        name,
        range: range.to_string(),
    }))
}

/// A valid alias range is either a complete npm semver range (each `||`
/// alternative must parse) or a single dist-tag token. Unknown dist-tags are
/// valid syntax and simply fail to match a published version later.
fn valid_npm_alias_range(range: &str) -> bool {
    let parts: Vec<&str> = range.split("||").map(str::trim).collect();
    if !parts.is_empty()
        && parts.iter().all(|part| {
            !part.is_empty()
                && npm_requirement(part)
                    .and_then(|requirement| VersionReq::parse(&requirement).ok())
                    .is_some()
        })
    {
        return true;
    }
    let mut chars = range.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_alphabetic())
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

/// A spec that is not a registry version or range. These must never be sent
/// to the registry as a package name: the name is local or a URL. npm aliases
/// are resolved by [`parse_npm_alias`] before any fetch.
fn non_registry_reason(range: &str) -> Option<String> {
    let trimmed = range.trim();
    if trimmed.starts_with("file:")
        || trimmed.starts_with("link:")
        || trimmed.starts_with("portal:")
        || trimmed.starts_with("patch:")
        || trimmed.starts_with("workspace:")
        || trimmed.starts_with("catalog:")
        || trimmed.starts_with("git")
        || trimmed.starts_with("github:")
        || trimmed.starts_with("gitlab:")
        || trimmed.starts_with("bitbucket:")
        || trimmed.starts_with("http://")
        || trimmed.starts_with("https://")
    {
        Some(
            "local, git, URL, and workspace specs cannot be resolved from the registry".to_string(),
        )
    } else {
        None
    }
}

pub fn render_json(report: &PlanReport) -> Result<String, serde_json::Error> {
    #[derive(Serialize)]
    struct Json<'a> {
        #[serde(flatten)]
        report: &'a PlanReport,
        exit_code: u8,
        #[serde(skip_serializing_if = "std::ops::Not::not")]
        unofficial_registry: bool,
    }
    serde_json::to_string_pretty(&Json {
        report,
        exit_code: report.exit_code(),
        unofficial_registry: crate::netpolicy::insecure_active(),
    })
}

pub fn render(report: &PlanReport) -> String {
    let mut out = format!(
        "{}plan: {}/{} (requested {})\n\n",
        if crate::netpolicy::insecure_active() {
            "UNOFFICIAL REGISTRY: a development override is active; results are not production registry data\n\n"
        } else {
            ""
        },
        report.ecosystem,
        report.root,
        report.requested
    );
    out.push_str(&format!(
        "  {} package{}, {} edge{}\n",
        report.nodes.len(),
        if report.nodes.len() == 1 { "" } else { "s" },
        report.edges.len(),
        if report.edges.len() == 1 { "" } else { "s" }
    ));
    if !report.conflicts.is_empty() {
        out.push_str("\n  multiple versions resolved:\n");
        for conflict in report.conflicts.iter().take(10) {
            out.push_str(&format!(
                "    {}: {}\n",
                conflict.name,
                conflict.versions.join(", ")
            ));
        }
        if report.conflicts.len() > 10 {
            out.push_str(&format!("    (+{} more)\n", report.conflicts.len() - 10));
        }
    }
    if report.truncated {
        out.push_str(&format!(
            "\n  truncated at {} packages or {} levels\n",
            MAX_NODES, MAX_DEPTH
        ));
    }
    if !report.unresolved.is_empty() {
        out.push_str("\n  not resolved:\n");
        for entry in report.unresolved.iter().take(15) {
            out.push_str(&format!(
                "    {} needs {}@{}{}: {}\n",
                entry.from,
                entry.name,
                entry.range,
                if entry.required { "" } else { " (optional)" },
                entry.reason
            ));
        }
        if report.unresolved.len() > 15 {
            out.push_str(&format!("    (+{} more)\n", report.unresolved.len() - 15));
        }
    }
    out.push('\n');

    let by_id: HashMap<&str, &PlannedNode> = report
        .nodes
        .iter()
        .map(|node| (node.id.as_str(), node))
        .collect();
    // The resolved top-level package is the one root. `direct` still records
    // which dependencies are direct, but the root is not one of them.
    let root_id = report.nodes.first().map(|node| node.id.clone());
    let graph = DependencyGraph {
        nodes: report
            .nodes
            .iter()
            .map(|node| DependencyNode {
                name: node.name.clone(),
                version: node.version.clone(),
                path: node.id.clone(),
                direct: node.direct && Some(&node.id) != root_id.as_ref(),
                dev: false,
                optional: node.optional,
            })
            .collect(),
        edges: report
            .edges
            .iter()
            .filter_map(|edge| {
                let name = by_id.get(edge.to.as_str())?.name.clone();
                Some(DependencyEdge {
                    from: edge.from.clone(),
                    to: edge.to.clone(),
                    name,
                    kind: match edge.kind {
                        PlanEdgeKind::Normal => EdgeKind::Normal,
                        PlanEdgeKind::Optional => EdgeKind::Optional,
                        PlanEdgeKind::Peer => EdgeKind::Peer,
                    },
                })
            })
            .collect(),
        roots: root_id.into_iter().collect(),
        project_roots: Vec::new(),
        unresolved: report
            .unresolved
            .iter()
            .map(|entry| format!("{}:{}", entry.from, entry.name))
            .collect(),
    };
    out.push_str(&crate::graph::render_tree(
        &graph,
        &format!("{}/plan", report.ecosystem),
    ));
    let aliased: Vec<(&str, &PlannedNode)> = report
        .nodes
        .iter()
        .flat_map(|node| node.aliases.iter().map(move |alias| (alias.as_str(), node)))
        .collect();
    if !aliased.is_empty() {
        out.push_str("\n  aliases:\n");
        for (alias, node) in aliased {
            out.push_str(&format!("    {alias} -> {}@{}\n", node.name, node.version));
        }
    }
    out.push_str(&format!(
        "\n  plan {} (exit {})\n",
        if report.complete() {
            "complete"
        } else {
            "incomplete"
        },
        report.exit_code()
    ));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::PlanVersion;

    fn packument(versions: &[(&str, &[(&str, &str)])]) -> PlanPackument {
        PlanPackument {
            dist_tags: BTreeMap::from([("latest".to_string(), "1.0.0".to_string())]),
            versions: versions
                .iter()
                .map(|(version, dependencies)| {
                    (
                        version.to_string(),
                        PlanVersion {
                            dependencies: dependencies
                                .iter()
                                .map(|(name, range)| (name.to_string(), range.to_string()))
                                .collect(),
                            optional_dependencies: BTreeMap::new(),
                            peer_dependencies: BTreeMap::new(),
                        },
                    )
                })
                .collect(),
        }
    }

    #[test]
    fn non_registry_specs_are_classified_before_fetching() {
        for spec in [
            "file:../local",
            "link:../local",
            "workspace:*",
            "git+https://example.test/repo.git",
            "github:org/repo",
            "https://example.test/pkg.tgz",
        ] {
            assert!(non_registry_reason(spec).is_some(), "{spec}");
        }
        // npm aliases are registry specs resolved through the alias parser,
        // not rejected as non-registry specs.
        assert!(non_registry_reason("npm:other@^1").is_none());
        assert!(non_registry_reason("^1.2.3").is_none());
        assert!(non_registry_reason("latest").is_none());
    }

    #[test]
    fn parses_valid_scoped_and_unscoped_npm_aliases() {
        assert_eq!(
            parse_npm_alias("npm:left-pad@1.3.0").unwrap(),
            Some(NpmAlias {
                name: "left-pad".to_string(),
                range: "1.3.0".to_string(),
            })
        );
        assert_eq!(
            parse_npm_alias("npm:@scope/pkg@^1.0.0").unwrap(),
            Some(NpmAlias {
                name: "@scope/pkg".to_string(),
                range: "^1.0.0".to_string(),
            })
        );
        assert_eq!(
            parse_npm_alias("npm:left-pad@latest").unwrap(),
            Some(NpmAlias {
                name: "left-pad".to_string(),
                range: "latest".to_string(),
            })
        );
        assert_eq!(
            parse_npm_alias("npm:left-pad@*").unwrap(),
            Some(NpmAlias {
                name: "left-pad".to_string(),
                range: "*".to_string(),
            })
        );
        assert_eq!(parse_npm_alias("^1.0.0").unwrap(), None);
    }

    #[test]
    fn malformed_npm_aliases_are_explicit_errors_not_wildcards() {
        for spec in [
            "npm:",
            "npm:left-pad",
            "npm:left-pad@",
            "npm:@scope/pkg",
            "npm:@scope/pkg@",
            "npm:../evil@1.0.0",
            "npm:left pad@1.0.0",
            "npm:left-pad@@1.0.0",
            "npm:@scope/pkg@1.0.0@extra",
            "npm:left-pad@^",
            "npm:left-pad@not a range",
            "npm:left-pad@git+https://example.test/repo.git",
        ] {
            assert!(parse_npm_alias(spec).is_err(), "{spec}");
        }
    }

    #[test]
    fn manifest_plan_resolves_unscoped_and_scoped_aliases_to_real_packages() {
        let documents = BTreeMap::from([
            (
                "left-pad".to_string(),
                packument(&[("1.3.0", &[]), ("1.4.0", &[])]),
            ),
            (
                "@scope/pkg".to_string(),
                packument(&[("1.0.0", &[]), ("1.2.0", &[])]),
            ),
            ("good".to_string(), packument(&[("1.0.0", &[])])),
        ]);
        let manifest = crate::manifest::Manifest {
            dependencies: vec![
                manifest_dep("my-pad", "npm:left-pad@1.3.0"),
                manifest_dep("@alias/pkg", "npm:@scope/pkg@^1.0.0"),
            ],
        };
        let (plan, requested) = plan_manifest_fixture(&manifest, &documents);
        assert!(plan.unresolved.is_empty(), "{:?}", plan.unresolved);
        assert_eq!(requested, vec!["left-pad", "@scope/pkg"]);
        assert_eq!(plan.nodes.len(), 2);
        let left_pad = plan
            .nodes
            .iter()
            .find(|node| node.name == "left-pad")
            .expect("real unscoped package");
        assert_eq!(left_pad.version, "1.3.0");
        assert_eq!(left_pad.aliases, vec!["my-pad"]);
        assert!(left_pad.direct);
        let scoped = plan
            .nodes
            .iter()
            .find(|node| node.name == "@scope/pkg")
            .expect("real scoped package");
        assert_eq!(scoped.version, "1.2.0");
        assert_eq!(scoped.aliases, vec!["@alias/pkg"]);
        assert!(plan.nodes.iter().all(|node| node.name != "my-pad"));
    }

    #[test]
    fn manifest_plan_rejects_malformed_aliases_without_fetching_them() {
        let documents = BTreeMap::from([("good".to_string(), packument(&[("1.0.0", &[])]))]);
        let malformed = [
            ("bad-empty", "npm:"),
            ("bad-separator", "npm:left-pad"),
            ("bad-range", "npm:left-pad@"),
            ("bad-scoped", "npm:@scope/pkg"),
            ("bad-name", "npm:../evil@1.0.0"),
            ("bad-extra", "npm:left-pad@@1.0.0"),
            ("bad-syntax", "npm:left-pad@^"),
        ];
        let mut dependencies = vec![manifest_dep("good", "^1.0.0")];
        dependencies.extend(
            malformed
                .iter()
                .map(|(name, spec)| manifest_dep(name, spec)),
        );
        let manifest = crate::manifest::Manifest { dependencies };
        let (plan, requested) = plan_manifest_fixture(&manifest, &documents);
        assert_eq!(requested, vec!["good"]);
        assert_eq!(plan.nodes.len(), 1);
        assert_eq!(plan.nodes[0].name, "good");
        assert_eq!(plan.unresolved.len(), malformed.len());
        for (name, spec) in malformed {
            let entry = plan
                .unresolved
                .iter()
                .find(|entry| entry.name == name)
                .unwrap_or_else(|| panic!("missing unresolved entry for {name}"));
            assert_eq!(entry.range, spec);
            assert!(
                entry.reason.contains("invalid npm alias"),
                "{name}: {}",
                entry.reason
            );
        }
    }

    #[test]
    fn manifest_plan_resolves_transitive_aliases_and_preserves_edge_attribution() {
        let documents = BTreeMap::from([
            (
                "parent".to_string(),
                packument(&[(
                    "1.0.0",
                    &[
                        ("my-pad", "npm:left-pad@^1.0.0"),
                        ("scoped-alias", "npm:@scope/real@~2.0.0"),
                    ],
                )]),
            ),
            ("left-pad".to_string(), packument(&[("1.0.0", &[])])),
            ("@scope/real".to_string(), packument(&[("2.0.5", &[])])),
        ]);
        let manifest = crate::manifest::Manifest {
            dependencies: vec![manifest_dep("parent", "^1.0.0")],
        };
        let (plan, requested) = plan_manifest_fixture(&manifest, &documents);
        assert!(plan.unresolved.is_empty(), "{:?}", plan.unresolved);
        assert_eq!(requested, vec!["parent", "left-pad", "@scope/real"]);
        let left_pad = plan
            .nodes
            .iter()
            .find(|node| node.name == "left-pad")
            .unwrap();
        assert_eq!(left_pad.version, "1.0.0");
        assert_eq!(left_pad.aliases, vec!["my-pad"]);
        let scoped = plan
            .nodes
            .iter()
            .find(|node| node.name == "@scope/real")
            .unwrap();
        assert_eq!(scoped.version, "2.0.5");
        assert_eq!(scoped.aliases, vec!["scoped-alias"]);
        let edge = plan
            .edges
            .iter()
            .find(|edge| edge.to == "left-pad@1.0.0")
            .expect("alias edge");
        assert_eq!(edge.from, "parent@1.0.0");
        assert_eq!(edge.range, "npm:left-pad@^1.0.0");
        assert_eq!(edge.alias.as_deref(), Some("my-pad"));
        let scoped_edge = plan
            .edges
            .iter()
            .find(|edge| edge.to == "@scope/real@2.0.5")
            .expect("scoped alias edge");
        assert_eq!(scoped_edge.alias.as_deref(), Some("scoped-alias"));
    }

    #[test]
    fn manifest_plan_deduplicates_multiple_aliases_of_one_real_package() {
        let documents = BTreeMap::from([("left-pad".to_string(), packument(&[("1.0.0", &[])]))]);
        let manifest = crate::manifest::Manifest {
            dependencies: vec![
                manifest_dep("first-alias", "npm:left-pad@1.0.0"),
                manifest_dep("second-alias", "npm:left-pad@1.0.0"),
            ],
        };
        let (plan, requested) = plan_manifest_fixture(&manifest, &documents);
        assert_eq!(requested, vec!["left-pad"]);
        assert_eq!(plan.nodes.len(), 1);
        assert_eq!(plan.nodes[0].name, "left-pad");
        assert_eq!(plan.nodes[0].aliases, vec!["first-alias", "second-alias"]);
        assert!(plan.unresolved.is_empty());
    }

    #[test]
    fn manifest_plan_reports_transitive_malformed_aliases_without_fetching() {
        let documents = BTreeMap::from([
            (
                "parent".to_string(),
                packument(&[("1.0.0", &[("bad", "npm:left-pad@")])]),
            ),
            ("left-pad".to_string(), packument(&[("1.0.0", &[])])),
        ]);
        let manifest = crate::manifest::Manifest {
            dependencies: vec![manifest_dep("parent", "^1.0.0")],
        };
        let (plan, requested) = plan_manifest_fixture(&manifest, &documents);
        assert_eq!(requested, vec!["parent"]);
        assert_eq!(plan.nodes.len(), 1);
        assert_eq!(plan.unresolved.len(), 1);
        let entry = &plan.unresolved[0];
        assert_eq!(entry.from, "parent@1.0.0");
        assert_eq!(entry.name, "bad");
        assert_eq!(entry.range, "npm:left-pad@");
        assert!(
            entry.reason.contains("invalid npm alias"),
            "{}",
            entry.reason
        );
    }

    fn manifest_dep(name: &str, range: &str) -> crate::manifest::ManifestDependency {
        crate::manifest::ManifestDependency {
            name: name.to_string(),
            range: range.to_string(),
            section: crate::manifest::DependencySection::Dependencies,
        }
    }

    fn plan_manifest_fixture(
        manifest: &crate::manifest::Manifest,
        documents: &BTreeMap<String, PlanPackument>,
    ) -> (ManifestPlan, Vec<String>) {
        let requested = std::sync::Mutex::new(Vec::new());
        let fetch = |name: &str| -> Result<PlanPackument, String> {
            requested.lock().unwrap().push(name.to_string());
            documents
                .get(name)
                .cloned()
                .ok_or_else(|| format!("package '{name}' was not found on npm"))
        };
        let plan = plan_manifest_with_fetch(&fetch, manifest, 1);
        (plan, requested.into_inner().unwrap())
    }

    #[test]
    fn splits_a_range_without_losing_semver_operators() {
        assert_eq!(
            split_spec("express@>=5 <6").unwrap(),
            ("express".to_string(), ">=5 <6".to_string())
        );
        assert_eq!(
            split_spec("@scope/pkg@^1.2").unwrap(),
            ("@scope/pkg".to_string(), "^1.2".to_string())
        );
        assert_eq!(
            split_spec("express").unwrap(),
            ("express".to_string(), "latest".to_string())
        );
        assert_eq!(
            split_spec("express@").unwrap(),
            ("express".to_string(), "latest".to_string())
        );
    }

    #[test]
    fn chooses_the_highest_matching_stable_version() {
        let document = packument(&[
            ("1.0.0", &[]),
            ("1.2.0", &[]),
            ("2.0.0", &[]),
            ("2.1.0-alpha.1", &[]),
        ]);
        assert_eq!(
            choose_version(&document, "^1").map(String::as_str),
            Some("1.2.0")
        );
        assert_eq!(
            choose_version(&document, "latest").map(String::as_str),
            Some("1.0.0")
        );
        assert_eq!(
            choose_version(&document, "2.0.0").map(String::as_str),
            Some("2.0.0")
        );
        // A prerelease needs an explicit prerelease comparator.
        assert_eq!(
            choose_version(&document, "^2").map(String::as_str),
            Some("2.0.0")
        );
    }

    #[test]
    fn range_alternatives_are_tried_separately() {
        let version = Version::parse("1.5.0").unwrap();
        assert!(range_matches("^1.0.0 || ^2.0.0", &version));
        assert!(!range_matches("^2.0.0 || ^3.0.0", &version));
        assert!(!range_matches(
            "git+https://example.test/repo.git",
            &version
        ));
    }

    #[test]
    fn empty_ranges_and_empty_alternatives_mean_any_version_but_malformed_ranges_do_not() {
        let v = |text: &str| Version::parse(text).unwrap();
        for range in ["", "   ", "||", " || "] {
            assert!(range_matches(range, &v("1.3.0")), "{range:?}");
        }
        // npm semver treats an empty `||` alternative as `*`, even when another
        // alternative is non-empty.
        for range in ["1.x || ", "1.x || || 2.x"] {
            assert!(range_matches(range, &v("1.5.0")), "{range:?}");
            assert!(range_matches(range, &v("2.0.0")), "{range:?}");
            assert!(range_matches(range, &v("3.0.0")), "{range:?}");
        }
        assert!(!range_matches("1.x || 2.x", &v("3.0.0")));
        assert!(!range_matches("not-a-range", &v("1.3.0")));
    }

    #[test]
    fn wildcard_ranges_and_exact_or_tagged_versions_keep_their_precedence() {
        let document = packument(&[
            ("1.0.0", &[]),
            ("1.5.0", &[]),
            ("2.0.0", &[]),
            ("3.0.0", &[]),
        ]);
        for range in ["x", "*", ""] {
            assert_eq!(
                choose_version(&document, range).map(String::as_str),
                Some("3.0.0"),
                "{range:?}"
            );
        }
        assert_eq!(
            choose_version(&document, "latest").map(String::as_str),
            Some("1.0.0")
        );
        assert_eq!(
            choose_version(&document, "2.0.0").map(String::as_str),
            Some("2.0.0")
        );
    }

    #[test]
    fn empty_range_resolves_a_manifest_dependency_like_a_wildcard() {
        let document = packument(&[("1.0.0", &[]), ("1.3.0", &[])]);
        assert_eq!(
            choose_version(&document, "").map(String::as_str),
            Some("1.3.0")
        );
    }

    /// npm range grammar is not Cargo's: comparators are space-separated,
    /// hyphen ranges exist, and a partial version means a wildcard.
    #[test]
    fn npm_range_syntax_is_translated_before_parsing() {
        let v = |text: &str| Version::parse(text).unwrap();
        assert!(range_matches(">=1.0.0 <2.0.0", &v("1.5.0")));
        assert!(!range_matches(">=1.0.0 <2.0.0", &v("2.0.0")));

        assert!(range_matches("1.2.3 - 2.3.4", &v("2.0.0")));
        assert!(!range_matches("1.2.3 - 2.3.4", &v("2.3.5")));

        // `1.2` is 1.2.x in npm; Cargo would read it as `^1.2`.
        assert!(range_matches("1.2", &v("1.2.9")));
        assert!(!range_matches("1.2", &v("1.3.0")));

        // A bare major is 1.x, and `x` is a wildcard.
        assert!(range_matches("1", &v("1.9.0")));
        assert!(range_matches("1.x", &v("1.9.0")));
        assert!(!range_matches("1.x", &v("2.0.0")));
    }

    /// The root and every direct dependency carry `direct: true`. Turning all
    /// of them into tree roots walked each direct subtree twice and counted the
    /// root itself as direct.
    #[test]
    fn the_rendered_tree_prints_each_package_once() {
        let node = |id: &str, direct: bool| {
            let (name, version) = id.split_once('@').unwrap();
            PlannedNode {
                id: id.to_string(),
                name: name.to_string(),
                version: version.to_string(),
                direct,
                optional: false,
                peer: false,
                aliases: Vec::new(),
            }
        };
        let edge = |from: &str, to: &str| PlannedEdge {
            from: from.to_string(),
            to: to.to_string(),
            range: "^1".to_string(),
            kind: PlanEdgeKind::Normal,
            alias: None,
        };
        let report = PlanReport {
            ecosystem: Ecosystem::Npm,
            requested: "app@1".to_string(),
            root: "app".to_string(),
            nodes: vec![
                node("app@1.0.0", true),
                node("a@1.0.0", true),
                node("b@1.0.0", false),
                node("c@1.0.0", true),
            ],
            edges: vec![
                edge("app@1.0.0", "a@1.0.0"),
                edge("app@1.0.0", "c@1.0.0"),
                edge("a@1.0.0", "b@1.0.0"),
            ],
            conflicts: Vec::new(),
            unresolved: Vec::new(),
            truncated: false,
            notes: Vec::new(),
        };
        let out = render(&report);
        assert!(
            out.contains("2 direct"),
            "direct dependencies are a and c, not the root as well:\n{out}"
        );
        for id in ["app@1.0.0", "a@1.0.0", "b@1.0.0", "c@1.0.0"] {
            assert_eq!(
                out.lines().filter(|line| line.contains(id)).count(),
                1,
                "{id} must be rendered once:\n{out}"
            );
        }
    }

    /// Many parents can require the same package; a level fetches it once.
    #[test]
    fn a_frontier_fetches_each_name_once_in_first_seen_order() {
        let entry = |name: &str| ReadyDependency {
            from: 0,
            declared_name: name.to_string(),
            declared_spec: "^1".to_string(),
            registry_name: name.to_string(),
            range: "^1".to_string(),
            alias: None,
            kind: PlanEdgeKind::Normal,
            depth: 1,
        };
        let names = frontier_names(&[entry("a"), entry("b"), entry("a"), entry("c")]);
        assert_eq!(names, vec!["a", "b", "c"]);
    }

    /// Two fetches must overlap, and the results must stay in queue order.
    #[test]
    fn the_frontier_is_fetched_concurrently_and_keeps_queue_order() {
        use std::sync::{Arc, Mutex};
        let names: Vec<String> = ["a", "b", "c", "d"]
            .iter()
            .map(|name| name.to_string())
            .collect();
        let state = Arc::new(Mutex::new((0usize, 0usize)));
        let fetch = {
            let state = Arc::clone(&state);
            move |name: &str| {
                {
                    let mut guard = state.lock().unwrap();
                    guard.0 += 1;
                    guard.1 = guard.1.max(guard.0);
                }
                std::thread::sleep(std::time::Duration::from_millis(60));
                {
                    let mut guard = state.lock().unwrap();
                    guard.0 -= 1;
                }
                Ok(PlanPackument {
                    dist_tags: BTreeMap::from([("latest".to_string(), name.to_string())]),
                    versions: BTreeMap::new(),
                })
            }
        };
        let fetched = fetch_frontier(&fetch, &names, 2);
        assert_eq!(fetched.len(), names.len());
        for (index, result) in fetched.iter().enumerate() {
            let document = result.as_ref().unwrap();
            assert_eq!(
                document.dist_tags.get("latest").map(String::as_str),
                Some(names[index].as_str()),
                "result {index} must belong to {}",
                names[index]
            );
        }
        assert!(
            state.lock().unwrap().1 >= 2,
            "two fetches must be in flight at once"
        );
    }
}

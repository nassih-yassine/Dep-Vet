//! CycloneDX and SPDX inventories built from a lockfile.
//!
//! An SBOM is an inventory, not a verdict: this module reads the packages the
//! lockfile already resolved, adds the npm dependency graph when one exists,
//! and never fetches, resolves, or invents metadata. Fields the lockfile does
//! not carry (licenses, provenance, download locations) are omitted or marked
//! `NOASSERTION`.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use base64::Engine as _;
use serde_json::{Value, json};
use sha2::Digest as _;

use crate::graph::{DependencyGraph, EdgeKind};
use crate::lockfile::{LockContents, LockHash};
use crate::model::Ecosystem;

/// A checksum parsed from npm's `integrity` field, in the shape both SBOM
/// formats accept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checksum {
    /// `SHA-512` for CycloneDX; SPDX strips the hyphen.
    pub algorithm: &'static str,
    pub hex: String,
}

/// How the lockfile scopes a component. Runtime wins when a package is reached
/// both ways; the graph's edges keep the per-relationship kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Scope {
    #[default]
    Runtime,
    Dev,
    Optional,
}

fn combine_scope(left: Scope, right: Scope) -> Scope {
    match (left, right) {
        (Scope::Runtime, _) | (_, Scope::Runtime) => Scope::Runtime,
        (Scope::Dev, _) | (_, Scope::Dev) => Scope::Dev,
        _ => Scope::Optional,
    }
}

fn merge_scope(scopes: &mut BTreeMap<usize, Scope>, position: usize, scope: Scope) {
    let entry = scopes.entry(position).or_insert(scope);
    *entry = combine_scope(*entry, scope);
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Component {
    pub ecosystem: Ecosystem,
    pub name: String,
    pub version: String,
    pub purl: Option<String>,
    pub bom_ref: String,
    pub checksums: Vec<Checksum>,
    pub scope: Scope,
    /// A local workspace member or editable project, not a registry package.
    pub local_root: bool,
}

/// One dependency relationship, with the lockfile's scope for it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Relationship {
    pub from: usize,
    pub to: usize,
    pub kind: EdgeKind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Project {
    pub name: String,
    pub version: String,
    pub purl: String,
}

#[derive(Debug, Clone, Default)]
pub struct Inventory {
    pub components: Vec<Component>,
    /// Index pairs into `components`, with the scope each edge had.
    pub edges: Vec<Relationship>,
    pub roots: Vec<usize>,
    pub project: Option<Project>,
    /// Lockfile entries that could not be audited. Disclosed, never guessed.
    pub skipped: Vec<(String, String)>,
    pub notes: Vec<String>,
}

/// Percent-encode one PURL path segment. Unreserved characters stay readable.
fn encode(segment: &str) -> String {
    let mut out = String::new();
    for byte in segment.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// A Package URL when the ecosystem has a standard type. JSR has none this
/// project is willing to guess, so it gets an internal `bom-ref` instead.
pub fn purl(ecosystem: Ecosystem, name: &str, version: &str) -> Option<String> {
    let encoded_version = encode(version);
    match ecosystem {
        Ecosystem::Npm => {
            if let Some((scope, package)) = name.split_once('/')
                && scope.starts_with('@')
            {
                return Some(format!(
                    "pkg:npm/{}/{}@{encoded_version}",
                    encode(scope),
                    encode(package)
                ));
            }
            Some(format!("pkg:npm/{}@{encoded_version}", encode(name)))
        }
        Ecosystem::Pypi => {
            let normalized = name.to_ascii_lowercase().replace(['_', '.'], "-");
            Some(format!(
                "pkg:pypi/{}@{encoded_version}",
                encode(&normalized)
            ))
        }
        Ecosystem::CratesIo => Some(format!("pkg:cargo/{}@{encoded_version}", encode(name))),
        Ecosystem::Go => Some(format!(
            "pkg:golang/{}@{encoded_version}",
            name.split('/').map(encode).collect::<Vec<_>>().join("/")
        )),
        Ecosystem::RubyGems => Some(format!("pkg:gem/{}@{encoded_version}", encode(name))),
        Ecosystem::NuGet => Some(format!("pkg:nuget/{}@{encoded_version}", encode(name))),
        Ecosystem::Maven => {
            let (group, artifact) = name.split_once(':')?;
            Some(format!(
                "pkg:maven/{}/{}@{encoded_version}",
                encode(group),
                encode(artifact)
            ))
        }
        Ecosystem::Composer => {
            let (vendor, package) = name.split_once('/')?;
            Some(format!(
                "pkg:composer/{}/{}@{encoded_version}",
                encode(vendor),
                encode(package)
            ))
        }
        Ecosystem::Pub => Some(format!("pkg:pub/{}@{encoded_version}", encode(name))),
        Ecosystem::Jsr => None,
    }
}

fn internal_ref(ecosystem: Ecosystem, name: &str, version: &str) -> String {
    format!(
        "dep-vet:{}/{}@{}",
        ecosystem.cli_name(),
        encode(name),
        encode(version)
    )
}

pub fn component(ecosystem: Ecosystem, name: &str, version: &str) -> Component {
    let purl = purl(ecosystem, name, version);
    Component {
        ecosystem,
        name: name.to_string(),
        version: version.to_string(),
        bom_ref: purl
            .clone()
            .unwrap_or_else(|| internal_ref(ecosystem, name, version)),
        purl,
        checksums: Vec::new(),
        scope: Scope::Runtime,
        local_root: false,
    }
}

/// Map a lockfile digest to the algorithm name CycloneDX and SPDX share.
/// Algorithms either schema does not define are not emitted.
fn checksum_algorithm(algorithm: &str) -> Option<&'static str> {
    Some(match algorithm {
        "md5" => "MD5",
        "sha1" => "SHA-1",
        "sha256" => "SHA-256",
        "sha384" => "SHA-384",
        "sha512" => "SHA-512",
        _ => return None,
    })
}

fn artifact_checksums(hashes: &[LockHash]) -> Vec<Checksum> {
    let mut checksums: Vec<Checksum> = hashes
        .iter()
        .filter_map(|hash| {
            Some(Checksum {
                algorithm: checksum_algorithm(&hash.algorithm)?,
                hex: hash.digest.clone(),
            })
        })
        .collect();
    checksums.dedup();
    checksums
}

/// Build the inventory for any supported lockfile: the dependency graph is
/// taken from [`crate::graph::tree_from_lock`] when the format records edges,
/// so non-npm lockfiles get relationships and dev/optional scope instead of a
/// flat list. Hashes come from [`LockContents`] for every ecosystem.
pub fn inventory_for(
    format: crate::lockfile::Format,
    body: &str,
    contents: &LockContents,
    project: Option<(String, String)>,
) -> Inventory {
    let graph = crate::graph::tree_from_lock(&format, body).ok();
    inventory(
        format.ecosystem(),
        contents,
        graph.as_ref(),
        project,
        &HashMap::new(),
    )
}

/// Build the inventory. `graph` can come from any format that records edges;
/// when it is absent components are still listed but no relationships are
/// claimed. `checksums` is the npm integrity map; every package's own hashes
/// are used too, so it is optional.
pub fn inventory(
    ecosystem: Ecosystem,
    contents: &LockContents,
    graph: Option<&DependencyGraph>,
    project: Option<(String, String)>,
    checksums: &HashMap<(String, String), Vec<Checksum>>,
) -> Inventory {
    let mut components: BTreeMap<(String, String, String), Component> = BTreeMap::new();
    let mut add = |ecosystem: Ecosystem, package: &crate::lockfile::LockedPackage| {
        let key = (
            ecosystem.cli_name().to_string(),
            package.name.clone(),
            package.version.clone(),
        );
        components.entry(key).or_insert_with(|| {
            let mut item = component(ecosystem, &package.name, &package.version);
            item.checksums = artifact_checksums(&package.hashes);
            if ecosystem == Ecosystem::Npm
                && let Some(found) = checksums.get(&(package.name.clone(), package.version.clone()))
            {
                for checksum in found {
                    if !item.checksums.contains(checksum) {
                        item.checksums.push(checksum.clone());
                    }
                }
            }
            item
        });
    };
    for package in &contents.packages {
        add(ecosystem, package);
    }
    for package in &contents.jsr {
        add(Ecosystem::Jsr, package);
    }
    let mut components: Vec<Component> = components.into_values().collect();
    let mut index: HashMap<(String, String), usize> = components
        .iter()
        .enumerate()
        .map(|(position, item)| ((item.name.clone(), item.version.clone()), position))
        .collect();

    // Local workspace members and editable projects are graph roots with no
    // registry package entry; keep them as application components so their
    // outgoing edges survive the export.
    if let Some(graph) = graph {
        for node in &graph.nodes {
            if node.version.is_empty()
                || index.contains_key(&(node.name.clone(), node.version.clone()))
            {
                continue;
            }
            let mut item = component(ecosystem, &node.name, &node.version);
            item.purl = None;
            item.bom_ref = format!(
                "dep-vet:local/{}/{}@{}",
                ecosystem.cli_name(),
                encode(&node.name),
                encode(&node.version)
            );
            item.local_root = true;
            components.push(item);
            let position = components.len() - 1;
            index.insert((node.name.clone(), node.version.clone()), position);
        }
    }

    let mut edges = BTreeSet::new();
    let mut roots = BTreeSet::new();
    let mut scopes: BTreeMap<usize, Scope> = BTreeMap::new();
    if let Some(graph) = graph {
        let position_of = |node: &crate::graph::DependencyNode| {
            index
                .get(&(node.name.clone(), node.version.clone()))
                .copied()
        };
        for edge in &graph.edges {
            let from = graph
                .nodes
                .iter()
                .find(|node| node.path == edge.from)
                .and_then(position_of);
            let to = graph
                .nodes
                .iter()
                .find(|node| node.path == edge.to)
                .and_then(position_of);
            if let (Some(from), Some(to)) = (from, to)
                && from != to
            {
                edges.insert(Relationship {
                    from,
                    to,
                    kind: edge.kind,
                });
            }
        }
        for root in &graph.roots {
            if let Some(node) = graph.nodes.iter().find(|node| &node.path == root)
                && let Some(position) = position_of(node)
            {
                roots.insert(position);
            }
        }
        for node in &graph.nodes {
            let Some(position) = position_of(node) else {
                continue;
            };
            if node.dev {
                merge_scope(&mut scopes, position, Scope::Dev);
            }
            if node.optional {
                merge_scope(&mut scopes, position, Scope::Optional);
            }
        }
        // Propagate scope along the graph (uv marks dev groups only on edges):
        // runtime wins over dev, which wins over optional.
        let mut adjacency: BTreeMap<usize, Vec<(usize, EdgeKind)>> = BTreeMap::new();
        for edge in &edges {
            adjacency
                .entry(edge.from)
                .or_default()
                .push((edge.to, edge.kind));
        }
        let mut final_scopes: BTreeMap<usize, Scope> = BTreeMap::new();
        let mut queue: Vec<(usize, Scope)> = Vec::new();
        for root in &roots {
            let scope = scopes.get(root).copied().unwrap_or(Scope::Runtime);
            final_scopes.insert(*root, scope);
            queue.push((*root, scope));
        }
        while let Some((position, scope)) = queue.pop() {
            let Some(next) = adjacency.get(&position) else {
                continue;
            };
            for (child, kind) in next {
                let child_scope = match kind {
                    EdgeKind::Dev => Scope::Dev,
                    EdgeKind::Optional => Scope::Optional,
                    EdgeKind::Normal | EdgeKind::Peer => scope,
                };
                let merged = match final_scopes.get(child).copied() {
                    Some(existing) => combine_scope(existing, child_scope),
                    None => child_scope,
                };
                if final_scopes.get(child).copied() != Some(merged) {
                    final_scopes.insert(*child, merged);
                    queue.push((*child, merged));
                }
            }
        }
        for (position, component) in components.iter_mut().enumerate() {
            component.scope = final_scopes
                .get(&position)
                .copied()
                .or_else(|| scopes.get(&position).copied())
                .unwrap_or(Scope::Runtime);
        }
    } else {
        for (position, scope) in scopes {
            if let Some(component) = components.get_mut(position) {
                component.scope = scope;
            }
        }
    }

    let mut notes = contents.notes.clone();
    if let Some(graph) = graph {
        for entry in &graph.unresolved {
            notes.push(format!("unresolved dependency: {entry}"));
        }
    }
    notes.sort();
    notes.dedup();
    Inventory {
        components,
        edges: edges.into_iter().collect(),
        roots: roots.into_iter().collect(),
        project: project.and_then(|(name, version)| {
            Some(Project {
                purl: purl(ecosystem, &name, &version)?,
                name,
                version,
            })
        }),
        skipped: contents.skipped.clone(),
        notes,
    }
}

/// Parse npm's `sha512-...` integrity strings into hex checksums. Invalid or
/// unsupported entries are skipped; no checksum is invented.
pub fn npm_checksums(body: &str) -> HashMap<(String, String), Vec<Checksum>> {
    let Ok(document) = serde_json::from_str::<Value>(body) else {
        return HashMap::new();
    };
    let Some(packages) = document.get("packages").and_then(Value::as_object) else {
        return HashMap::new();
    };
    let mut out: HashMap<(String, String), Vec<Checksum>> = HashMap::new();
    for (path, entry) in packages {
        let Some(version) = entry.get("version").and_then(Value::as_str) else {
            continue;
        };
        let name = entry
            .get("name")
            .and_then(Value::as_str)
            .filter(|name| !name.is_empty())
            .or_else(|| path.rsplit("node_modules/").next())
            .unwrap_or_default();
        if name.is_empty() {
            continue;
        }
        let Some(integrity) = entry.get("integrity").and_then(Value::as_str) else {
            continue;
        };
        let checksums = out
            .entry((name.to_string(), version.to_string()))
            .or_default();
        for token in integrity.split_whitespace() {
            let Some((algorithm, encoded)) = token.split_once('-') else {
                continue;
            };
            let algorithm = match algorithm {
                "sha512" => "SHA-512",
                "sha384" => "SHA-384",
                "sha256" => "SHA-256",
                "sha1" => "SHA-1",
                _ => continue,
            };
            let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(encoded) else {
                continue;
            };
            let hex = to_hex(&bytes);
            if !checksums
                .iter()
                .any(|checksum| checksum.algorithm == algorithm && checksum.hex == hex)
            {
                checksums.push(Checksum { algorithm, hex });
            }
        }
    }
    out
}

/// The project name and version npm records in the lockfile, when present.
pub fn npm_project(body: &str) -> Option<(String, String)> {
    let document = serde_json::from_str::<Value>(body).ok()?;
    let root = document
        .get("packages")
        .and_then(|packages| packages.get(""));
    let name = root
        .and_then(|root| root.get("name"))
        .and_then(Value::as_str)
        .or_else(|| document.get("name").and_then(Value::as_str))?;
    let version = root
        .and_then(|root| root.get("version"))
        .and_then(Value::as_str)
        .or_else(|| document.get("version").and_then(Value::as_str))?;
    if name.is_empty() || version.is_empty() {
        return None;
    }
    Some((name.to_string(), version.to_string()))
}

fn to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn tool_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

fn metadata_properties(inventory: &Inventory) -> Vec<Value> {
    let mut properties = Vec::new();
    for (entry, reason) in &inventory.skipped {
        properties.push(json!({
            "name": "dep-vet:skipped",
            "value": format!("{entry}: {reason}"),
        }));
    }
    for note in &inventory.notes {
        properties.push(json!({
            "name": "dep-vet:note",
            "value": note,
        }));
    }
    properties
}

pub fn cyclonedx(
    inventory: &Inventory,
    lockfile: &str,
    now: i64,
) -> Result<String, serde_json::Error> {
    let components: Vec<Value> = inventory
        .components
        .iter()
        .map(|item| {
            let mut component = json!({
                "type": if item.local_root { "application" } else { "library" },
                "bom-ref": item.bom_ref,
                "name": item.name,
                "version": item.version,
            });
            if let Some(purl) = &item.purl {
                component["purl"] = json!(purl);
            }
            if item.scope == Scope::Dev {
                component["scope"] = json!("excluded");
            } else if item.scope == Scope::Optional {
                component["scope"] = json!("optional");
            }
            if !item.checksums.is_empty() {
                component["hashes"] = Value::Array(
                    item.checksums
                        .iter()
                        .map(|checksum| {
                            json!({
                                "alg": checksum.algorithm,
                                "content": checksum.hex,
                            })
                        })
                        .collect(),
                );
            }
            component
        })
        .collect();

    let mut depends: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for edge in &inventory.edges {
        depends.entry(edge.from).or_default().push(edge.to);
    }
    for children in depends.values_mut() {
        children.sort_unstable();
        children.dedup();
    }
    let mut dependencies: Vec<Value> = Vec::new();
    if inventory.project.is_some() {
        dependencies.push(json!({
            "ref": "dep-vet:project",
            "dependsOn": inventory
                .roots
                .iter()
                .map(|root| inventory.components[*root].bom_ref.clone())
                .collect::<Vec<_>>(),
        }));
    }
    for (position, item) in inventory.components.iter().enumerate() {
        let Some(children) = depends.get(&position) else {
            continue;
        };
        dependencies.push(json!({
            "ref": item.bom_ref,
            "dependsOn": children
                .iter()
                .map(|child| inventory.components[*child].bom_ref.clone())
                .collect::<Vec<_>>(),
        }));
    }

    let mut metadata = json!({
        "timestamp": crate::date::format_timestamp(now),
        "tools": [{
            "vendor": "dep-vet",
            "name": "dep-vet",
            "version": tool_version(),
        }],
    });
    if let Some(project) = &inventory.project {
        metadata["component"] = json!({
            "type": "application",
            "bom-ref": "dep-vet:project",
            "name": project.name,
            "version": project.version,
            "purl": project.purl,
        });
    }
    let mut properties = vec![json!({
        "name": "dep-vet:lockfile",
        "value": lockfile,
    })];
    properties.extend(metadata_properties(inventory));
    metadata["properties"] = Value::Array(properties);

    let document = json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": metadata,
        "components": components,
        "dependencies": dependencies,
    });
    serde_json::to_string_pretty(&document)
}

pub fn spdx(inventory: &Inventory, lockfile: &str, now: i64) -> Result<String, serde_json::Error> {
    let timestamp = crate::date::format_timestamp(now);
    let creator = format!("Tool: dep-vet-{}", tool_version());

    let mut namespace = sha2::Sha256::new();
    namespace.update(lockfile.as_bytes());
    for item in &inventory.components {
        namespace.update(
            format!(
                "{}:{}@{};",
                item.ecosystem.cli_name(),
                item.name,
                item.version
            )
            .as_bytes(),
        );
    }
    let namespace = to_hex(&namespace.finalize());

    let mut packages = Vec::new();
    let mut ids: Vec<String> = Vec::new();
    if let Some(project) = &inventory.project {
        packages.push(json!({
            "SPDXID": "SPDXRef-Project",
            "name": project.name,
            "versionInfo": project.version,
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed": false,
            "licenseConcluded": "NOASSERTION",
            "licenseDeclared": "NOASSERTION",
            "copyrightText": "NOASSERTION",
            "externalRefs": [{
                "referenceCategory": "PACKAGE-MANAGER",
                "referenceType": "purl",
                "referenceLocator": project.purl,
            }],
        }));
    }
    for (position, item) in inventory.components.iter().enumerate() {
        let id = format!("SPDXRef-Package-{}", position + 1);
        ids.push(id.clone());
        let mut package = json!({
            "SPDXID": id,
            "name": item.name,
            "versionInfo": item.version,
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed": false,
            "licenseConcluded": "NOASSERTION",
            "licenseDeclared": "NOASSERTION",
            "copyrightText": "NOASSERTION",
        });
        if let Some(purl) = &item.purl {
            package["externalRefs"] = json!([{
                "referenceCategory": "PACKAGE-MANAGER",
                "referenceType": "purl",
                "referenceLocator": purl,
            }]);
        }
        if !item.checksums.is_empty() {
            package["checksums"] = Value::Array(
                item.checksums
                    .iter()
                    .map(|checksum| {
                        json!({
                            "algorithm": checksum.algorithm.replace('-', ""),
                            "checksumValue": checksum.hex,
                        })
                    })
                    .collect(),
            );
        }
        packages.push(package);
    }

    let mut relationships = Vec::new();
    if inventory.project.is_some() {
        relationships.push(json!({
            "spdxElementId": "SPDXRef-DOCUMENT",
            "relationshipType": "DESCRIBES",
            "relatedSpdxElement": "SPDXRef-Project",
        }));
        for root in &inventory.roots {
            relationships.push(json!({
                "spdxElementId": "SPDXRef-Project",
                "relationshipType": "DEPENDS_ON",
                "relatedSpdxElement": ids[*root],
            }));
        }
    }
    for edge in &inventory.edges {
        // SPDX states scope on the dependency relationship. DEV_DEPENDENCY_OF
        // and OPTIONAL_DEPENDENCY_OF read "A is a dev dependency of B", so the
        // child is the element and the parent is the related element.
        let (element, kind, related) = match edge.kind {
            EdgeKind::Dev => (&ids[edge.to], "DEV_DEPENDENCY_OF", &ids[edge.from]),
            EdgeKind::Optional => (&ids[edge.to], "OPTIONAL_DEPENDENCY_OF", &ids[edge.from]),
            EdgeKind::Normal | EdgeKind::Peer => (&ids[edge.from], "DEPENDS_ON", &ids[edge.to]),
        };
        relationships.push(json!({
            "spdxElementId": element,
            "relationshipType": kind,
            "relatedSpdxElement": related,
        }));
    }

    let mut annotations = Vec::new();
    for (entry, reason) in &inventory.skipped {
        annotations.push(json!({
            "annotationDate": timestamp,
            "annotationType": "OTHER",
            "annotator": creator,
            "comment": format!("not included: {entry}: {reason}"),
        }));
    }
    for note in &inventory.notes {
        annotations.push(json!({
            "annotationDate": timestamp,
            "annotationType": "OTHER",
            "annotator": creator,
            "comment": format!("note: {note}"),
        }));
    }

    let mut document = json!({
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": format!("dep-vet SBOM for {lockfile}"),
        "documentNamespace": format!(
            "https://github.com/nassih-yassine/Dep-Vet/sbom/{namespace}"
        ),
        "creationInfo": {
            "created": timestamp,
            "creators": [creator],
        },
        "packages": packages,
        "relationships": relationships,
    });
    if !annotations.is_empty() {
        document["annotations"] = Value::Array(annotations);
    }
    serde_json::to_string_pretty(&document)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn purls_follow_each_ecosystems_rules() {
        assert_eq!(
            purl(Ecosystem::Npm, "@scope/pkg", "1.0.0").as_deref(),
            Some("pkg:npm/%40scope/pkg@1.0.0")
        );
        assert_eq!(
            purl(Ecosystem::Npm, "express", "5.1.0").as_deref(),
            Some("pkg:npm/express@5.1.0")
        );
        assert_eq!(
            purl(Ecosystem::Pypi, "My_Package", "2.0").as_deref(),
            Some("pkg:pypi/my-package@2.0")
        );
        assert_eq!(
            purl(Ecosystem::CratesIo, "serde", "1.0.0").as_deref(),
            Some("pkg:cargo/serde@1.0.0")
        );
        assert_eq!(
            purl(Ecosystem::Go, "github.com/gin-gonic/gin", "v1.9.1").as_deref(),
            Some("pkg:golang/github.com/gin-gonic/gin@v1.9.1")
        );
        assert_eq!(
            purl(Ecosystem::RubyGems, "rack", "3.0.0").as_deref(),
            Some("pkg:gem/rack@3.0.0")
        );
        assert_eq!(
            purl(Ecosystem::NuGet, "Newtonsoft.Json", "13.0.3").as_deref(),
            Some("pkg:nuget/Newtonsoft.Json@13.0.3")
        );
        assert_eq!(
            purl(Ecosystem::Maven, "org.example:lib", "1.2.3").as_deref(),
            Some("pkg:maven/org.example/lib@1.2.3")
        );
        assert_eq!(
            purl(Ecosystem::Composer, "vendor/pkg", "1.0.0").as_deref(),
            Some("pkg:composer/vendor/pkg@1.0.0")
        );
        assert_eq!(
            purl(Ecosystem::Pub, "flutter_bloc", "8.1.6").as_deref(),
            Some("pkg:pub/flutter_bloc@8.1.6")
        );
        assert_eq!(purl(Ecosystem::Jsr, "@std/assert", "1.0.0"), None);
        assert_eq!(purl(Ecosystem::Maven, "no-colon", "1.0"), None);
    }

    #[test]
    fn npm_integrity_becomes_hex_checksums() {
        // sha512 of the empty string, base64 encoded.
        let body = r#"{"packages":{
          "node_modules/a":{"version":"1.0.0","integrity":"sha512-z4PhNX7vuL3xVChQ1m2AB9Yg5AULVxXcg/SpIdNs6c5H0NE8XYXysP+DGNKHfuwvY7kxvUdBeoGlODJ6+SfaPg=="}
        }}"#;
        let hashes = npm_checksums(body);
        let checksums = hashes.get(&("a".to_string(), "1.0.0".to_string())).unwrap();
        assert_eq!(checksums[0].algorithm, "SHA-512");
        assert!(checksums[0].hex.starts_with("cf83e135"), "{checksums:?}");
        assert!(checksums[0].hex.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn inventory_dedupes_and_links_the_npm_graph() {
        let contents = LockContents {
            packages: vec![
                crate::lockfile::LockedPackage::new("a", "1.0.0"),
                crate::lockfile::LockedPackage::new("b", "2.0.0"),
                crate::lockfile::LockedPackage::new("a", "1.0.0"),
            ],
            jsr: Vec::new(),
            skipped: Vec::new(),
            notes: Vec::new(),
            sources: Default::default(),
        };
        let graph = crate::graph::npm_from_package_lock(
            r#"{"lockfileVersion":3,"packages":{
              "":{"dependencies":{"a":"1"}},
              "node_modules/a":{"version":"1.0.0","dependencies":{"b":"2"}},
              "node_modules/b":{"version":"2.0.0"}
            }}"#,
        )
        .unwrap();
        let inventory = inventory(
            Ecosystem::Npm,
            &contents,
            Some(&graph),
            Some(("app".to_string(), "1.0.0".to_string())),
            &HashMap::new(),
        );
        assert_eq!(inventory.components.len(), 2);
        assert_eq!(inventory.edges.len(), 1);
        assert_eq!(inventory.roots, vec![0]);
        assert_eq!(inventory.project.unwrap().purl, "pkg:npm/app@1.0.0");
    }

    #[test]
    fn both_formats_name_only_metadata_the_lockfile_has() {
        let contents = LockContents {
            packages: vec![crate::lockfile::LockedPackage::new("a", "1.0.0")],
            jsr: Vec::new(),
            skipped: vec![("git-dep".to_string(), "not in a registry".to_string())],
            notes: Vec::new(),
            sources: Default::default(),
        };
        let inventory = inventory(
            Ecosystem::Npm,
            &contents,
            None,
            Some(("app".to_string(), "1.0.0".to_string())),
            &HashMap::new(),
        );
        let cyclone = cyclonedx(&inventory, "package-lock.json", 0).unwrap();
        let value: Value = serde_json::from_str(&cyclone).unwrap();
        assert_eq!(value["bomFormat"], "CycloneDX");
        assert_eq!(value["components"][0]["purl"], "pkg:npm/a@1.0.0");
        assert!(
            value["metadata"]["properties"]
                .as_array()
                .unwrap()
                .iter()
                .any(|property| property["name"] == "dep-vet:skipped"),
            "{value}"
        );

        let spdx = spdx(&inventory, "package-lock.json", 0).unwrap();
        let value: Value = serde_json::from_str(&spdx).unwrap();
        assert_eq!(value["spdxVersion"], "SPDX-2.3");
        assert_eq!(value["creationInfo"]["created"], "1970-01-01T00:00:00Z");
        assert!(
            value["annotations"][0]["comment"]
                .as_str()
                .unwrap()
                .contains("git-dep"),
            "{value}"
        );
        assert_eq!(value["packages"][1]["name"], "a");
        assert_eq!(value["relationships"][0]["relationshipType"], "DESCRIBES");
    }

    fn hash(algorithm: &str, digest: &str) -> LockHash {
        LockHash {
            algorithm: algorithm.to_string(),
            digest: digest.to_string(),
        }
    }

    fn empty_contents(packages: Vec<crate::lockfile::LockedPackage>) -> LockContents {
        LockContents {
            packages,
            jsr: Vec::new(),
            skipped: Vec::new(),
            notes: Vec::new(),
            sources: Default::default(),
        }
    }

    #[test]
    fn lock_hashes_become_checksums_for_every_ecosystem() {
        let digest = "ab".repeat(32);
        let contents = empty_contents(vec![
            crate::lockfile::LockedPackage::new("serde", "1.0.0")
                .with_hashes(vec![hash("sha256", &digest)]),
        ]);
        let inventory = inventory(Ecosystem::CratesIo, &contents, None, None, &HashMap::new());
        assert_eq!(inventory.components[0].checksums[0].algorithm, "SHA-256");

        let cyclone: Value =
            serde_json::from_str(&cyclonedx(&inventory, "Cargo.lock", 0).unwrap()).unwrap();
        assert_eq!(cyclone["components"][0]["hashes"][0]["alg"], "SHA-256");
        assert_eq!(cyclone["components"][0]["hashes"][0]["content"], digest);

        let document: Value =
            serde_json::from_str(&spdx(&inventory, "Cargo.lock", 0).unwrap()).unwrap();
        assert_eq!(
            document["packages"][0]["checksums"][0]["algorithm"],
            "SHA256"
        );
        assert_eq!(
            document["packages"][0]["checksums"][0]["checksumValue"],
            digest
        );
    }

    #[test]
    fn a_non_npm_graph_adds_edges_and_scope() {
        let body = r#"{"packages":[
            {"name":"a/b","version":"1.0.0","require":{"c/d":"^1"}},
            {"name":"c/d","version":"2.0.0"}
        ],"packages-dev":[
            {"name":"dev/e","version":"3.0.0","require":{"c/d":"^1"}}
        ]}"#;
        let format = crate::lockfile::Format::Composer;
        let contents = crate::lockfile::parse(format, body).unwrap();
        let inventory = inventory_for(format, body, &contents, None);

        assert_eq!(inventory.components.len(), 3);
        assert!(
            inventory
                .edges
                .iter()
                .any(|edge| edge.kind == EdgeKind::Dev),
            "{:?}",
            inventory.edges
        );
        let dev = inventory
            .components
            .iter()
            .find(|component| component.name == "dev/e")
            .unwrap();
        assert_eq!(dev.scope, Scope::Dev);

        let cyclone: Value =
            serde_json::from_str(&cyclonedx(&inventory, "composer.lock", 0).unwrap()).unwrap();
        let excluded = cyclone["components"]
            .as_array()
            .unwrap()
            .iter()
            .find(|component| component["name"] == "dev/e")
            .unwrap();
        assert_eq!(excluded["scope"], "excluded");

        let document: Value =
            serde_json::from_str(&spdx(&inventory, "composer.lock", 0).unwrap()).unwrap();
        assert!(
            document["relationships"]
                .as_array()
                .unwrap()
                .iter()
                .any(|relationship| relationship["relationshipType"] == "DEV_DEPENDENCY_OF"),
            "{document}"
        );
    }

    #[test]
    fn local_project_roots_keep_their_outgoing_edges() {
        let uv_body = r#"
[[package]]
name = "app"
version = "0.1.0"
source = { editable = "." }

[package.dev-dependencies]
dev = [{ name = "pytest" }]

[[package]]
name = "pytest"
version = "8.0.0"
source = { registry = "https://pypi.org/simple" }
"#;
        let contents = crate::lockfile::parse(crate::lockfile::Format::Uv, uv_body).unwrap();
        let inventory = inventory_for(crate::lockfile::Format::Uv, uv_body, &contents, None);
        let app = inventory
            .components
            .iter()
            .position(|item| item.name == "app")
            .expect("the editable project is kept as a local root");
        assert!(inventory.components[app].local_root);
        assert!(inventory.components[app].purl.is_none());
        assert!(
            inventory
                .edges
                .iter()
                .any(|edge| edge.from == app && edge.kind == EdgeKind::Dev),
            "{:?}",
            inventory.edges
        );
        let document: Value =
            serde_json::from_str(&cyclonedx(&inventory, "uv.lock", 0).unwrap()).unwrap();
        let app_component = document["components"]
            .as_array()
            .unwrap()
            .iter()
            .find(|component| component["name"] == "app")
            .unwrap();
        assert_eq!(app_component["type"], "application");
        assert_eq!(
            document["components"]
                .as_array()
                .unwrap()
                .iter()
                .find(|component| component["name"] == "pytest")
                .unwrap()["scope"],
            "excluded"
        );

        let cargo_body = r#"
version = 3

[[package]]
name = "member"
version = "0.1.0"
dependencies = ["serde"]

[[package]]
name = "serde"
version = "1.0.229"
source = "registry+https://github.com/rust-lang/crates.io-index"
"#;
        let contents = crate::lockfile::parse(crate::lockfile::Format::Cargo, cargo_body).unwrap();
        let inventory = inventory_for(crate::lockfile::Format::Cargo, cargo_body, &contents, None);
        let member = inventory
            .components
            .iter()
            .position(|item| item.name == "member")
            .expect("the workspace member is kept as a local root");
        assert!(inventory.components[member].local_root);
        assert!(
            inventory.edges.iter().any(|edge| edge.from == member),
            "{:?}",
            inventory.edges
        );
    }

    #[test]
    fn cyclonedx_deduplicates_dependencies_and_marks_optional_scope() {
        let contents = LockContents {
            packages: vec![
                crate::lockfile::LockedPackage::new("a", "1.0.0"),
                crate::lockfile::LockedPackage::new("b", "2.0.0"),
                crate::lockfile::LockedPackage::new("c", "3.0.0"),
            ],
            jsr: Vec::new(),
            skipped: Vec::new(),
            notes: Vec::new(),
            sources: Default::default(),
        };
        let graph = crate::graph::npm_from_package_lock(
            r#"{"lockfileVersion":3,"packages":{
              "":{"dependencies":{"a":"1"}},
              "node_modules/a":{"version":"1.0.0","dependencies":{"b":"2"},"peerDependencies":{"b":"2"},"optionalDependencies":{"c":"3"}},
              "node_modules/b":{"version":"2.0.0"},
              "node_modules/c":{"version":"3.0.0","optional":true}
            }}"#,
        )
        .unwrap();
        let inventory = inventory(
            Ecosystem::Npm,
            &contents,
            Some(&graph),
            None,
            &HashMap::new(),
        );
        let document: Value =
            serde_json::from_str(&cyclonedx(&inventory, "package-lock.json", 0).unwrap()).unwrap();
        let a_ref = document["components"]
            .as_array()
            .unwrap()
            .iter()
            .find(|component| component["name"] == "a")
            .unwrap()["bom-ref"]
            .as_str()
            .unwrap()
            .to_string();
        let entry = document["dependencies"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["ref"] == a_ref)
            .unwrap();
        let depends: Vec<&str> = entry["dependsOn"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert_eq!(
            depends
                .iter()
                .filter(|target| **target == "pkg:npm/b@2.0.0")
                .count(),
            1,
            "{entry}"
        );
        assert_eq!(depends.len(), 2, "{entry}");
        let optional = document["components"]
            .as_array()
            .unwrap()
            .iter()
            .find(|component| component["name"] == "c")
            .unwrap();
        assert_eq!(optional["scope"], "optional", "{optional}");
    }

    #[test]
    fn a_format_without_a_graph_stays_a_flat_inventory() {
        let body = "packages:\n  - name: app\n    version: 1.0.0\n";
        let contents = empty_contents(vec![crate::lockfile::LockedPackage::new("app", "1.0.0")]);
        let inventory = inventory_for(crate::lockfile::Format::PubspecLock, body, &contents, None);
        assert!(inventory.edges.is_empty());
        assert!(inventory.roots.is_empty());
    }
    #[test]
    fn unresolved_graph_edges_are_carried_into_sbom_notes() {
        let contents = empty_contents(vec![crate::lockfile::LockedPackage::new("a", "1.0.0")]);
        let mut graph = crate::graph::npm_from_package_lock(
            r#"{"lockfileVersion":3,"packages":{"":{"dependencies":{"a":"1","missing":"1"}},"node_modules/a":{"version":"1.0.0"}}}"#,
        )
        .unwrap();
        graph.unresolved = vec!["(root):missing".to_string()];
        let inventory = inventory(
            Ecosystem::Npm,
            &contents,
            Some(&graph),
            None,
            &HashMap::new(),
        );
        assert!(
            inventory
                .notes
                .iter()
                .any(|note| note.contains("unresolved dependency: (root):missing")),
            "{:?}",
            inventory.notes
        );
    }
}

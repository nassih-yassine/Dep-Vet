//! Maven planning from POMs.
//!
//! This resolves one coordinate, it does not install anything: POMs are fetched
//! from Maven Central, the effective model is built (parents, properties,
//! `dependencyManagement`, imported BOMs), and compile/runtime dependencies are
//! walked. Profiles are never evaluated, ranges are never approximated, and a
//! version that cannot be determined is reported as unresolved.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::path::Path;

use quick_xml::events::Event;
use quick_xml::reader::Reader;

use crate::http::HttpClient;
use crate::model::Ecosystem;
use crate::plan::{
    Conflict, MAX_DEPTH, MAX_NODES, PlanEdgeKind, PlanReport, PlannedEdge, PlannedNode, Unresolved,
};

const DEFAULT_REPO: &str = "https://repo.maven.apache.org/maven2";
const MAX_PARENT_DEPTH: usize = 12;
const MAX_BOM_DEPTH: usize = 6;
/// A hostile POM can make a property reference itself twice per pass; stop
/// before the string or the replacement count grows without bound.
const MAX_INTERPOLATED_BYTES: usize = 64 * 1024;
const MAX_REPLACEMENTS: usize = 10_000;
/// Real POMs are a few hundred KB at most.
const MAX_POM_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Debug, Clone, Default)]
struct Dependency {
    group: String,
    artifact: String,
    version: Option<String>,
    kind: String,
    classifier: Option<String>,
    scope: Option<String>,
    optional: bool,
    exclusions: Vec<(String, String)>,
}

/// One `<profile>`: a named, optionally-activated set of model overrides.
#[derive(Debug, Clone, Default)]
struct Profile {
    id: String,
    activation: Option<Activation>,
    properties: BTreeMap<String, String>,
    managed: Vec<Dependency>,
    dependencies: Vec<Dependency>,
}

/// The activation conditions we can evaluate without a JVM.
#[derive(Debug, Clone, Default)]
struct Activation {
    active_by_default: bool,
    jdk: Option<String>,
    os_family: Option<String>,
    property: Option<(String, Option<String>)>,
}

#[derive(Debug, Clone, Default)]
struct Model {
    group: Option<String>,
    artifact: String,
    version: Option<String>,
    parent: Option<(String, String, String)>,
    /// `<parent><relativePath>`: where the parent lives on disk, when the
    /// project is part of a reactor. `None` means Maven's default (`../pom.xml`).
    parent_relative_path: Option<String>,
    /// `<modules>`: child module directory names, when this is an aggregator.
    modules: Vec<String>,
    properties: BTreeMap<String, String>,
    managed: Vec<Dependency>,
    dependencies: Vec<Dependency>,
    profiles: Vec<Profile>,
}

#[derive(Debug, Clone)]
struct Xml {
    name: String,
    text: String,
    children: Vec<Xml>,
}

impl Xml {
    fn child(&self, name: &str) -> Option<&Xml> {
        self.children.iter().find(|child| child.name == name)
    }

    fn text(&self, name: &str) -> Option<String> {
        self.child(name).map(|child| child.text.trim().to_string())
    }

    fn children_named<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a Xml> + 'a {
        self.children.iter().filter(move |child| child.name == name)
    }
}

fn parse_xml(body: &str) -> Result<Xml, String> {
    let mut reader = Reader::from_str(body);
    reader.config_mut().trim_text(true);
    let mut buffer = Vec::new();
    let mut stack: Vec<Xml> = vec![Xml {
        name: String::new(),
        text: String::new(),
        children: Vec::new(),
    }];
    loop {
        match reader.read_event_into(&mut buffer) {
            Err(error) => return Err(format!("invalid POM XML: {error}")),
            Ok(Event::Eof) => break,
            Ok(Event::Start(start)) => {
                // Drop recurses per level; a 600k-deep POM would overflow the
                // stack even though parsing itself is iterative.
                if stack.len() > 256 {
                    return Err("POM nested too deeply".to_string());
                }
                stack.push(Xml {
                    name: local_name(start.name().as_ref()),
                    text: String::new(),
                    children: Vec::new(),
                });
            }
            Ok(Event::Empty(start)) => {
                let node = Xml {
                    name: local_name(start.name().as_ref()),
                    text: String::new(),
                    children: Vec::new(),
                };
                if let Some(parent) = stack.last_mut() {
                    parent.children.push(node);
                }
            }
            Ok(Event::End(_)) => {
                if stack.len() > 1 {
                    let node = stack.pop().expect("stack has a child");
                    if let Some(parent) = stack.last_mut() {
                        parent.children.push(node);
                    }
                }
            }
            Ok(Event::Text(text)) => {
                if let Some(current) = stack.last_mut() {
                    current.text.push_str(text.as_ref());
                }
            }
            Ok(Event::CData(text)) => {
                if let Some(current) = stack.last_mut() {
                    current.text.push_str(text.as_ref());
                }
            }
            Ok(_) => {}
        }
        buffer.clear();
    }
    stack.pop().ok_or_else(|| "empty POM XML".to_string())
}

fn local_name(name: &str) -> String {
    name.rsplit(':').next().unwrap_or(name).to_string()
}

fn parse_dependency(node: &Xml) -> Option<Dependency> {
    let group = node.text("groupId")?;
    let artifact = node.text("artifactId")?;
    let exclusions = node
        .child("exclusions")
        .map(|exclusions| {
            exclusions
                .children_named("exclusion")
                .filter_map(|exclusion| {
                    Some((exclusion.text("groupId")?, exclusion.text("artifactId")?))
                })
                .collect()
        })
        .unwrap_or_default();
    Some(Dependency {
        group,
        artifact,
        version: node.text("version").filter(|value| !value.is_empty()),
        kind: node.text("type").unwrap_or_else(|| "jar".to_string()),
        classifier: node.text("classifier").filter(|value| !value.is_empty()),
        scope: node.text("scope").filter(|value| !value.is_empty()),
        optional: node.text("optional").as_deref() == Some("true"),
        exclusions,
    })
}

fn parse_profile(node: &Xml) -> Option<Profile> {
    let id = node.text("id")?;
    let activation = node.child("activation").map(|activation| Activation {
        active_by_default: activation.text("activeByDefault").as_deref() == Some("true"),
        jdk: activation.text("jdk").filter(|value| !value.is_empty()),
        os_family: activation
            .child("os")
            .and_then(|os| os.text("family").or_else(|| os.text("name")))
            .filter(|value| !value.is_empty()),
        property: activation.child("property").map(|property| {
            (
                property.text("name").unwrap_or_default(),
                property.text("value").filter(|value| !value.is_empty()),
            )
        }),
    });
    let properties = node
        .child("properties")
        .map(|properties| {
            properties
                .children
                .iter()
                .map(|property| (property.name.clone(), property.text.trim().to_string()))
                .collect()
        })
        .unwrap_or_default();
    let dependencies = node
        .child("dependencies")
        .map(|dependencies| {
            dependencies
                .children_named("dependency")
                .filter_map(parse_dependency)
                .collect()
        })
        .unwrap_or_default();
    let managed = node
        .child("dependencyManagement")
        .and_then(|management| management.child("dependencies"))
        .map(|dependencies| {
            dependencies
                .children_named("dependency")
                .filter_map(parse_dependency)
                .collect()
        })
        .unwrap_or_default();
    Some(Profile {
        id,
        activation,
        properties,
        managed,
        dependencies,
    })
}

/// Maven's OS families, folded to the three activation groups.
fn os_family() -> &'static str {
    match std::env::consts::OS {
        "windows" => "windows",
        "macos" => "mac",
        _ => "unix",
    }
}

/// Whether one profile activates, given the explicit `-P` list and `-D`
/// system properties. JDK activation is never applied here: without a JVM we
/// cannot know the running version, so it is reported rather than guessed.
fn profile_active(
    profile: &Profile,
    explicit: &[String],
    system: &BTreeMap<String, String>,
) -> bool {
    if explicit.iter().any(|name| name == &profile.id) {
        return true;
    }
    let Some(activation) = &profile.activation else {
        return false;
    };
    if let Some(family) = &activation.os_family {
        return family.eq_ignore_ascii_case(os_family());
    }
    if let Some((name, wanted)) = &activation.property {
        return system
            .get(name)
            .is_some_and(|value| wanted.as_deref().is_none_or(|wanted| wanted == value));
    }
    false
}

/// The profiles a POM activates. A `activeByDefault` profile is active only
/// when nothing else in the same POM is.
fn active_profiles<'a>(
    model: &'a Model,
    explicit: &[String],
    system: &BTreeMap<String, String>,
) -> Vec<&'a Profile> {
    let active: Vec<&Profile> = model
        .profiles
        .iter()
        .filter(|profile| profile_active(profile, explicit, system))
        .collect();
    if !active.is_empty() {
        return active;
    }
    model
        .profiles
        .iter()
        .filter(|profile| {
            profile
                .activation
                .as_ref()
                .is_some_and(|activation| activation.active_by_default)
        })
        .collect()
}

fn parse_model(body: &str) -> Result<Model, String> {
    let document = parse_xml(body)?;
    let project = document
        .child("project")
        .ok_or_else(|| "POM has no project element".to_string())?;
    let parent = project.child("parent").and_then(|parent| {
        Some((
            parent.text("groupId")?,
            parent.text("artifactId")?,
            parent.text("version")?,
        ))
    });
    let parent_relative_path = project
        .child("parent")
        .and_then(|parent| parent.text("relativePath"))
        .filter(|value| !value.is_empty());
    let modules = project
        .child("modules")
        .map(|modules| {
            modules
                .children_named("module")
                .filter_map(|module| {
                    let value = module.text.trim().to_string();
                    (!value.is_empty()).then_some(value)
                })
                .collect()
        })
        .unwrap_or_default();
    let properties = project
        .child("properties")
        .map(|properties| {
            properties
                .children
                .iter()
                .map(|property| (property.name.clone(), property.text.trim().to_string()))
                .collect()
        })
        .unwrap_or_default();
    let dependencies = project
        .child("dependencies")
        .map(|dependencies| {
            dependencies
                .children_named("dependency")
                .filter_map(parse_dependency)
                .collect()
        })
        .unwrap_or_default();
    let managed = project
        .child("dependencyManagement")
        .and_then(|management| management.child("dependencies"))
        .map(|dependencies| {
            dependencies
                .children_named("dependency")
                .filter_map(parse_dependency)
                .collect()
        })
        .unwrap_or_default();
    let profiles = project
        .child("profiles")
        .map(|profiles| {
            profiles
                .children_named("profile")
                .filter_map(parse_profile)
                .collect()
        })
        .unwrap_or_default();
    Ok(Model {
        group: project.text("groupId"),
        artifact: project.text("artifactId").unwrap_or_default(),
        version: project.text("version"),
        parent,
        parent_relative_path,
        modules,
        properties,
        managed,
        dependencies,
        profiles,
    })
}

/// Replace `${...}` from the effective properties and the project fields. A
/// value that still contains `${` afterward is unresolved, not guessed.
fn interpolate(value: &str, model: &Model) -> Result<String, String> {
    let mut current = value.to_string();
    let mut budget = MAX_REPLACEMENTS;
    for _ in 0..10 {
        if !current.contains("${") {
            break;
        }
        let mut next = current.clone();
        let mut replaced = false;
        for (key, value) in model.properties.iter() {
            let placeholder = format!("${{{key}}}");
            if replace_limited(&mut next, &placeholder, value, &mut budget)? {
                replaced = true;
            }
        }
        if let Some(group) = &model.group {
            if replace_limited(&mut next, "${project.groupId}", group, &mut budget)? {
                replaced = true;
            }
            if replace_limited(&mut next, "${pom.groupId}", group, &mut budget)? {
                replaced = true;
            }
        }
        if replace_limited(
            &mut next,
            "${project.artifactId}",
            &model.artifact,
            &mut budget,
        )? {
            replaced = true;
        }
        if replace_limited(&mut next, "${pom.artifactId}", &model.artifact, &mut budget)? {
            replaced = true;
        }
        if let Some(version) = &model.version {
            if replace_limited(&mut next, "${project.version}", version, &mut budget)? {
                replaced = true;
            }
            if replace_limited(&mut next, "${pom.version}", version, &mut budget)? {
                replaced = true;
            }
        }
        if let Some((parent_group, parent_artifact, parent_version)) = &model.parent {
            if replace_limited(
                &mut next,
                "${project.parent.groupId}",
                parent_group,
                &mut budget,
            )? {
                replaced = true;
            }
            if replace_limited(
                &mut next,
                "${project.parent.artifactId}",
                parent_artifact,
                &mut budget,
            )? {
                replaced = true;
            }
            if replace_limited(
                &mut next,
                "${project.parent.version}",
                parent_version,
                &mut budget,
            )? {
                replaced = true;
            }
        }
        if !replaced && next == current {
            break;
        }
        current = next;
    }
    Ok(current)
}

/// Replace one placeholder, charging every occurrence against the budget and
/// checking the result after each replacement.
fn replace_limited(
    target: &mut String,
    needle: &str,
    replacement: &str,
    budget: &mut usize,
) -> Result<bool, String> {
    let hits = target.matches(needle).count();
    if hits == 0 {
        return Ok(false);
    }
    if hits > *budget {
        return Err("property expansion too large".to_string());
    }
    *budget -= hits;
    *target = target.replace(needle, replacement);
    if target.len() > MAX_INTERPOLATED_BYTES {
        return Err("property expansion too large".to_string());
    }
    Ok(true)
}

struct PomClient<'a> {
    http: &'a HttpClient,
    base: String,
    cache: HashMap<(String, String, String), Model>,
    explicit_profiles: Vec<String>,
    system_properties: BTreeMap<String, String>,
    jdk_notes: Vec<String>,
}

impl<'a> PomClient<'a> {
    fn new(http: &'a HttpClient) -> Self {
        let gate = std::env::var("DEPVET_ALLOW_INSECURE_BASES").is_ok_and(|value| value == "1");
        let base = match std::env::var("DEPVET_MAVEN_REPO_BASE") {
            Ok(value) if gate && !value.is_empty() => value,
            _ => DEFAULT_REPO.to_string(),
        };
        Self {
            http,
            base,
            cache: HashMap::new(),
            explicit_profiles: Vec::new(),
            system_properties: BTreeMap::new(),
            jdk_notes: Vec::new(),
        }
    }

    fn with_profiles(
        mut self,
        explicit_profiles: Vec<String>,
        system_properties: BTreeMap<String, String>,
    ) -> Self {
        self.explicit_profiles = explicit_profiles;
        self.system_properties = system_properties;
        self
    }

    fn url(&self, group: &str, artifact: &str, version: &str) -> Result<String, String> {
        let safe = |value: &str| {
            !value.is_empty()
                && value.chars().all(|character| {
                    character.is_ascii_alphanumeric() || matches!(character, '.' | '-' | '_')
                })
        };
        if !safe(group) || !safe(artifact) || !safe(version) {
            return Err(format!(
                "unsafe Maven coordinate {group}:{artifact}:{version}"
            ));
        }
        Ok(format!(
            "{}/{}/{}/{}/{}-{}.pom",
            self.base.trim_end_matches('/'),
            group.replace('.', "/"),
            artifact,
            version,
            artifact,
            version
        ))
    }

    fn raw(&mut self, group: &str, artifact: &str, version: &str) -> Result<Model, String> {
        let key = (group.to_string(), artifact.to_string(), version.to_string());
        if let Some(model) = self.cache.get(&key) {
            return Ok(model.clone());
        }
        let url = self.url(group, artifact, version)?;
        let body = self
            .http
            .get(&url)
            .map_err(|error| format!("could not fetch {group}:{artifact}:{version}: {error}"))?;
        if body.len() as u64 > MAX_POM_BYTES {
            return Err(format!(
                "POM {group}:{artifact}:{version} is larger than 4 MiB"
            ));
        }
        let model = parse_model(&body)?;
        self.cache.insert(key, model.clone());
        Ok(model)
    }

    fn effective(
        &mut self,
        group: &str,
        artifact: &str,
        version: &str,
        depth: usize,
        visiting: &mut HashSet<(String, String, String)>,
    ) -> Result<Model, String> {
        if depth > MAX_PARENT_DEPTH {
            return Err(format!("parent chain deeper than {MAX_PARENT_DEPTH}"));
        }
        let key = (group.to_string(), artifact.to_string(), version.to_string());
        if !visiting.insert(key.clone()) {
            return Err(format!("parent cycle at {group}:{artifact}:{version}"));
        }
        let model = self.raw(group, artifact, version)?;
        let result = self.finish_model(model, depth, visiting);
        if result.is_ok() {
            visiting.remove(&key);
        }
        result
    }

    fn finish_model(
        &mut self,
        mut model: Model,
        depth: usize,
        visiting: &mut HashSet<(String, String, String)>,
    ) -> Result<Model, String> {
        if let Some((group, artifact, version)) = model.parent.clone() {
            let resolved = interpolate(&version, &model)?;
            if resolved.contains("${") {
                return Err(format!(
                    "parent version of {}:{} uses an unresolved property: {resolved}",
                    model.group.as_deref().unwrap_or("?"),
                    model.artifact
                ));
            }
            let parent = self.effective(&group, &artifact, &resolved, depth + 1, visiting)?;
            model = inherit_parent(model, parent, group, artifact, resolved);
        }
        self.apply_profiles(&mut model);
        self.expand_imports(&mut model, depth, visiting)?;
        Ok(model)
    }

    /// `finish_model` for a project that is part of a reactor: the parent is
    /// read from its local `relativePath` when that file exists, falling back
    /// to Maven Central exactly as Maven does.
    fn effective_local(
        &mut self,
        mut model: Model,
        dir: &Path,
        depth: usize,
        visiting: &mut HashSet<(String, String, String)>,
    ) -> Result<Model, String> {
        if depth > MAX_PARENT_DEPTH {
            return Err(format!("parent chain deeper than {MAX_PARENT_DEPTH}"));
        }
        if let Some((group, artifact, version)) = model.parent.clone() {
            let resolved = interpolate(&version, &model)?;
            if resolved.contains("${") {
                return Err(format!(
                    "parent version of {}:{} uses an unresolved property: {resolved}",
                    model.group.as_deref().unwrap_or("?"),
                    model.artifact
                ));
            }
            let relative = model
                .parent_relative_path
                .clone()
                .unwrap_or_else(|| "../pom.xml".to_string());
            let candidate = dir.join(&relative);
            if candidate.is_file() {
                let body = read_local_pom(&candidate)?;
                let parent_model = parse_model(&body)
                    .map_err(|error| format!("{}: {error}", candidate.display()))?;
                let parent_dir = candidate.parent().unwrap_or(dir);
                let parent = self.effective_local(parent_model, parent_dir, depth + 1, visiting)?;
                model = inherit_parent(model, parent, group, artifact, resolved);
            } else {
                let parent = self.effective(&group, &artifact, &resolved, depth + 1, visiting)?;
                model = inherit_parent(model, parent, group, artifact, resolved);
            }
        }
        self.apply_profiles(&mut model);
        self.expand_imports(&mut model, depth, visiting)?;
        Ok(model)
    }

    /// Active profiles override the merged model: properties win, managed and
    /// dependencies append in profile order. JDK activation is noted, not
    /// applied (no JVM to ask).
    fn apply_profiles(&mut self, model: &mut Model) {
        let active: Vec<Profile> =
            active_profiles(model, &self.explicit_profiles, &self.system_properties)
                .into_iter()
                .cloned()
                .collect();
        for profile in &model.profiles {
            if profile
                .activation
                .as_ref()
                .is_some_and(|activation| activation.jdk.is_some())
                && !self
                    .explicit_profiles
                    .iter()
                    .any(|name| name == &profile.id)
            {
                self.jdk_notes.push(format!(
                    "profile {}: JDK activation not checked",
                    profile.id
                ));
            }
        }
        for profile in active {
            model.properties.extend(profile.properties);
            model.managed.extend(profile.managed);
            model.dependencies.extend(profile.dependencies);
        }
    }

    fn expand_imports(
        &mut self,
        model: &mut Model,
        depth: usize,
        visiting: &mut HashSet<(String, String, String)>,
    ) -> Result<(), String> {
        if depth > MAX_BOM_DEPTH {
            self.jdk_notes.push(format!(
                "imported BOM chain deeper than {MAX_BOM_DEPTH}; later imports were not read"
            ));
            return Ok(());
        }
        let imports: Vec<Dependency> = model
            .managed
            .iter()
            .filter(|dependency| {
                dependency.scope.as_deref() == Some("import") && dependency.kind == "pom"
            })
            .cloned()
            .collect();
        for import in imports {
            let version = import
                .version
                .as_deref()
                .map(|version| interpolate(version, model))
                .transpose()?;
            let Some(version) = version.filter(|version| !version.contains("${")) else {
                continue;
            };
            match self.effective(
                &import.group,
                &import.artifact,
                &version,
                depth + 1,
                visiting,
            ) {
                Ok(bom) => model.managed.extend(bom.managed),
                Err(error) => self.jdk_notes.push(format!(
                    "imported BOM {}:{}:{} was not read: {error}",
                    import.group, import.artifact, version
                )),
            }
        }
        Ok(())
    }
}

/// Fold a parent's effective model into its child, then apply profiles.
fn inherit_parent(
    mut model: Model,
    parent: Model,
    parent_group: String,
    parent_artifact: String,
    parent_version: String,
) -> Model {
    let mut properties = parent.properties;
    properties.extend(model.properties);
    // The child overrides the parent for the same coordinate, so its entries
    // come first; `managed_version` takes the first match.
    let mut managed = model.managed;
    managed.extend(parent.managed);
    let mut dependencies = model.dependencies;
    dependencies.extend(parent.dependencies);
    // A child re-declaring an inherited coordinate overrides it; keeping both
    // would report a phantom conflict.
    let mut seen = std::collections::HashSet::new();
    dependencies.retain(|dependency| {
        seen.insert((
            dependency.group.clone(),
            dependency.artifact.clone(),
            dependency.kind.clone(),
            dependency.classifier.clone(),
        ))
    });
    model.properties = properties;
    model.managed = managed;
    model.dependencies = dependencies;
    if model.group.is_none() {
        model.group = parent.group;
    }
    if model.version.is_none() {
        model.version = parent.version;
    }
    model.parent = Some((parent_group, parent_artifact, parent_version));
    model
}

/// Read a local POM with the same 4 MiB cap as a fetched one.
fn read_local_pom(path: &Path) -> Result<String, String> {
    let metadata = std::fs::metadata(path)
        .map_err(|error| format!("could not read {}: {error}", path.display()))?;
    if metadata.len() > MAX_POM_BYTES {
        return Err(format!("POM larger than 4 MiB: {}", path.display()));
    }
    let file = std::fs::File::open(path)
        .map_err(|error| format!("could not read {}: {error}", path.display()))?;
    let mut body = String::new();
    use std::io::Read as _;
    file.take(MAX_POM_BYTES + 1)
        .read_to_string(&mut body)
        .map_err(|error| format!("could not read {}: {error}", path.display()))?;
    if body.len() as u64 > MAX_POM_BYTES {
        return Err(format!("POM larger than 4 MiB: {}", path.display()));
    }
    Ok(body)
}

fn managed_version<'a>(model: &'a Model, dependency: &Dependency) -> Option<&'a str> {
    managed_version_in(&model.managed, dependency)
}

fn managed_version_in<'a>(
    managed_entries: &'a [Dependency],
    dependency: &Dependency,
) -> Option<&'a str> {
    managed_entries
        .iter()
        .find(|managed| {
            managed.group == dependency.group
                && managed.artifact == dependency.artifact
                && managed.kind == dependency.kind
                && managed.classifier == dependency.classifier
        })
        .or_else(|| {
            managed_entries.iter().find(|managed| {
                managed.group == dependency.group && managed.artifact == dependency.artifact
            })
        })
        .and_then(|managed| managed.version.as_deref())
}

fn excluded(exclusions: &[(String, String)], group: &str, artifact: &str) -> bool {
    exclusions
        .iter()
        .any(|(excluded_group, excluded_artifact)| {
            (excluded_group == "*" || excluded_group == group)
                && (excluded_artifact == "*" || excluded_artifact == artifact)
        })
}

fn followed(scope: Option<&str>) -> bool {
    matches!(scope, None | Some("compile") | Some("runtime"))
}

/// Resolve one coordinate. `input` is `group:artifact@version`; a missing
/// version is refused because Maven ranges and metadata resolution are out of
/// scope.
pub fn plan(http: &HttpClient, input: &str) -> Result<PlanReport, String> {
    plan_with(http, input, &[], &BTreeMap::new())
}

/// `plan` with the `-P` profiles and `-D` system properties a build would
/// pass, which decide which profiles activate.
pub fn plan_with(
    http: &HttpClient,
    input: &str,
    profiles: &[String],
    system_properties: &BTreeMap<String, String>,
) -> Result<PlanReport, String> {
    let (coordinates, version) = input
        .rsplit_once('@')
        .map(|(coordinates, version)| (coordinates, Some(version)))
        .unwrap_or((input, None));
    let version = version
        .filter(|version| !version.is_empty())
        .ok_or_else(|| "pass an exact Maven version: group:artifact@version".to_string())?;
    let (group, artifact) = coordinates
        .split_once(':')
        .ok_or_else(|| "Maven coordinates are group:artifact".to_string())?;
    let requested = format!("{group}:{artifact}@{version}");
    let mut client =
        PomClient::new(http).with_profiles(profiles.to_vec(), system_properties.clone());
    let root_model = client
        .effective(group, artifact, version, 0, &mut HashSet::new())
        .map_err(|error| format!("could not resolve {requested}: {error}"))?;
    let root_id = format!("{group}:{artifact}@{version}");
    let notes = std::mem::take(&mut client.jdk_notes);
    let roots = vec![(
        root_id.clone(),
        format!("{group}:{artifact}"),
        version.to_string(),
        root_model,
    )];
    Ok(build_report(
        &mut client,
        roots,
        requested,
        &HashMap::new(),
        notes,
    ))
}

#[allow(clippy::too_many_arguments)]
fn build_report(
    client: &mut PomClient,
    roots: Vec<(String, String, String, Model)>, // id, name, version, effective model
    requested: String,
    reactor: &HashMap<(String, String), (String, Model)>,
    notes: Vec<String>,
) -> PlanReport {
    let root = roots
        .first()
        .map(|(id, _, _, _)| id.clone())
        .unwrap_or_default();
    let mut report = PlanReport {
        ecosystem: Ecosystem::Maven,
        requested,
        root,
        nodes: roots
            .iter()
            .map(|(id, name, version, _)| PlannedNode {
                id: id.clone(),
                name: name.clone(),
                version: version.clone(),
                direct: true,
                optional: false,
                peer: false,
                aliases: Vec::new(),
            })
            .collect(),
        edges: Vec::new(),
        conflicts: Vec::new(),
        unresolved: Vec::new(),
        truncated: false,
        notes,
    };

    // Nearest definition wins: reactor members are chosen up front, so an
    // internal dependency never resolves to Maven Central.
    let mut chosen: HashMap<(String, String), String> = HashMap::new();
    for (_, name, version, _) in &roots {
        if let Some((group, artifact)) = name.split_once(':') {
            chosen.insert((group.to_string(), artifact.to_string()), version.clone());
        }
    }
    struct Queued {
        from: String,
        parent: Model,
        depth: usize,
        exclusions: Vec<(String, String)>,
        /// The root project's dependencyManagement, which Maven applies to
        /// transitive dependencies as well.
        root_managed: Vec<Dependency>,
        /// The root model, so a root-managed `${property}` interpolates
        /// against the POM that declared it, not the transitive one.
        root_model: Model,
    }
    let mut queue = VecDeque::new();
    for (id, _, _, model) in &roots {
        queue.push_back(Queued {
            from: id.clone(),
            parent: model.clone(),
            depth: 0,
            exclusions: Vec::new(),
            root_managed: model.managed.clone(),
            root_model: model.clone(),
        });
    }

    while let Some(item) = queue.pop_front() {
        for dependency in item.parent.dependencies.iter() {
            if dependency.optional
                || !followed(dependency.scope.as_deref())
                || dependency.kind == "pom"
            {
                continue;
            }
            if excluded(&item.exclusions, &dependency.group, &dependency.artifact) {
                continue;
            }
            let root_version = if item.depth > 0 {
                managed_version_in(&item.root_managed, dependency)
            } else {
                None
            };
            let raw_version = match root_version {
                // Root dependencyManagement wins over a transitive POM's own
                // declared version.
                Some(version) => Some(version.to_string()),
                None if item.depth > 0 => dependency
                    .version
                    .clone()
                    .or_else(|| managed_version(&item.parent, dependency).map(str::to_string)),
                None => dependency
                    .version
                    .as_deref()
                    .map(str::to_string)
                    .or_else(|| managed_version(&item.parent, dependency).map(str::to_string)),
            };
            let name = format!("{}:{}", dependency.group, dependency.artifact);
            let Some(raw_version) = raw_version else {
                report.unresolved.push(Unresolved {
                    from: item.from.clone(),
                    name,
                    range: "no version".to_string(),
                    required: true,
                    reason: "neither the dependency nor dependencyManagement declares a version"
                        .to_string(),
                });
                continue;
            };
            let source = if root_version.is_some() {
                &item.root_model
            } else {
                &item.parent
            };
            let declared = match interpolate(&raw_version, source) {
                Ok(declared) if !declared.is_empty() => declared,
                Ok(_) => {
                    report.unresolved.push(Unresolved {
                        from: item.from.clone(),
                        name,
                        range: raw_version,
                        required: true,
                        reason: "the declared version is empty".to_string(),
                    });
                    continue;
                }
                Err(reason) => {
                    report.unresolved.push(Unresolved {
                        from: item.from.clone(),
                        name,
                        range: raw_version,
                        required: true,
                        reason,
                    });
                    continue;
                }
            };
            if declared.contains("${") {
                report.unresolved.push(Unresolved {
                    from: item.from.clone(),
                    name,
                    range: declared.clone(),
                    required: true,
                    reason: "version uses a property that is not defined in the effective POM"
                        .to_string(),
                });
                continue;
            }
            if declared.starts_with('[')
                || declared.starts_with('(')
                || declared.contains(',')
                || declared == "LATEST"
                || declared == "RELEASE"
            {
                report.unresolved.push(Unresolved {
                    from: item.from.clone(),
                    name,
                    range: declared.clone(),
                    required: true,
                    reason: "Maven version ranges and metadata resolution are not approximated"
                        .to_string(),
                });
                continue;
            }
            if item.depth + 1 > MAX_DEPTH {
                report.truncated = true;
                continue;
            }

            // A reactor member resolves to its own module, never Central, and
            // its version is the reactor's, whatever the declared range said.
            let (model, child_id, final_version) = if let Some((version, model)) =
                reactor.get(&(dependency.group.clone(), dependency.artifact.clone()))
            {
                (
                    model.clone(),
                    format!("{}:{}@{version}", dependency.group, dependency.artifact),
                    version.clone(),
                )
            } else {
                // Tree depth is not parent/BOM depth. Starting the parent
                // chain at the dependency's tree depth made a shallow import
                // look like a deep one and silently refused it near the limit.
                let model = match client.effective(
                    &dependency.group,
                    &dependency.artifact,
                    &declared,
                    0,
                    &mut HashSet::new(),
                ) {
                    Ok(model) => model,
                    Err(error) => {
                        report.unresolved.push(Unresolved {
                            from: item.from.clone(),
                            name: name.clone(),
                            range: declared.clone(),
                            required: true,
                            reason: error,
                        });
                        continue;
                    }
                };
                (
                    model,
                    format!("{}:{}@{declared}", dependency.group, dependency.artifact),
                    declared.clone(),
                )
            };

            let is_reactor =
                reactor.contains_key(&(dependency.group.clone(), dependency.artifact.clone()));
            if !is_reactor
                && let Some(existing) =
                    chosen.get(&(dependency.group.clone(), dependency.artifact.clone()))
            {
                if existing != &final_version {
                    let entry = report
                        .conflicts
                        .iter_mut()
                        .find(|conflict| conflict.name == name);
                    match entry {
                        Some(conflict) => {
                            if !conflict.versions.contains(&final_version) {
                                conflict.versions.push(final_version);
                            }
                        }
                        None => report.conflicts.push(Conflict {
                            name,
                            versions: vec![existing.clone(), final_version],
                        }),
                    }
                }
                continue;
            }

            if report.nodes.len() >= MAX_NODES {
                report.truncated = true;
                break;
            }
            let already_a_node = report.nodes.iter().any(|node| node.id == child_id);
            if !already_a_node {
                report.nodes.push(PlannedNode {
                    id: child_id.clone(),
                    name: name.clone(),
                    version: final_version.clone(),
                    direct: item.depth == 0,
                    optional: false,
                    peer: false,
                    aliases: Vec::new(),
                });
            }
            report.edges.push(PlannedEdge {
                from: item.from.clone(),
                to: child_id.clone(),
                range: dependency
                    .version
                    .clone()
                    .unwrap_or_else(|| final_version.clone()),
                kind: PlanEdgeKind::Normal,
                alias: None,
            });
            if !is_reactor {
                chosen.insert(
                    (dependency.group.clone(), dependency.artifact.clone()),
                    final_version.clone(),
                );
                let mut exclusions = item.exclusions.clone();
                exclusions.extend(dependency.exclusions.iter().cloned());
                queue.push_back(Queued {
                    from: child_id,
                    parent: model,
                    depth: item.depth + 1,
                    exclusions,
                    root_managed: item.root_managed.clone(),
                    root_model: item.root_model.clone(),
                });
            }
        }
    }

    report
}

/// Resolve the dependencies declared by a local `pom.xml`. The project itself
/// is not fetched: only its parent, BOMs, and dependencies are. A parent that
/// exists only next to the project (a multi-module reactor) is reported as
/// unresolved rather than approximated.
pub fn plan_pom(http: &HttpClient, path: &Path) -> Result<PlanReport, String> {
    plan_pom_with(http, path, &[], &BTreeMap::new())
}

/// `plan_pom` with the `-P` profiles and `-D` system properties.
pub fn plan_pom_with(
    http: &HttpClient,
    path: &Path,
    profiles: &[String],
    system_properties: &BTreeMap<String, String>,
) -> Result<PlanReport, String> {
    let metadata = std::fs::metadata(path)
        .map_err(|error| format!("could not read {}: {error}", path.display()))?;
    if metadata.len() > MAX_POM_BYTES {
        return Err(format!("POM larger than 4 MiB: {}", path.display()));
    }
    let file = std::fs::File::open(path)
        .map_err(|error| format!("could not read {}: {error}", path.display()))?;
    let mut body = String::new();
    use std::io::Read as _;
    file.take(MAX_POM_BYTES + 1)
        .read_to_string(&mut body)
        .map_err(|error| format!("could not read {}: {error}", path.display()))?;
    if body.len() as u64 > MAX_POM_BYTES {
        return Err(format!("POM larger than 4 MiB: {}", path.display()));
    }
    let raw = parse_model(&body).map_err(|error| format!("{}: {error}", path.display()))?;
    let root_dir = path.parent().unwrap_or(Path::new("."));
    let mut client =
        PomClient::new(http).with_profiles(profiles.to_vec(), system_properties.clone());
    let root_model = client.effective_local(raw, root_dir, 0, &mut HashSet::new())?;

    // The reactor: the aggregator and every `<module>` that exists on disk,
    // so an internal dependency resolves to the module, not Maven Central.
    let name_of = |model: &Model| -> String {
        match &model.group {
            Some(group) if !model.artifact.is_empty() => format!("{group}:{}", model.artifact),
            _ if !model.artifact.is_empty() => model.artifact.clone(),
            _ => "project".to_string(),
        }
    };
    let root_name = name_of(&root_model);
    let root_version = root_model
        .version
        .clone()
        .unwrap_or_else(|| "local".to_string());
    let root_id = format!("{root_name}@{root_version}");
    let mut roots = vec![(
        root_id.clone(),
        root_name.clone(),
        root_version.clone(),
        root_model.clone(),
    )];
    let mut reactor: HashMap<(String, String), (String, Model)> = HashMap::new();
    if let Some((group, artifact)) = root_name.split_once(':') {
        reactor.insert(
            (group.to_string(), artifact.to_string()),
            (root_version.clone(), root_model.clone()),
        );
    }

    let mut module_ids: Vec<String> = Vec::new();
    for module in root_model.modules.clone() {
        let module_pom = root_dir.join(&module).join("pom.xml");
        if !module_pom.is_file() {
            continue;
        }
        let module_body = read_local_pom(&module_pom)?;
        let module_raw = parse_model(&module_body)
            .map_err(|error| format!("{}: {error}", module_pom.display()))?;
        let module_model = client.effective_local(
            module_raw,
            module_pom.parent().unwrap_or(root_dir),
            0,
            &mut HashSet::new(),
        )?;
        let module_name = name_of(&module_model);
        let module_version = module_model
            .version
            .clone()
            .unwrap_or_else(|| "local".to_string());
        let module_id = format!("{module_name}@{module_version}");
        module_ids.push(module_id.clone());
        roots.push((
            module_id,
            module_name.clone(),
            module_version.clone(),
            module_model.clone(),
        ));
        if let Some((group, artifact)) = module_name.split_once(':') {
            reactor.insert(
                (group.to_string(), artifact.to_string()),
                (module_version, module_model),
            );
        }
    }

    let notes = std::mem::take(&mut client.jdk_notes);
    let mut report = build_report(
        &mut client,
        roots,
        path.display().to_string(),
        &reactor,
        notes,
    );
    // The aggregator owns each module: an aggregation edge, unless the module
    // is already reached by a dependency edge from elsewhere in the reactor.
    for module_id in module_ids {
        if report.edges.iter().any(|edge| edge.to == module_id) {
            continue;
        }
        report.edges.push(PlannedEdge {
            from: root_id.clone(),
            to: module_id,
            range: root_version.clone(),
            kind: PlanEdgeKind::Normal,
            alias: None,
        });
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_deeply_nested_pom_is_rejected_before_drop_recurses() {
        let deep = format!("{}{}", "<a>".repeat(300), "</a>".repeat(300));
        let error = parse_xml(&deep).unwrap_err();
        assert!(error.contains("nested too deeply"), "{error}");
    }

    const POM: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <parent>
    <groupId>com.example</groupId>
    <artifactId>parent</artifactId>
    <version>1.0.0</version>
  </parent>
  <groupId>com.example</groupId>
  <artifactId>app</artifactId>
  <version>1.0.0</version>
  <properties>
    <lib.version>2.3.4</lib.version>
  </properties>
  <dependencyManagement>
    <dependencies>
      <dependency>
        <groupId>com.example</groupId>
        <artifactId>lib</artifactId>
        <version>${lib.version}</version>
      </dependency>
    </dependencies>
  </dependencyManagement>
  <dependencies>
    <dependency>
      <groupId>com.example</groupId>
      <artifactId>lib</artifactId>
      <exclusions>
        <exclusion><groupId>com.example</groupId><artifactId>leaf</artifactId></exclusion>
      </exclusions>
    </dependency>
    <dependency>
      <groupId>org.example</groupId>
      <artifactId>test-lib</artifactId>
      <version>1.0</version>
      <scope>test</scope>
    </dependency>
    <dependency>
      <groupId>org.example</groupId>
      <artifactId>maybe</artifactId>
      <version>1.0</version>
      <optional>true</optional>
    </dependency>
  </dependencies>
</project>
"#;

    #[test]
    fn parses_the_effective_inputs_of_a_pom() {
        let model = parse_model(POM).unwrap();
        assert_eq!(model.group.as_deref(), Some("com.example"));
        assert_eq!(model.artifact, "app");
        assert_eq!(model.version.as_deref(), Some("1.0.0"));
        assert_eq!(
            model.parent.as_ref().map(|parent| parent.2.as_str()),
            Some("1.0.0")
        );
        assert_eq!(model.properties.get("lib.version").unwrap(), "2.3.4");
        assert_eq!(model.managed.len(), 1);
        assert_eq!(model.dependencies.len(), 3);
        assert_eq!(model.dependencies[0].exclusions.len(), 1);
        assert!(model.dependencies[1].scope.as_deref() == Some("test"));
        assert!(model.dependencies[2].optional);
    }

    #[test]
    fn interpolation_uses_properties_and_project_fields() {
        let model = parse_model(POM).unwrap();
        assert_eq!(interpolate("${lib.version}", &model).unwrap(), "2.3.4");
        assert_eq!(interpolate("${project.version}", &model).unwrap(), "1.0.0");
        assert_eq!(
            interpolate("${project.groupId}:${project.artifactId}", &model).unwrap(),
            "com.example:app"
        );
        assert_eq!(interpolate("${unknown}", &model).unwrap(), "${unknown}");
    }

    #[test]
    fn chained_properties_resolve_in_order() {
        let mut properties = BTreeMap::new();
        properties.insert("a".to_string(), "${b}".to_string());
        properties.insert("b".to_string(), "${c}".to_string());
        properties.insert("c".to_string(), "1.2.3".to_string());
        let model = Model {
            properties,
            ..Model::default()
        };
        assert_eq!(interpolate("${a}", &model).unwrap(), "1.2.3");
    }

    #[test]
    fn doubling_properties_are_stopped_quickly() {
        use std::time::{Duration, Instant};

        let mut properties = BTreeMap::new();
        properties.insert("v0".to_string(), "x".repeat(1024));
        for level in 1..=10 {
            properties.insert(
                format!("v{level}"),
                format!("${{v{}}}${{v{}}}", level - 1, level - 1),
            );
        }
        let model = Model {
            properties,
            ..Model::default()
        };
        let start = Instant::now();
        let error = interpolate("${v10}", &model).unwrap_err();
        assert!(error.contains("too large"), "{error}");
        assert!(
            start.elapsed() < Duration::from_secs(1),
            "expansion took {:?}",
            start.elapsed()
        );
    }

    #[test]
    fn an_oversized_local_pom_is_refused_before_parsing() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("pom.xml");
        std::fs::write(&path, vec![b' '; (MAX_POM_BYTES + 1) as usize]).unwrap();
        let client = crate::http::HttpClient::for_test(None);
        let error = plan_pom(&client, &path).unwrap_err();
        assert!(error.contains("4 MiB"), "{error}");
    }

    #[test]
    fn exclusions_accept_the_maven_wildcard() {
        let exclusions = vec![("*".to_string(), "leaf".to_string())];
        assert!(excluded(&exclusions, "com.example", "leaf"));
        assert!(!excluded(&exclusions, "com.example", "other"));
    }

    const PROFILE_POM: &str = r#"<project>
  <groupId>com.example</groupId>
  <artifactId>app</artifactId>
  <version>1.0.0</version>
  <profiles>
    <profile>
      <id>win</id>
      <activation><os><family>windows</family></os></activation>
      <dependencies>
        <dependency><groupId>org.example</groupId><artifactId>win-lib</artifactId><version>1.0</version></dependency>
      </dependencies>
    </profile>
    <profile>
      <id>fast</id>
      <activation><activeByDefault>true</activeByDefault></activation>
      <dependencies>
        <dependency><groupId>org.example</groupId><artifactId>fast-lib</artifactId><version>1.0</version></dependency>
      </dependencies>
    </profile>
    <profile>
      <id>opt</id>
      <dependencies>
        <dependency><groupId>org.example</groupId><artifactId>opt-lib</artifactId><version>1.0</version></dependency>
      </dependencies>
    </profile>
    <profile>
      <id>jdk8</id>
      <activation><jdk>[1.8,)</jdk></activation>
      <dependencies>
        <dependency><groupId>org.example</groupId><artifactId>jdk-lib</artifactId><version>1.0</version></dependency>
      </dependencies>
    </profile>
  </profiles>
</project>"#;

    fn profile_ids<'a>(profiles: impl IntoIterator<Item = &'a Profile>) -> Vec<&'a str> {
        profiles
            .into_iter()
            .map(|profile| profile.id.as_str())
            .collect()
    }

    fn finished(
        body: &str,
        explicit: &[String],
        system: &BTreeMap<String, String>,
    ) -> (Model, Vec<String>) {
        let raw = parse_model(body).unwrap();
        let http = crate::http::HttpClient::for_test(None);
        let mut client = PomClient::new(&http).with_profiles(explicit.to_vec(), system.clone());
        let model = client
            .finish_model(raw, 0, &mut HashSet::new())
            .expect("finish_model");
        (model, client.jdk_notes)
    }

    fn dependency_artifacts(model: &Model) -> Vec<&str> {
        model
            .dependencies
            .iter()
            .map(|dependency| dependency.artifact.as_str())
            .collect()
    }

    #[test]
    fn profiles_are_parsed_with_their_activation() {
        let model = parse_model(PROFILE_POM).unwrap();
        assert_eq!(
            profile_ids(&model.profiles),
            vec!["win", "fast", "opt", "jdk8"]
        );
        let win = &model.profiles[0];
        assert_eq!(
            win.activation.as_ref().unwrap().os_family.as_deref(),
            Some("windows")
        );
        assert!(
            model.profiles[1]
                .activation
                .as_ref()
                .unwrap()
                .active_by_default
        );
        assert!(model.profiles[3].activation.as_ref().unwrap().jdk.is_some());
    }

    #[test]
    fn an_os_activated_profile_matches_only_its_family() {
        let model = parse_model(PROFILE_POM).unwrap();
        let active = active_profiles(&model, &[], &BTreeMap::new());
        // `win` activates on windows only; `fast` (activeByDefault) is the
        // fallback everywhere else; `opt` has no activation and never applies.
        let ids = profile_ids(active);
        let on_windows = os_family() == "windows";
        assert_eq!(ids.contains(&"win"), on_windows, "{ids:?}");
        assert_eq!(ids.contains(&"fast"), !on_windows, "{ids:?}");
        assert!(!ids.contains(&"opt"), "{ids:?}");
    }

    #[test]
    fn an_explicit_profile_wins_over_active_by_default() {
        let model = parse_model(PROFILE_POM).unwrap();
        let explicit = vec!["win".to_string()];
        let active = active_profiles(&model, &explicit, &BTreeMap::new());
        let ids = profile_ids(active);
        assert!(ids.contains(&"win"), "{ids:?}");
        // activeByDefault is suppressed once anything else is active.
        assert!(!ids.contains(&"fast"), "{ids:?}");
    }

    #[test]
    fn a_property_activated_profile_needs_the_system_property() {
        let body = r#"<project>
  <groupId>g</groupId><artifactId>a</artifactId><version>1</version>
  <profiles>
    <profile>
      <id>p</id>
      <activation><property><name>skip.tests</name><value>true</value></property></activation>
      <dependencies>
        <dependency><groupId>org.example</groupId><artifactId>p-lib</artifactId><version>1</version></dependency>
      </dependencies>
    </profile>
  </profiles>
</project>"#;
        let without = finished(body, &[], &BTreeMap::new()).0;
        assert!(!dependency_artifacts(&without).contains(&"p-lib"));
        let mut system = BTreeMap::new();
        system.insert("skip.tests".to_string(), "true".to_string());
        let with = finished(body, &[], &system).0;
        assert!(dependency_artifacts(&with).contains(&"p-lib"));
    }

    #[test]
    fn finish_model_applies_active_profile_dependencies() {
        let (model, _) = finished(PROFILE_POM, &[], &BTreeMap::new());
        let artifacts = dependency_artifacts(&model);
        let on_windows = os_family() == "windows";
        assert_eq!(artifacts.contains(&"win-lib"), on_windows, "{artifacts:?}");
        assert_eq!(
            artifacts.contains(&"fast-lib"),
            !on_windows,
            "{artifacts:?}"
        );
        assert!(!artifacts.contains(&"opt-lib"), "{artifacts:?}");
        assert!(!artifacts.contains(&"jdk-lib"), "{artifacts:?}");
    }

    #[test]
    fn a_jdk_activated_profile_is_noted_not_applied() {
        let (model, notes) = finished(PROFILE_POM, &[], &BTreeMap::new());
        assert!(!dependency_artifacts(&model).contains(&"jdk-lib"));
        assert!(
            notes
                .iter()
                .any(|note| note.contains("jdk8") && note.contains("not checked")),
            "{notes:?}"
        );
    }

    #[test]
    fn a_reactor_resolves_modules_and_internal_dependencies_locally() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        std::fs::write(
            root.join("pom.xml"),
            r#"<project>
  <groupId>com.example</groupId><artifactId>app</artifactId><version>1.0.0</version>
  <modules><module>core</module></modules>
  <dependencies>
    <dependency><groupId>com.example</groupId><artifactId>core</artifactId><version>1.0.0</version></dependency>
  </dependencies>
</project>"#,
        )
        .unwrap();
        std::fs::create_dir(root.join("core")).unwrap();
        std::fs::write(
            root.join("core/pom.xml"),
            r#"<project>
  <parent><groupId>com.example</groupId><artifactId>app</artifactId><version>1.0.0</version></parent>
  <artifactId>core</artifactId>
</project>"#,
        )
        .unwrap();

        let http = crate::http::HttpClient::for_test(None);
        let report = plan_pom(&http, &root.join("pom.xml")).unwrap();
        let names: Vec<&str> = report.nodes.iter().map(|node| node.name.as_str()).collect();
        assert!(names.contains(&"com.example:core"), "{names:?}");
        assert!(report.unresolved.is_empty(), "{:?}", report.unresolved);
        assert!(
            report
                .edges
                .iter()
                .any(|edge| edge.from.ends_with("app@1.0.0") && edge.to.ends_with("core@1.0.0")),
            "{:?}",
            report.edges
        );
    }

    #[test]
    fn a_module_with_no_internal_dependency_gets_an_aggregation_edge() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        std::fs::write(
            root.join("pom.xml"),
            r#"<project>
  <groupId>com.example</groupId><artifactId>app</artifactId><version>1.0.0</version>
  <modules><module>standalone</module></modules>
</project>"#,
        )
        .unwrap();
        std::fs::create_dir(root.join("standalone")).unwrap();
        std::fs::write(
            root.join("standalone/pom.xml"),
            r#"<project>
  <parent><groupId>com.example</groupId><artifactId>app</artifactId><version>1.0.0</version></parent>
  <artifactId>standalone</artifactId>
</project>"#,
        )
        .unwrap();

        let http = crate::http::HttpClient::for_test(None);
        let report = plan_pom(&http, &root.join("pom.xml")).unwrap();
        assert!(
            report
                .nodes
                .iter()
                .any(|node| node.name == "com.example:standalone"),
            "{:?}",
            report.nodes
        );
        assert!(
            report
                .edges
                .iter()
                .any(|edge| edge.from.ends_with("app@1.0.0")
                    && edge.to.ends_with("standalone@1.0.0")),
            "{:?}",
            report.edges
        );
    }
}

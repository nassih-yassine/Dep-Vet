//! npm `package.json` manifests: the declared dependency ranges to resolve and
//! vet before a lockfile exists.
//!
//! This is not a lockfile. Ranges resolve to the newest matching release the
//! registry publishes today, so the result is a pre-install preview; anything
//! that cannot be resolved is reported as not checked rather than guessed.

use std::collections::BTreeMap;
use std::path::Path;

use serde_json::Value;

use crate::plan::PlanEdgeKind;

/// A `package.json` is small by nature; a huge one is a mistake or an attack.
pub const MAX_MANIFEST_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DependencySection {
    Dependencies,
    DevDependencies,
    OptionalDependencies,
    PeerDependencies,
}

impl DependencySection {
    fn field(self) -> &'static str {
        match self {
            Self::Dependencies => "dependencies",
            Self::DevDependencies => "devDependencies",
            Self::OptionalDependencies => "optionalDependencies",
            Self::PeerDependencies => "peerDependencies",
        }
    }

    pub fn edge_kind(self) -> PlanEdgeKind {
        match self {
            Self::OptionalDependencies => PlanEdgeKind::Optional,
            Self::PeerDependencies => PlanEdgeKind::Peer,
            Self::Dependencies | Self::DevDependencies => PlanEdgeKind::Normal,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestDependency {
    pub name: String,
    pub range: String,
    pub section: DependencySection,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Manifest {
    pub dependencies: Vec<ManifestDependency>,
}

#[derive(Debug, thiserror::Error)]
pub enum ManifestError {
    #[error("could not read {path}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("{path} is larger than {limit} bytes; refusing to parse it")]
    TooLarge { path: String, limit: u64 },
    #[error("package.json could not be parsed: {0}")]
    Malformed(String),
}

pub fn read_npm(path: &Path) -> Result<Manifest, ManifestError> {
    let metadata = std::fs::metadata(path).map_err(|source| ManifestError::Io {
        path: path.display().to_string(),
        source,
    })?;
    if !metadata.is_file() {
        return Err(ManifestError::Malformed(format!(
            "{} is not a regular file",
            path.display()
        )));
    }
    if metadata.len() > MAX_MANIFEST_BYTES {
        return Err(ManifestError::TooLarge {
            path: path.display().to_string(),
            limit: MAX_MANIFEST_BYTES,
        });
    }
    let body = std::fs::read_to_string(path).map_err(|source| ManifestError::Io {
        path: path.display().to_string(),
        source,
    })?;
    parse_npm(&body)
}

/// Parse the four dependency maps npm installs or checks from a project
/// manifest. The same name in several maps is one requirement: optional wins
/// over a normal declaration, and dependencies win over dev and peer ones.
pub fn parse_npm(body: &str) -> Result<Manifest, ManifestError> {
    let body = body.strip_prefix('\u{feff}').unwrap_or(body);
    let root: Value =
        serde_json::from_str(body).map_err(|error| ManifestError::Malformed(error.to_string()))?;
    let object = root
        .as_object()
        .ok_or_else(|| ManifestError::Malformed("the root must be a JSON object".to_string()))?;
    let mut dependencies: BTreeMap<String, ManifestDependency> = BTreeMap::new();
    for section in [
        DependencySection::OptionalDependencies,
        DependencySection::Dependencies,
        DependencySection::DevDependencies,
        DependencySection::PeerDependencies,
    ] {
        let Some(value) = object.get(section.field()) else {
            continue;
        };
        let entries = value.as_object().ok_or_else(|| {
            ManifestError::Malformed(format!("{} must be an object", section.field()))
        })?;
        for (name, range) in entries {
            let range = range.as_str().ok_or_else(|| {
                ManifestError::Malformed(format!(
                    "{}['{name}'] must be a version range string",
                    section.field()
                ))
            })?;
            dependencies
                .entry(name.clone())
                .or_insert_with(|| ManifestDependency {
                    name: name.clone(),
                    range: range.trim().to_string(),
                    section,
                });
        }
    }
    Ok(Manifest {
        dependencies: dependencies.into_values().collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_all_dependency_sections_in_deterministic_order() {
        let manifest = parse_npm(
            r#"{
                "name": "app",
                "dependencies": {"left-pad": "^1.3.0"},
                "devDependencies": {"vite": "~5.0.0"},
                "optionalDependencies": {"fsevents": "^2.3.0"},
                "peerDependencies": {"react": ">=18"}
            }"#,
        )
        .unwrap();
        let list: Vec<(&str, &str, DependencySection)> = manifest
            .dependencies
            .iter()
            .map(|entry| (entry.name.as_str(), entry.range.as_str(), entry.section))
            .collect();
        assert_eq!(
            list,
            vec![
                (
                    "fsevents",
                    "^2.3.0",
                    DependencySection::OptionalDependencies
                ),
                ("left-pad", "^1.3.0", DependencySection::Dependencies),
                ("react", ">=18", DependencySection::PeerDependencies),
                ("vite", "~5.0.0", DependencySection::DevDependencies),
            ]
        );
    }

    #[test]
    fn optional_and_dependency_maps_do_not_duplicate_a_name() {
        let manifest = parse_npm(
            r#"{
                "dependencies": {"dual": "^1.0.0"},
                "optionalDependencies": {"dual": "^2.0.0"}
            }"#,
        )
        .unwrap();
        assert_eq!(manifest.dependencies.len(), 1);
        assert_eq!(
            manifest.dependencies[0].section,
            DependencySection::OptionalDependencies
        );
        assert_eq!(manifest.dependencies[0].range, "^2.0.0");
    }

    #[test]
    fn malformed_shapes_are_reported_not_ignored() {
        for body in [
            "{",
            "[]",
            r#"{"dependencies": []}"#,
            r#"{"dependencies": {"left-pad": 1}}"#,
        ] {
            assert!(
                matches!(parse_npm(body), Err(ManifestError::Malformed(_))),
                "accepted {body:?}"
            );
        }
    }

    #[test]
    fn a_utf8_bom_is_tolerated_and_missing_maps_are_empty() {
        let manifest = parse_npm("\u{feff}{\"name\":\"app\"}").unwrap();
        assert!(manifest.dependencies.is_empty());
    }

    #[test]
    fn an_oversized_or_non_file_manifest_is_refused() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("package.json");
        assert!(matches!(
            read_npm(directory.path()),
            Err(ManifestError::Malformed(_))
        ));
        let file = std::fs::File::create(&path).unwrap();
        file.set_len(MAX_MANIFEST_BYTES + 1).unwrap();
        assert!(matches!(
            read_npm(&path),
            Err(ManifestError::TooLarge { .. })
        ));
    }
}

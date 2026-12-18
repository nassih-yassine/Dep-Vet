//! Pub (pub.dev) metadata. The package document lists every version with its
//! publish time and pubspec; the publisher lives on a second endpoint, so a
//! failed lookup leaves maintainers unknown instead of empty.
//!
//! Pub publishes an archive checksum, not an attestation: provenance stays
//! `Unavailable`, and no download figure is invented.

use std::collections::BTreeMap;
use std::sync::Arc;

use serde::Deserialize;

use crate::date;
use crate::http::{HttpClient, HttpError};
use crate::model::PackageSpec;
use crate::registry::{PackageMeta, normalize_repository};

const DEFAULT_PUB_BASE: &str = "https://pub.dev";

#[derive(Debug, thiserror::Error)]
pub enum PubDevError {
    #[error("package '{0}' was not found on pub.dev")]
    PackageNotFound(String),
    #[error("'{version}' of '{package}' was not found on pub.dev; pass an exact version")]
    VersionNotFound { package: String, version: String },
    #[error("pub.dev request failed: {0}")]
    Http(String),
    #[error("pub.dev sent a response dep-vet could not read: {0}")]
    Decode(String),
}

pub struct PubDevClient {
    http: Arc<HttpClient>,
    base: String,
}

impl PubDevClient {
    pub fn from_env(http: Arc<HttpClient>) -> Self {
        let base = crate::settings::get()
            .var("DEPVET_PUB_BASE")
            .unwrap_or_else(|| DEFAULT_PUB_BASE.to_string());
        Self::with_base(http, base)
    }

    pub fn with_base(http: Arc<HttpClient>, base: impl Into<String>) -> Self {
        Self {
            http,
            base: base.into(),
        }
    }

    fn package_url(&self, name: &str) -> String {
        format!("{}/api/packages/{name}", self.base.trim_end_matches('/'))
    }

    fn publisher_url(&self, name: &str) -> String {
        format!(
            "{}/api/packages/{name}/publisher",
            self.base.trim_end_matches('/')
        )
    }

    pub fn fetch(&self, spec: &PackageSpec) -> Result<PackageMeta, PubDevError> {
        let url = self.package_url(&spec.name);
        let body = match self.http.get(&url) {
            Ok(body) => body,
            Err(HttpError::Status { status: 404, .. }) => {
                return Err(PubDevError::PackageNotFound(spec.name.clone()));
            }
            Err(error) => return Err(PubDevError::Http(error.to_string())),
        };

        // Not every package has a verified publisher. A failure here is
        // "maintainers unknown", never "no maintainers".
        let publisher = self
            .http
            .get(&self.publisher_url(&spec.name))
            .ok()
            .and_then(|body| serde_json::from_str::<Publisher>(&body).ok())
            .map(|publisher| publisher.publisher_id)
            .filter(|publisher| !publisher.trim().is_empty());

        parse_package(spec, &body, publisher.as_deref(), &url)
    }
}

fn parse_package(
    spec: &PackageSpec,
    body: &str,
    publisher: Option<&str>,
    url: &str,
) -> Result<PackageMeta, PubDevError> {
    let document: PackageDocument =
        serde_json::from_str(body).map_err(|error| PubDevError::Decode(error.to_string()))?;
    let latest = document.latest.as_ref();

    let release = match spec.version.as_deref() {
        Some(requested) => document
            .versions
            .iter()
            .find(|release| release.version == requested)
            .or_else(|| latest.filter(|release| release.version == requested))
            .ok_or_else(|| PubDevError::VersionNotFound {
                package: spec.name.clone(),
                version: requested.to_string(),
            })?,
        None => latest
            .or_else(|| document.versions.last())
            .ok_or_else(|| PubDevError::PackageNotFound(spec.name.clone()))?,
    };

    let first_published_at = document
        .versions
        .iter()
        .filter_map(|release| release.published.as_deref())
        .filter_map(date::parse_timestamp)
        .min();
    let published_at = release.published.as_deref().and_then(date::parse_timestamp);
    let previous = {
        let entries: Vec<(&str, Option<i64>)> = document
            .versions
            .iter()
            .map(|release| {
                (
                    release.version.as_str(),
                    release.published.as_deref().and_then(date::parse_timestamp),
                )
            })
            .collect();
        crate::registry::previous_release(&entries, &release.version, published_at)
    };
    let recent_releases = crate::registry::count_recent(
        document
            .versions
            .iter()
            .map(|release| release.published.as_deref().and_then(date::parse_timestamp)),
        crate::cache::now_seconds(),
        crate::registry::HISTORY_WINDOW_DAYS,
    );
    let latest_version = latest.map(|release| release.version.clone()).or_else(|| {
        document
            .versions
            .last()
            .map(|release| release.version.clone())
    });

    let repository = release
        .pubspec
        .repository
        .as_deref()
        .map(str::trim)
        .filter(|repository| !repository.is_empty())
        .map(normalize_repository);

    let (maintainers, publisher, maintainers_known) = match publisher {
        Some(publisher) => (
            vec![publisher.to_string()],
            Some(publisher.to_string()),
            true,
        ),
        None => (Vec::new(), None, false),
    };

    Ok(PackageMeta {
        public: Default::default(),
        routed: false,
        name: spec.name.clone(),
        version: release.version.clone(),
        first_published_at,
        published_at,
        maintainers,
        publisher,
        maintainers_known,
        install_scripts: Vec::new(),
        build_from_source: false,
        repository,
        deprecated: deprecated(&release.pubspec),
        provenance: crate::model::Provenance::Unavailable,
        attestation_subject_matches: None,
        attestation: None,
        registry_url: url.to_string(),
        review_url: None,
        latest_version,
        candidate_weekly_downloads: None,
        release: crate::registry::ReleaseHistory {
            previous_version: previous.as_ref().map(|(version, _)| version.clone()),
            previous_published_at: previous.as_ref().map(|(_, time)| *time),
            previous_dependencies: previous
                .as_ref()
                .and_then(|(version, _)| {
                    document
                        .versions
                        .iter()
                        .find(|release| release.version == *version)
                })
                .map(|release| dependencies(&release.pubspec))
                .unwrap_or_default(),
            dependencies: dependencies(&release.pubspec),
            recent_releases,
            history_known: previous.is_some(),
            ..crate::registry::ReleaseHistory::default()
        },
        scorecard: None,
        // Pub's API publishes no license field; nothing is guessed.
        license: None,
    })
}

fn dependencies(pubspec: &Pubspec) -> Vec<String> {
    pubspec.dependencies.keys().cloned().collect()
}

/// `isDiscontinued` and `replacedBy` are only present when set; absence means
/// the package is not discontinued.
fn deprecated(pubspec: &Pubspec) -> Option<String> {
    if !pubspec.is_discontinued && pubspec.replaced_by.is_none() {
        return None;
    }
    Some(match pubspec.replaced_by.as_deref() {
        Some(replacement) if !replacement.trim().is_empty() => {
            format!("this package is discontinued; the publisher suggests {replacement}")
        }
        _ => "this package is discontinued on pub.dev".to_string(),
    })
}

#[derive(Debug, Default, Deserialize)]
struct PackageDocument {
    #[serde(default)]
    latest: Option<Release>,
    #[serde(default)]
    versions: Vec<Release>,
}

#[derive(Debug, Deserialize)]
struct Release {
    version: String,
    #[serde(default)]
    published: Option<String>,
    #[serde(default)]
    pubspec: Pubspec,
}

#[derive(Debug, Default, Deserialize)]
struct Pubspec {
    #[serde(default)]
    repository: Option<String>,
    /// Dependency names only: the constraint is resolution data, not a signal.
    #[serde(default)]
    dependencies: BTreeMap<String, serde_json::Value>,
    #[serde(rename = "isDiscontinued", default)]
    is_discontinued: bool,
    #[serde(rename = "replacedBy", default)]
    replaced_by: Option<String>,
}

#[derive(Debug, Deserialize)]
struct Publisher {
    #[serde(rename = "publisherId")]
    publisher_id: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(name: &str, version: Option<&str>) -> PackageSpec {
        PackageSpec {
            name: name.to_string(),
            version: version.map(str::to_string),
        }
    }

    fn fetch(
        body: &str,
        publisher: Option<&str>,
        version: Option<&str>,
    ) -> Result<PackageMeta, PubDevError> {
        parse_package(
            &spec("http", version),
            body,
            publisher,
            "https://pub.test/api/packages/http",
        )
    }

    const PACKAGE: &str = r#"{
        "name": "http",
        "latest": {
            "version": "1.2.2",
            "published": "2024-05-01T12:00:00.000Z",
            "pubspec": {
                "name": "http",
                "version": "1.2.2",
                "repository": "https://github.com/dart-lang/http",
                "dependencies": {
                    "async": "^2.11.0",
                    "http_parser": "^4.0.2",
                    "meta": null
                }
            },
            "archive_url": "https://pub.dev/api/archives/http-1.2.2.tar.gz",
            "archive_sha256": "abc123"
        },
        "versions": [
            {
                "version": "1.2.1",
                "published": "2024-01-01T00:00:00.000Z",
                "pubspec": {
                    "name": "http",
                    "version": "1.2.1",
                    "dependencies": { "async": "^2.0.0" }
                }
            },
            {
                "version": "1.2.2",
                "published": "2024-05-01T12:00:00.000Z",
                "pubspec": {
                    "name": "http",
                    "version": "1.2.2",
                    "repository": "https://github.com/dart-lang/http",
                    "dependencies": { "async": "^2.11.0", "http_parser": "^4.0.2" }
                }
            }
        ]
    }"#;

    #[test]
    fn resolves_the_latest_version_and_its_publisher() {
        let meta = fetch(PACKAGE, Some("dart.dev"), None).unwrap();
        assert_eq!(meta.version, "1.2.2");
        assert_eq!(meta.latest_version.as_deref(), Some("1.2.2"));
        assert_eq!(meta.publisher.as_deref(), Some("dart.dev"));
        assert_eq!(meta.maintainers, vec!["dart.dev"]);
        assert!(meta.maintainers_known);
        assert_eq!(
            meta.repository.as_deref(),
            Some("https://github.com/dart-lang/http")
        );
        assert_eq!(meta.deprecated, None);
        assert_eq!(meta.provenance, crate::model::Provenance::Unavailable);
        assert_eq!(meta.candidate_weekly_downloads, None);
    }

    #[test]
    fn resolves_an_exact_version_and_reports_the_latest() {
        let meta = fetch(PACKAGE, Some("dart.dev"), Some("1.2.1")).unwrap();
        assert_eq!(meta.version, "1.2.1");
        assert_eq!(meta.latest_version.as_deref(), Some("1.2.2"));
        assert_eq!(
            meta.first_published_at,
            date::parse_timestamp("2024-01-01T00:00:00Z")
        );
        assert_eq!(meta.release.previous_version, None);
    }

    #[test]
    fn the_previous_release_comes_from_the_version_timeline() {
        let meta = fetch(PACKAGE, Some("dart.dev"), Some("1.2.2")).unwrap();
        assert_eq!(meta.release.previous_version.as_deref(), Some("1.2.1"));
        assert_eq!(meta.release.previous_dependencies, vec!["async"]);
        assert_eq!(meta.release.dependencies, vec!["async", "http_parser"]);
        assert!(meta.release.history_known);
    }

    #[test]
    fn a_failed_publisher_lookup_is_not_an_empty_maintainer_list() {
        let meta = fetch(PACKAGE, None, None).unwrap();
        assert!(!meta.maintainers_known);
        assert!(meta.maintainers.is_empty());
        assert_eq!(meta.publisher, None);
    }

    #[test]
    fn a_discontinued_package_names_its_replacement() {
        let body = r#"{
            "latest": {
                "version": "0.4.0",
                "published": "2020-01-01T00:00:00.000Z",
                "pubspec": {
                    "name": "old",
                    "version": "0.4.0",
                    "isDiscontinued": true,
                    "replacedBy": "new_package"
                }
            },
            "versions": [
                { "version": "0.4.0", "pubspec": { "isDiscontinued": true, "replacedBy": "new_package" } }
            ]
        }"#;
        let meta = fetch(body, None, None).unwrap();
        assert_eq!(
            meta.deprecated.as_deref(),
            Some("this package is discontinued; the publisher suggests new_package")
        );
    }

    #[test]
    fn a_discontinued_package_without_a_replacement_still_reports_it() {
        let body = r#"{
            "latest": {
                "version": "0.4.0",
                "published": "2020-01-01T00:00:00.000Z",
                "pubspec": { "name": "old", "version": "0.4.0", "isDiscontinued": true }
            },
            "versions": [ { "version": "0.4.0", "pubspec": { "isDiscontinued": true } } ]
        }"#;
        let meta = fetch(body, None, None).unwrap();
        assert_eq!(
            meta.deprecated.as_deref(),
            Some("this package is discontinued on pub.dev")
        );
    }

    #[test]
    fn absence_of_the_flag_is_not_discontinued() {
        let body = r#"{
            "latest": { "version": "1.0.0", "pubspec": { "name": "fine" } },
            "versions": [ { "version": "1.0.0", "pubspec": { "name": "fine" } } ]
        }"#;
        assert_eq!(fetch(body, None, None).unwrap().deprecated, None);
    }

    #[test]
    fn a_missing_version_is_an_error() {
        assert!(matches!(
            fetch(PACKAGE, Some("dart.dev"), Some("9.9.9")),
            Err(PubDevError::VersionNotFound { .. })
        ));
    }

    #[test]
    fn an_empty_document_is_a_missing_package() {
        assert!(matches!(
            fetch("{}", None, None),
            Err(PubDevError::PackageNotFound(_))
        ));
    }

    #[test]
    fn malformed_json_is_a_decode_error() {
        assert!(matches!(
            fetch("{ nope", None, None),
            Err(PubDevError::Decode(_))
        ));
    }
}

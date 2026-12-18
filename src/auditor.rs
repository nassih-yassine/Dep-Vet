//! The per-package audit: one client per ecosystem, one policy, the shared
//! scorecard memo, and the `Pre` values a tree audit already fetched.

use std::sync::Arc;

use crate::allowlist::Policy;
use crate::composer::{ComposerClient, ComposerError};
use crate::crates::{CratesClient, CratesError};
use crate::go::{GoClient, GoError};
use crate::http::HttpClient;
use crate::jsr::{JsrClient, JsrError};
use crate::maven::{MavenClient, MavenError};
use crate::memo::LookupMemo;
use crate::model::{Ecosystem, PackageReport, PackageSpec};
use crate::nuget::{NugetClient, NugetError};
use crate::osv::{AdvisoryList, OsvClient, OsvQuery};
use crate::pubdev::{PubDevClient, PubDevError};
use crate::pypi::{PypiClient, PypiError};
use crate::registry::{PackageMeta, RegistryClient, RegistryError};
use crate::rubygems::{GemClient, GemError};
use crate::scorecard::{Scorecard, ScorecardClient, project_key};
use crate::signals;

/// Lookups an audit already performed for a batch. `None` means fetch now,
/// which is how single-package commands keep working unchanged.
#[derive(Clone, Copy)]
pub struct Pre<'a> {
    pub downloads: Option<u64>,
    pub advisories: Option<&'a AdvisoryList>,
}

pub struct Auditor {
    http: Arc<HttpClient>,
    registry: RegistryClient,
    pypi: PypiClient,
    crates: CratesClient,
    go: GoClient,
    jsr: JsrClient,
    gems: GemClient,
    nuget: NugetClient,
    maven: MavenClient,
    composer: ComposerClient,
    pubdev: PubDevClient,
    osv: OsvClient,
    scorecard: Option<ScorecardClient>,
    /// Repository to scorecard, memoised for the life of the run. A monorepo
    /// tree repeats the same repository dozens of times, and `watch` and the
    /// MCP server reuse this `Auditor` across reports. Single-flight, so
    /// concurrent workers do not all ask deps.dev for the same project.
    scorecards: LookupMemo<Scorecard>,
    policy: Policy,
}

impl Auditor {
    pub fn new(
        http: &Arc<HttpClient>,
        policy: &Policy,
        router: &crate::registries::Router,
        npm_default: Option<String>,
        pypi_simple: Vec<String>,
    ) -> Self {
        Self {
            http: Arc::clone(http),
            registry: RegistryClient::from_env_with_default(Arc::clone(http), npm_default)
                .with_router(router.clone()),
            pypi: PypiClient::from_env(Arc::clone(http))
                .with_router(router.clone())
                .with_simple_bases(pypi_simple),
            crates: CratesClient::from_env(Arc::clone(http)),
            go: GoClient::from_env(Arc::clone(http)),
            jsr: JsrClient::from_env(Arc::clone(http)),
            gems: GemClient::from_env(Arc::clone(http)),
            nuget: NugetClient::from_env(Arc::clone(http)),
            maven: MavenClient::from_env(Arc::clone(http)),
            composer: ComposerClient::from_env(Arc::clone(http)),
            pubdev: PubDevClient::from_env(Arc::clone(http)),
            osv: OsvClient::from_env(Arc::clone(http)),
            scorecard: Some(ScorecardClient::from_env(Arc::clone(http))),
            scorecards: LookupMemo::new(),
            policy: policy.clone(),
        }
    }

    /// Attach the client's offline setting so report completeness follows the
    /// client a library caller supplied, not only the process environment.
    fn finish_report(&self, mut report: PackageReport) -> PackageReport {
        report.offline = self.http.is_offline();
        report
    }

    /// Attach the OpenSSF Scorecard for the repository, when deps.dev has one.
    /// A miss stays `None`, which the report shows as not checked.
    fn attach_scorecard(&self, meta: &mut PackageMeta) {
        let Some(client) = &self.scorecard else {
            return;
        };
        let Some(repository) = meta.repository.as_deref() else {
            return;
        };
        // Key on the normalised project, not the raw URL: `github.com/Owner/Repo`
        // and `github.com/owner/repo` are one deps.dev project.
        let key = project_key(repository).unwrap_or_else(|| repository.to_string());
        meta.scorecard = self
            .scorecards
            .get_or_lookup(&key, || client.lookup(repository));
    }

    /// The hook budget is 8 seconds; repository reputation is context, not the
    /// install decision, so `guard` does not spend that budget on it.
    pub fn skip_scorecard(&mut self) {
        self.scorecard = None;
    }

    /// One budget for every request in this audit. Without it the serial OSV
    /// and downloads phases each restarted a 20 second clock, so a slow
    /// registry could hold the whole run far past any single timeout.
    pub fn start_deadline(&self, budget: std::time::Duration) {
        self.http.start_deadline(budget);
    }

    /// Resolve a `package.json` manifest's declared dependencies through the
    /// same registry-routed planner the `plan` command uses.
    pub fn resolve_manifest(
        &self,
        manifest: &crate::manifest::Manifest,
        jobs: usize,
    ) -> crate::plan::ManifestPlan {
        crate::plan::plan_manifest(&self.registry, manifest, jobs)
    }

    fn registry(&self, ecosystem: Ecosystem) -> &dyn EcosystemRegistry {
        match ecosystem {
            Ecosystem::Npm => &self.registry,
            Ecosystem::Pypi => &self.pypi,
            Ecosystem::CratesIo => &self.crates,
            Ecosystem::Go => &self.go,
            Ecosystem::Jsr => &self.jsr,
            Ecosystem::RubyGems => &self.gems,
            Ecosystem::NuGet => &self.nuget,
            Ecosystem::Maven => &self.maven,
            Ecosystem::Composer => &self.composer,
            Ecosystem::Pub => &self.pubdev,
        }
    }

    /// One audit path for every ecosystem. The registry supplies metadata,
    /// `Profile` decides which optional phases run, and the signal layer owns
    /// the verdict. `pre` carries batch lookups already performed.
    pub fn audit(
        &self,
        ecosystem: Ecosystem,
        spec: &PackageSpec,
        local: &[String],
        now: i64,
        pre: Option<Pre<'_>>,
    ) -> Result<PackageReport, RegistryFetchError> {
        let profile = ecosystem.profile();
        let registry = self.registry(ecosystem);
        let mut meta = registry.fetch(spec)?;
        let effective_local = if ecosystem == Ecosystem::Npm {
            local
        } else {
            &[]
        };
        registry.after_fetch(&mut meta, effective_local);
        let google_maven = ecosystem == Ecosystem::Maven && meta.review_url.is_some();
        let (downloads, advisories) = if pre.is_none() && (profile.downloads || profile.advisories)
        {
            let name = meta.name.clone();
            let version = meta.version.clone();
            std::thread::scope(|scope| {
                let download_task = profile
                    .downloads
                    .then(|| scope.spawn(|| registry.weekly_downloads(&name)));
                let advisory_task = profile
                    .advisories
                    .then(|| scope.spawn(|| self.osv.query(ecosystem, &name, &version).ok()));
                self.attach_scorecard(&mut meta);
                (
                    download_task.and_then(|task| task.join().ok()).flatten(),
                    advisory_task.and_then(|task| task.join().ok()).flatten(),
                )
            })
        } else {
            self.attach_scorecard(&mut meta);
            (
                if profile.downloads {
                    pre.and_then(|pre| pre.downloads)
                } else {
                    None
                },
                if profile.advisories {
                    pre.and_then(|pre| pre.advisories.cloned())
                } else {
                    None
                },
            )
        };
        let mut report = signals::report_with_policy(
            meta,
            ecosystem,
            downloads,
            advisories.as_ref(),
            effective_local,
            profile,
            now,
            &self.policy,
        );
        if google_maven {
            report.findings.push(signals::advisory_coverage_partial());
        }
        Ok(self.finish_report(report))
    }

    /// Compatibility wrapper for callers of the original npm-only API.
    #[deprecated(note = "use Auditor::audit(Ecosystem::Npm, ...)")]
    pub fn audit_npm(
        &self,
        spec: &PackageSpec,
        local: &[String],
        now: i64,
        pre: Option<Pre<'_>>,
    ) -> Result<PackageReport, RegistryError> {
        self.audit(Ecosystem::Npm, spec, local, now, pre)
            .map_err(|error| match error {
                RegistryFetchError::Npm(error) => error,
                _ => unreachable!("npm audit returned another ecosystem error"),
            })
    }

    #[deprecated(note = "use Auditor::audit(Ecosystem::Composer, ...)")]
    pub fn audit_composer(
        &self,
        spec: &PackageSpec,
        now: i64,
        pre: Option<Pre<'_>>,
    ) -> Result<PackageReport, ComposerError> {
        self.audit(Ecosystem::Composer, spec, &[], now, pre)
            .map_err(|error| match error {
                RegistryFetchError::Composer(error) => error,
                _ => unreachable!("composer audit returned another ecosystem error"),
            })
    }

    #[deprecated(note = "use Auditor::audit(Ecosystem::Pub, ...)")]
    pub fn audit_pub(
        &self,
        spec: &PackageSpec,
        now: i64,
        pre: Option<Pre<'_>>,
    ) -> Result<PackageReport, PubDevError> {
        self.audit(Ecosystem::Pub, spec, &[], now, pre)
            .map_err(|error| match error {
                RegistryFetchError::Pub(error) => error,
                _ => unreachable!("pub audit returned another ecosystem error"),
            })
    }

    #[deprecated(note = "use Auditor::audit(Ecosystem::Maven, ...)")]
    pub fn audit_maven(
        &self,
        spec: &PackageSpec,
        now: i64,
        pre: Option<Pre<'_>>,
    ) -> Result<PackageReport, MavenError> {
        self.audit(Ecosystem::Maven, spec, &[], now, pre)
            .map_err(|error| match error {
                RegistryFetchError::Maven(error) => error,
                _ => unreachable!("maven audit returned another ecosystem error"),
            })
    }

    #[deprecated(note = "use Auditor::audit(Ecosystem::NuGet, ...)")]
    pub fn audit_nuget(
        &self,
        spec: &PackageSpec,
        now: i64,
        pre: Option<Pre<'_>>,
    ) -> Result<PackageReport, NugetError> {
        self.audit(Ecosystem::NuGet, spec, &[], now, pre)
            .map_err(|error| match error {
                RegistryFetchError::NuGet(error) => error,
                _ => unreachable!("nuget audit returned another ecosystem error"),
            })
    }

    #[deprecated(note = "use Auditor::audit(Ecosystem::RubyGems, ...)")]
    pub fn audit_gem(
        &self,
        spec: &PackageSpec,
        now: i64,
        pre: Option<Pre<'_>>,
    ) -> Result<PackageReport, GemError> {
        self.audit(Ecosystem::RubyGems, spec, &[], now, pre)
            .map_err(|error| match error {
                RegistryFetchError::RubyGems(error) => error,
                _ => unreachable!("gem audit returned another ecosystem error"),
            })
    }

    #[deprecated(note = "use Auditor::audit(Ecosystem::Jsr, ...)")]
    pub fn audit_jsr(
        &self,
        spec: &PackageSpec,
        now: i64,
        pre: Option<Pre<'_>>,
    ) -> Result<PackageReport, JsrError> {
        self.audit(Ecosystem::Jsr, spec, &[], now, pre)
            .map_err(|error| match error {
                RegistryFetchError::Jsr(error) => error,
                _ => unreachable!("jsr audit returned another ecosystem error"),
            })
    }

    #[deprecated(note = "use Auditor::audit(Ecosystem::Go, ...)")]
    pub fn audit_go(
        &self,
        spec: &PackageSpec,
        now: i64,
        pre: Option<Pre<'_>>,
    ) -> Result<PackageReport, GoError> {
        self.audit(Ecosystem::Go, spec, &[], now, pre)
            .map_err(|error| match error {
                RegistryFetchError::Go(error) => error,
                _ => unreachable!("go audit returned another ecosystem error"),
            })
    }

    #[deprecated(note = "use Auditor::audit(Ecosystem::CratesIo, ...)")]
    pub fn audit_crates(
        &self,
        spec: &PackageSpec,
        now: i64,
        pre: Option<Pre<'_>>,
    ) -> Result<PackageReport, CratesError> {
        self.audit(Ecosystem::CratesIo, spec, &[], now, pre)
            .map_err(|error| match error {
                RegistryFetchError::Crates(error) => error,
                _ => unreachable!("crates audit returned another ecosystem error"),
            })
    }

    #[deprecated(note = "use Auditor::audit(Ecosystem::Pypi, ...)")]
    pub fn audit_pypi(
        &self,
        spec: &PackageSpec,
        now: i64,
        pre: Option<Pre<'_>>,
    ) -> Result<PackageReport, PypiError> {
        self.audit(Ecosystem::Pypi, spec, &[], now, pre)
            .map_err(|error| match error {
                RegistryFetchError::Pypi(error) => error,
                _ => unreachable!("pypi audit returned another ecosystem error"),
            })
    }

    /// Advisory lists for a whole tree, in package order. JSR has no advisory
    /// source; a failed batch yields `None` for every package in it.
    pub fn advisories_for(
        &self,
        ecosystem: Ecosystem,
        packages: &[crate::lockfile::LockedPackage],
    ) -> Vec<Option<AdvisoryList>> {
        if ecosystem == Ecosystem::Jsr || packages.is_empty() {
            return vec![None; packages.len()];
        }
        let queries: Vec<OsvQuery> = packages
            .iter()
            .map(|package| OsvQuery {
                ecosystem,
                name: package.name.clone(),
                // Gemfile.lock records `number-platform`; OSV keys gems by
                // the registry number.
                version: if ecosystem == Ecosystem::RubyGems {
                    crate::rubygems::osv_version(&package.version).to_string()
                } else {
                    package.version.clone()
                },
            })
            .collect();
        let mut lists = self.osv.query_batch(&queries);
        lists.resize(queries.len(), None);
        lists
    }

    /// Weekly downloads for a tree, in package order. npm only.
    pub fn downloads_for(
        &self,
        ecosystem: Ecosystem,
        packages: &[crate::lockfile::LockedPackage],
    ) -> Vec<Option<u64>> {
        if ecosystem != Ecosystem::Npm || packages.is_empty() {
            return vec![None; packages.len()];
        }
        let names: Vec<String> = packages
            .iter()
            .map(|package| package.name.clone())
            .collect();
        let counts = self.registry.weekly_downloads_many(&names);
        names.iter().map(|name| counts.get(name).copied()).collect()
    }
}

/// One registry operation shared by every ecosystem client. Existing
/// per-client inherent `fetch` methods and error types stay intact for
/// focused unit tests.
pub trait EcosystemRegistry: Send + Sync {
    fn fetch(&self, spec: &PackageSpec) -> Result<PackageMeta, RegistryFetchError>;

    fn weekly_downloads(&self, _name: &str) -> Option<u64> {
        None
    }

    fn after_fetch(&self, _meta: &mut PackageMeta, _local: &[String]) {}
}

#[derive(Debug)]
pub enum RegistryFetchError {
    Npm(RegistryError),
    Pypi(PypiError),
    Crates(CratesError),
    Go(GoError),
    Jsr(JsrError),
    RubyGems(GemError),
    NuGet(NugetError),
    Maven(MavenError),
    Composer(ComposerError),
    Pub(PubDevError),
}

impl std::fmt::Display for RegistryFetchError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Npm(error) => error.fmt(formatter),
            Self::Pypi(error) => error.fmt(formatter),
            Self::Crates(error) => error.fmt(formatter),
            Self::Go(error) => error.fmt(formatter),
            Self::Jsr(error) => error.fmt(formatter),
            Self::RubyGems(error) => error.fmt(formatter),
            Self::NuGet(error) => error.fmt(formatter),
            Self::Maven(error) => error.fmt(formatter),
            Self::Composer(error) => error.fmt(formatter),
            Self::Pub(error) => error.fmt(formatter),
        }
    }
}

impl std::error::Error for RegistryFetchError {}

impl EcosystemRegistry for RegistryClient {
    fn fetch(&self, spec: &PackageSpec) -> Result<PackageMeta, RegistryFetchError> {
        RegistryClient::fetch(self, spec).map_err(RegistryFetchError::Npm)
    }

    fn weekly_downloads(&self, name: &str) -> Option<u64> {
        RegistryClient::weekly_downloads(self, name)
    }

    fn after_fetch(&self, meta: &mut PackageMeta, local: &[String]) {
        if let Some(candidate) =
            crate::signals::typosquat_candidate(&meta.name, Ecosystem::Npm, local)
        {
            meta.candidate_weekly_downloads = RegistryClient::weekly_downloads(self, &candidate);
        }
    }
}

impl EcosystemRegistry for PypiClient {
    fn fetch(&self, spec: &PackageSpec) -> Result<PackageMeta, RegistryFetchError> {
        PypiClient::fetch(self, spec).map_err(RegistryFetchError::Pypi)
    }
}

impl EcosystemRegistry for CratesClient {
    fn fetch(&self, spec: &PackageSpec) -> Result<PackageMeta, RegistryFetchError> {
        CratesClient::fetch(self, spec).map_err(RegistryFetchError::Crates)
    }
}

impl EcosystemRegistry for GoClient {
    fn fetch(&self, spec: &PackageSpec) -> Result<PackageMeta, RegistryFetchError> {
        GoClient::fetch(self, spec).map_err(RegistryFetchError::Go)
    }
}

impl EcosystemRegistry for JsrClient {
    fn fetch(&self, spec: &PackageSpec) -> Result<PackageMeta, RegistryFetchError> {
        JsrClient::fetch(self, spec).map_err(RegistryFetchError::Jsr)
    }
}

impl EcosystemRegistry for GemClient {
    fn fetch(&self, spec: &PackageSpec) -> Result<PackageMeta, RegistryFetchError> {
        GemClient::fetch(self, spec).map_err(RegistryFetchError::RubyGems)
    }
}

impl EcosystemRegistry for NugetClient {
    fn fetch(&self, spec: &PackageSpec) -> Result<PackageMeta, RegistryFetchError> {
        NugetClient::fetch(self, spec).map_err(RegistryFetchError::NuGet)
    }
}

impl EcosystemRegistry for MavenClient {
    fn fetch(&self, spec: &PackageSpec) -> Result<PackageMeta, RegistryFetchError> {
        MavenClient::fetch(self, spec).map_err(RegistryFetchError::Maven)
    }
}

impl EcosystemRegistry for ComposerClient {
    fn fetch(&self, spec: &PackageSpec) -> Result<PackageMeta, RegistryFetchError> {
        ComposerClient::fetch(self, spec).map_err(RegistryFetchError::Composer)
    }
}

impl EcosystemRegistry for PubDevClient {
    fn fetch(&self, spec: &PackageSpec) -> Result<PackageMeta, RegistryFetchError> {
        PubDevClient::fetch(self, spec).map_err(RegistryFetchError::Pub)
    }
}

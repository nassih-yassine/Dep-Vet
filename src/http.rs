//! Shared HTTP layer: one agent, one body limit, one cache policy.
//!
//! Cache policy in three lines: a fresh entry skips the network; a network or
//! server failure falls back to a stale entry; everything else is an error.
//! Transient failures retry with bounded exponential backoff and honour
//! `Retry-After`, because registries rate-limit bursts.

use std::sync::Mutex;
use std::time::Duration;

use ureq::unversioned::resolver::{DefaultResolver, ResolvedSocketAddrs, Resolver};
use ureq::unversioned::transport::{DefaultConnector, NextTimeout};

use ureq::tls::{PemItem, RootCerts, TlsConfig};

use crate::cache::{Cache, now_seconds};

/// ureq's default is 10 MB, which is smaller than some real npm packuments.
pub const MAX_BODY_BYTES: u64 = 64 * 1024 * 1024;

/// A PEM bundle of trust anchors: a corporate proxy or an internal mirror.
/// `RootCerts::Specific` replaces the store rather than extending it, so the
/// bundle must also carry the public roots the machine needs.
const CA_BUNDLE_ENV: &str = "DEPVET_CA_BUNDLE";
/// The OpenSSL-compatible fallback every other tool on the box already honours.
const SSL_CERT_FILE_ENV: &str = "SSL_CERT_FILE";

/// Where the trusted roots come from, highest priority first.
#[derive(Debug, PartialEq, Eq)]
enum TrustSource {
    /// `DEPVET_CA_BUNDLE`, so one tool can be pointed at a private CA.
    Explicit(String),
    /// `SSL_CERT_FILE`, so a machine-wide setting is not overridden silently.
    SslCertFile(String),
    /// The OS trust store, which is what corporate TLS interception installs into.
    PlatformVerifier,
}

impl TrustSource {
    fn from_values(explicit: Option<String>, ssl_cert_file: Option<String>) -> Self {
        fn non_empty(value: Option<String>) -> Option<String> {
            value.filter(|value| !value.trim().is_empty())
        }
        match (non_empty(explicit), non_empty(ssl_cert_file)) {
            (Some(path), _) => Self::Explicit(path),
            (None, Some(path)) => Self::SslCertFile(path),
            (None, None) => Self::PlatformVerifier,
        }
    }

    fn from_env() -> Self {
        Self::from_values(
            crate::settings::get().var(CA_BUNDLE_ENV),
            crate::settings::get().var(SSL_CERT_FILE_ENV),
        )
    }

    /// The variable that named this source, for error text a user can act on.
    fn variable(&self) -> &'static str {
        match self {
            Self::Explicit(_) => CA_BUNDLE_ENV,
            Self::SslCertFile(_) | Self::PlatformVerifier => SSL_CERT_FILE_ENV,
        }
    }

    fn root_certs(&self) -> Result<RootCerts, String> {
        match self {
            Self::PlatformVerifier => Ok(RootCerts::PlatformVerifier),
            Self::Explicit(path) | Self::SslCertFile(path) => {
                let bytes = std::fs::read(path).map_err(|error| format!("{path}: {error}"))?;
                roots_from_pem(&bytes).map_err(|error| format!("{path}: {error}"))
            }
        }
    }

    /// The TLS config plus an error to surface instead of silently falling back
    /// to roots the user did not ask for. On error the client trusts nothing,
    /// so a forgotten `guard()` fails the handshake rather than quietly
    /// trusting the bundled Mozilla roots.
    fn tls_config(&self) -> (TlsConfig, Option<String>) {
        match self.root_certs() {
            Ok(roots) => (TlsConfig::builder().root_certs(roots).build(), None),
            Err(message) => {
                let none: RootCerts = RootCerts::new_with_certs(&[]);
                (
                    TlsConfig::builder().root_certs(none).build(),
                    Some(format!(
                        "{} could not be loaded: {message}",
                        self.variable()
                    )),
                )
            }
        }
    }
}

/// Trust anchors from a PEM bundle. Only CERTIFICATE sections count, and a
/// bundle with none is an error rather than a quiet fallback: trusting the
/// bundled roots instead is the exact failure the variable exists to fix.
fn roots_from_pem(pem: &[u8]) -> Result<RootCerts, String> {
    let mut certificates = Vec::new();
    for item in ureq::tls::parse_pem(pem) {
        if let PemItem::Certificate(certificate) = item.map_err(|error| error.to_string())? {
            certificates.push(certificate);
        }
    }
    if certificates.is_empty() {
        return Err("no CERTIFICATE section found in the bundle".to_string());
    }
    Ok(RootCerts::new_with_certs(&certificates))
}

#[derive(Debug)]
pub enum HttpError {
    Status {
        status: u16,
        url: String,
        retry_after: Option<u64>,
    },
    Network {
        url: String,
        message: String,
    },
    Policy {
        url: String,
        message: String,
    },
    Offline {
        url: String,
        message: String,
    },
}

impl std::fmt::Display for HttpError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Status {
                status,
                url,
                retry_after,
            } => {
                write!(formatter, "HTTP {status} from {url}")?;
                if let Some(seconds) = retry_after {
                    write!(formatter, " (retry after {seconds}s)")?;
                }
                Ok(())
            }
            Self::Network { url, message } => {
                write!(formatter, "network error fetching {url}: {message}")
            }
            Self::Policy { url, message } => {
                write!(formatter, "outbound URL refused for {url}: {message}")
            }
            Self::Offline { url, message } => {
                write!(formatter, "offline: {message}: {url}")
            }
        }
    }
}

impl std::error::Error for HttpError {}

/// Where a response came from. `Stale` is only produced after a transient
/// failure, never for a 404.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    /// Cached and still inside its TTL.
    Fresh,
    /// Fetched over the network just now.
    Network,
    /// Served from cache because the refresh failed.
    Stale { age_seconds: i64 },
}

/// Advisory answers older than this are refused outright, so a week-old
/// advisory cache cannot masquerade as today's answer.
pub const ADVISORY_MAX_STALE_SECONDS: i64 = 24 * 60 * 60;

/// Initial attempt plus two retries.
pub const MAX_ATTEMPTS: u32 = 3;
/// Advisories change hourly; a day-old answer is the one staleness that matters.
pub const ADVISORY_TTL_SECONDS: i64 = 300;
/// A 404 is usually "this repository has no Scorecard" and stays true for a
/// while. Caching it stops every run re-querying the same misses.
pub const NEGATIVE_TTL_SECONDS: i64 = 300;
/// Bodies are text, so a NUL-prefixed string cannot collide with a real one.
pub const NOT_FOUND_MARKER: &str = "\u{0}404";
const RETRY_BASE_MS: u64 = 150;
const RETRY_CAP_SECONDS: u64 = 5;

/// A cached negative answer is stored as a marker; callers must turn it back
/// into the failure rather than serving an empty body as success.
pub(crate) fn marker_status(body: &str) -> Option<u16> {
    (body == NOT_FOUND_MARKER).then_some(404)
}

impl HttpError {
    pub(crate) fn retry_after(&self) -> Option<u64> {
        match self {
            Self::Status { retry_after, .. } => *retry_after,
            Self::Network { .. } | Self::Policy { .. } | Self::Offline { .. } => None,
        }
    }

    /// Server-side problems may be papered over with a stale cache entry;
    /// a 404 must never be, or deleted packages would look alive.
    pub(crate) fn is_transient(&self) -> bool {
        match self {
            Self::Network { .. } => true,
            // 429 is a rate limit: a stale entry beats failing the check.
            Self::Status { status, .. } => *status == 429 || *status >= 500,
            Self::Policy { .. } | Self::Offline { .. } => false,
        }
    }
}

/// Whether offline mode was requested through the environment. `--offline` in
/// the binary sets this before any client is built, so every client sees it.
pub fn offline_from_env() -> bool {
    crate::settings::get().offline
}

pub struct HttpClient {
    agent: ureq::Agent,
    /// Archives use a separate agent with automatic redirects disabled.
    archive_agent: ureq::Agent,
    /// Mutex so the client stays `Send + Sync` for future parallel fetches.
    cache: Option<Mutex<Cache>>,
    /// Set when a `DEPVET_*_BASE` override is present without the gate.
    policy_error: Option<String>,
    /// Configured OSV base, so tests and self-hosted mirrors get the advisory
    /// TTL and stale cap instead of the literal api.osv.dev.
    advisory_base: String,
    /// One end-to-end budget for the whole audit. Every request uses the
    /// remaining time, so a slow serial phase cannot restart the clock.
    deadline: Mutex<Option<std::time::Instant>>,
    /// Strict offline mode: cached reads only, every cache miss is an error.
    offline: bool,
}

impl HttpClient {
    pub fn from_env(no_cache: bool) -> Self {
        Self::from_env_with_registries(no_cache, &[])
    }

    /// As `from_env`, plus the registry hosts configuration declared. Only
    /// those exact host:port pairs may resolve outside the public internet.
    pub fn from_env_with_registries(no_cache: bool, registries: &[String]) -> Self {
        let cache = if no_cache {
            None
        } else {
            Cache::open_default()
        };
        Self::with_cache_and_base_and_registries(cache, advisory_base_from_env(), registries)
            .with_offline(offline_from_env())
    }

    /// Force strict offline mode or disable it, overriding the environment.
    pub fn with_offline(mut self, offline: bool) -> Self {
        self.offline = offline;
        self
    }

    pub fn is_offline(&self) -> bool {
        self.offline
    }

    pub fn with_cache(cache: Option<Cache>) -> Self {
        Self::with_cache_and_base(cache, advisory_base_from_env())
    }

    pub fn with_cache_and_base(cache: Option<Cache>, advisory_base: String) -> Self {
        Self::with_cache_and_base_and_registries(cache, advisory_base, &[])
    }

    pub fn with_cache_and_base_and_registries(
        cache: Option<Cache>,
        advisory_base: String,
        registries: &[String],
    ) -> Self {
        let (tls, tls_error) = TrustSource::from_env().tls_config();
        let config = ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(20)))
            // Environment proxies would resolve the target themselves and
            // bypass the public-only resolver below. An explicit proxy would
            // need its own policy; refuse the bypass instead.
            .proxy(None)
            // Statuses are data here: 404, 429, and 5xx carry meaning and
            // headers (Retry-After) that an opaque error would drop.
            .http_status_as_error(false)
            .user_agent(concat!("dep-vet/", env!("CARGO_PKG_VERSION")))
            .tls_config(tls.clone())
            .build();
        let archive_config = ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(20)))
            .proxy(None)
            .http_status_as_error(false)
            .max_redirects(0)
            .user_agent(concat!("dep-vet/", env!("CARGO_PKG_VERSION")))
            .tls_config(tls)
            .build();
        // Both agents use a resolver that filters every DNS answer before the
        // connector sees it, closing the resolve-then-rebind window. Read the
        // override set once; DNS lookups must not re-parse the environment.
        let mut overrides = crate::netpolicy::Overrides::from_env();
        overrides.configured = registries.to_vec();
        let agent = ureq::Agent::with_parts(
            config,
            DefaultConnector::new(),
            PublicOnlyResolver {
                overrides: overrides.clone(),
            },
        );
        let archive_agent = ureq::Agent::with_parts(
            archive_config,
            DefaultConnector::new(),
            PublicOnlyResolver { overrides },
        );
        let policy_error = crate::netpolicy::check_overrides_env()
            .err()
            .map(|error| error.to_string())
            .or(tls_error);
        Self {
            agent,
            archive_agent,
            cache: cache.map(Mutex::new),
            policy_error,
            advisory_base,
            deadline: Mutex::new(None),
            offline: false,
        }
    }

    fn offline_error(&self, url: &str, message: &str) -> HttpError {
        HttpError::Offline {
            url: url.to_string(),
            message: message.to_string(),
        }
    }

    /// Start (or restart) the audit budget. Callers set this once per run, not
    /// per phase, so the two pre-phases and the per-package work share it.
    pub fn start_deadline(&self, budget: Duration) {
        if let Ok(mut deadline) = self.deadline.lock() {
            *deadline = Some(std::time::Instant::now() + budget);
        }
    }

    fn remaining(&self) -> Option<Duration> {
        self.deadline
            .lock()
            .ok()
            .and_then(|deadline| *deadline)
            .map(|deadline| deadline.saturating_duration_since(std::time::Instant::now()))
    }

    fn guard(&self) -> Result<(), HttpError> {
        match &self.policy_error {
            Some(message) => Err(HttpError::Policy {
                url: "(configuration)".to_string(),
                message: message.clone(),
            }),
            None => Ok(()),
        }
    }

    /// A request that never outlives the audit budget. The agent's 20 second
    /// default still applies when no deadline was started (single-package
    /// commands and the hook child).
    fn get_request(
        &self,
        agent: &ureq::Agent,
        url: &str,
    ) -> ureq::RequestBuilder<ureq::typestate::WithoutBody> {
        match self.remaining() {
            Some(remaining) => agent
                .get(url)
                .config()
                .timeout_global(Some(remaining))
                .build(),
            None => agent.get(url),
        }
    }

    fn post_request(&self, url: &str) -> ureq::RequestBuilder<ureq::typestate::WithBody> {
        match self.remaining() {
            Some(remaining) => self
                .agent
                .post(url)
                .config()
                .timeout_global(Some(remaining))
                .build(),
            None => self.agent.post(url),
        }
    }

    fn head_request(
        &self,
        agent: &ureq::Agent,
        url: &str,
    ) -> ureq::RequestBuilder<ureq::typestate::WithoutBody> {
        match self.remaining() {
            Some(remaining) => agent
                .head(url)
                .config()
                .timeout_global(Some(remaining))
                .build(),
            None => agent.head(url),
        }
    }

    pub fn get(&self, url: &str) -> Result<String, HttpError> {
        self.get_with_source(url).map(|(body, _)| body)
    }

    /// GET with a bearer token. Only routed registry requests use this: the
    /// URL stays the cache key, so the token never enters the cache, a report,
    /// or a redirect (ureq drops Authorization on any redirect by default).
    pub fn get_with_token(&self, url: &str, token: Option<&str>) -> Result<String, HttpError> {
        match token {
            Some(token) => {
                let authorization = format!("Bearer {token}");
                self.get_with_headers(url, &[("Authorization", authorization.as_str())])
            }
            None => self.get(url),
        }
    }

    /// GET with explicit request headers. The URL is still the cache key, so a
    /// credential in a header never reaches the cache; ureq drops
    /// `Authorization` on any redirect by default.
    pub fn get_with_headers(
        &self,
        url: &str,
        headers: &[(&str, &str)],
    ) -> Result<String, HttpError> {
        if headers.is_empty() {
            return self.get(url);
        }
        self.guard()?;
        self.cached(url, || self.fetch_get_with_headers(url, headers))
            .map(|(body, _)| body)
    }

    /// GET without reading or writing the cache. Only the dependency-confusion
    /// probe uses this: a cached 404 from a different configuration must not
    /// answer "is this name public".
    pub fn get_uncached(&self, url: &str) -> Result<String, HttpError> {
        self.guard()?;
        if self.offline {
            return Err(
                self.offline_error(url, "this lookup is never cached and needs the network")
            );
        }
        self.fetch_get(url)
    }

    /// Validate and fetch a URL that registry data selected (archives,
    /// provenance), following at most three redirects with validation on
    /// every hop.
    pub fn get_trusted(
        &self,
        ecosystem: crate::model::Ecosystem,
        url: &str,
    ) -> Result<String, HttpError> {
        self.guard()?;
        let mut response = self.get_raw(ecosystem, url)?;
        read_body(&mut response, url)
    }

    /// True when the URL answers 2xx. Used for cheap existence checks
    /// (provenance endpoints) where the body is irrelevant.
    pub fn head_trusted(
        &self,
        ecosystem: crate::model::Ecosystem,
        url: &str,
    ) -> Result<bool, HttpError> {
        self.guard()?;
        if self.offline {
            return Err(self.offline_error(
                url,
                "no cached response; rerun online or import a cache bundle",
            ));
        }
        let cache_key = format!("HEAD {url}");
        if let Some(cache) = &self.cache
            && let Ok(cache) = cache.lock()
            && let Ok(Some(body)) = cache.fresh(&cache_key, now_seconds())
        {
            return Ok(body == "1");
        }
        let mut current =
            crate::netpolicy::validate_archive_url(ecosystem, url, None).map_err(|error| {
                HttpError::Policy {
                    url: url.to_string(),
                    message: error.to_string(),
                }
            })?;
        let mut redirects = 0;
        loop {
            let response = match self
                .head_request(&self.archive_agent, current.as_str())
                .call()
            {
                Ok(response) => response,
                Err(error) => return Err(network_error(error, current.as_str())),
            };
            let status = response.status().as_u16();
            if (300..400).contains(&status) {
                if redirects >= 3 {
                    return Err(HttpError::Policy {
                        url: current.to_string(),
                        message: "more than 3 redirects".to_string(),
                    });
                }
                let Some(location) = response
                    .headers()
                    .get("location")
                    .and_then(|value| value.to_str().ok())
                else {
                    return Err(status_error(response, current.as_str()));
                };
                let next =
                    redirect_target(&current, location).map_err(|message| HttpError::Policy {
                        url: current.to_string(),
                        message,
                    })?;
                current = crate::netpolicy::validate_archive_url(ecosystem, next.as_str(), None)
                    .map_err(|error| HttpError::Policy {
                        url: next.to_string(),
                        message: error.to_string(),
                    })?;
                redirects += 1;
                continue;
            }
            let found = (200..300).contains(&status);
            if let Some(cache) = &self.cache
                && let Ok(cache) = cache.lock()
            {
                let _ = cache.put(&cache_key, if found { "1" } else { "0" }, now_seconds());
            }
            return Ok(found);
        }
    }

    /// Advisory detail fetches also need the source, so stale bodies can be
    /// disclosed rather than silently blended with fresh ones.
    pub fn get_with_source(&self, url: &str) -> Result<(String, Source), HttpError> {
        self.guard()?;
        self.cached(url, || self.fetch_get(url))
    }

    /// Fetch with a caller-chosen TTL instead of the cache-wide one. Used for
    /// questions where a day-old answer is wrong, such as "what is the latest
    /// release".
    pub fn get_with_ttl(&self, url: &str, ttl_seconds: i64) -> Result<String, HttpError> {
        self.guard()?;
        self.cached_with_ttl(url, Some(ttl_seconds), || self.fetch_get(url))
            .map(|(body, _)| body)
    }

    /// One attempt with a caller-chosen end-to-end timeout. Used only by the
    /// passive update hint, where a slow network must never delay exit.
    pub fn get_with_deadline(
        &self,
        url: &str,
        ttl_seconds: i64,
        timeout: Duration,
    ) -> Result<String, HttpError> {
        self.get_with_deadline_at(url, ttl_seconds, timeout, now_seconds())
    }

    pub fn get_with_deadline_at(
        &self,
        url: &str,
        ttl_seconds: i64,
        timeout: Duration,
        now: i64,
    ) -> Result<String, HttpError> {
        self.guard()?;
        self.cached_with_ttl_attempts(url, Some(ttl_seconds), 1, now, || {
            self.fetch_get_with_timeout(url, timeout)
        })
        .map(|(body, _)| body)
    }

    /// A marker is a cache entry whose body is irrelevant; it records that
    /// something happened. Used for the update hint's negative cache.
    pub fn has_marker(&self, key: &str, ttl_seconds: i64) -> bool {
        self.has_marker_at(key, ttl_seconds, now_seconds())
    }

    pub fn has_marker_at(&self, key: &str, ttl_seconds: i64, now: i64) -> bool {
        self.cache
            .as_ref()
            .and_then(|cache| cache.lock().ok())
            .and_then(|cache| cache.fresh_with(key, now, ttl_seconds).ok().flatten())
            .is_some()
    }

    pub fn put_marker(&self, key: &str) {
        self.put_marker_at(key, now_seconds());
    }

    pub fn put_marker_at(&self, key: &str, now: i64) {
        if let Some(cache) = &self.cache
            && let Ok(cache) = cache.lock()
        {
            let _ = cache.put(key, "1", now);
        }
    }

    /// Raw response for callers that must stream a body (archives). Statuses
    /// are checked here, so a caller still sees `HttpError::Status` on 404.
    pub fn get_raw(
        &self,
        ecosystem: crate::model::Ecosystem,
        url: &str,
    ) -> Result<ureq::http::Response<ureq::Body>, HttpError> {
        self.get_raw_with_origin(ecosystem, url, None)
    }

    pub fn get_raw_with_origin(
        &self,
        ecosystem: crate::model::Ecosystem,
        url: &str,
        composer_origin: Option<&crate::netpolicy::ComposerOrigin>,
    ) -> Result<ureq::http::Response<ureq::Body>, HttpError> {
        self.guard()?;
        if self.offline {
            return Err(
                self.offline_error(url, "archive downloads need the network; no cached archive")
            );
        }
        let mut current = crate::netpolicy::validate_archive_url(ecosystem, url, composer_origin)
            .map_err(|error| HttpError::Policy {
            url: url.to_string(),
            message: error.to_string(),
        })?;
        let mut redirects = 0;
        loop {
            let response = match self
                .get_request(&self.archive_agent, current.as_str())
                .call()
            {
                Ok(response) => response,
                Err(error) => return Err(network_error(error, current.as_str())),
            };
            let status = response.status().as_u16();
            if (300..400).contains(&status) {
                if redirects >= 3 {
                    return Err(HttpError::Policy {
                        url: current.to_string(),
                        message: "more than 3 redirects".to_string(),
                    });
                }
                let Some(location) = response
                    .headers()
                    .get("location")
                    .and_then(|value| value.to_str().ok())
                else {
                    return Err(status_error(response, current.as_str()));
                };
                let next =
                    redirect_target(&current, location).map_err(|message| HttpError::Policy {
                        url: current.to_string(),
                        message,
                    })?;
                current = crate::netpolicy::validate_archive_url(
                    ecosystem,
                    next.as_str(),
                    composer_origin,
                )
                .map_err(|error| HttpError::Policy {
                    url: next.to_string(),
                    message: error.to_string(),
                })?;
                redirects += 1;
                continue;
            }
            if (200..300).contains(&status) {
                return Ok(response);
            }
            return Err(status_error(response, current.as_str()));
        }
    }

    /// POST JSON and return the body with its cache source for stale disclosure.
    pub fn post_json_with_source(
        &self,
        url: &str,
        body: &serde_json::Value,
    ) -> Result<(String, Source), HttpError> {
        self.guard()?;
        let key = format!("POST {url}\n{body}");
        self.cached(&key, || self.fetch_post(url, body))
    }

    fn cached(
        &self,
        key: &str,
        fetch: impl FnMut() -> Result<String, HttpError>,
    ) -> Result<(String, Source), HttpError> {
        self.cached_with_ttl(key, None, fetch)
    }

    fn cached_with_ttl(
        &self,
        key: &str,
        ttl_override: Option<i64>,
        fetch: impl FnMut() -> Result<String, HttpError>,
    ) -> Result<(String, Source), HttpError> {
        self.cached_with_ttl_attempts(key, ttl_override, MAX_ATTEMPTS, now_seconds(), fetch)
    }

    fn cached_with_ttl_attempts(
        &self,
        key: &str,
        ttl_override: Option<i64>,
        max_attempts: u32,
        now: i64,
        mut fetch: impl FnMut() -> Result<String, HttpError>,
    ) -> Result<(String, Source), HttpError> {
        let advisory = self.is_advisory(key);
        if self.offline {
            let Some(cache) = &self.cache else {
                return Err(self.offline_error(key, "no cache is available; caching is disabled"));
            };
            let Ok(cache) = cache.lock() else {
                return Err(self.offline_error(key, "the cache lock is poisoned"));
            };
            let ttl = ttl_override.unwrap_or(if advisory {
                ADVISORY_TTL_SECONDS
            } else {
                cache.ttl_seconds()
            });
            if let Ok(Some(body)) = cache.fresh_any_with(key, now, NEGATIVE_TTL_SECONDS)
                && let Some(status) = marker_status(&body)
            {
                return Err(HttpError::Status {
                    status,
                    url: key.to_string(),
                    retry_after: None,
                });
            }
            if let Ok(Some(body)) = cache.fresh_any_with(key, now, ttl) {
                if marker_status(&body).is_some() {
                    return Err(self.offline_error(key, "no cached response"));
                }
                return Ok((body, Source::Fresh));
            }
            return match cache.stale_with_age_any(key, now) {
                Ok(Some((body, age_seconds))) => {
                    if marker_status(&body).is_some() {
                        Err(self.offline_error(key, "no cached response"))
                    } else if advisory && age_seconds > ADVISORY_MAX_STALE_SECONDS {
                        Err(self.offline_error(
                            key,
                            "cached advisory data is older than the offline limit",
                        ))
                    } else {
                        Ok((body, Source::Stale { age_seconds }))
                    }
                }
                Ok(None) => Err(self.offline_error(
                    key,
                    "no cached response; rerun online or import a cache bundle",
                )),
                Err(_) => Err(self.offline_error(key, "could not read the cache")),
            };
        }

        if let Some(cache) = &self.cache
            && let Ok(cache) = cache.lock()
        {
            let ttl = ttl_override.unwrap_or(if advisory {
                ADVISORY_TTL_SECONDS
            } else {
                cache.ttl_seconds()
            });
            if let Ok(Some(body)) = cache.fresh_with(key, now, NEGATIVE_TTL_SECONDS)
                && let Some(status) = marker_status(&body)
            {
                return Err(HttpError::Status {
                    status,
                    url: key.to_string(),
                    retry_after: None,
                });
            }
            if let Ok(Some(body)) = cache.fresh_with(key, now, ttl)
                && marker_status(&body).is_none()
            {
                return Ok((body, Source::Fresh));
            }
            // An expired 404 marker is not a response body; refresh from the
            // network and replace it.
        }

        let mut attempt = 0;
        let result = loop {
            match fetch() {
                Ok(body) => break Ok(body),
                // A long Retry-After cannot be honoured inside the budget;
                // retrying would only waste time before the same failure.
                Err(error) if retry_after_exceeds_budget(error.retry_after()) => break Err(error),
                Err(error)
                    if error.is_transient()
                        && attempt + 1 < max_attempts
                        && self
                            .remaining()
                            .is_none_or(|remaining| !remaining.is_zero()) =>
                {
                    std::thread::sleep(retry_delay_jittered(attempt, error.retry_after()));
                    attempt += 1;
                }
                Err(error) => break Err(error),
            }
        };

        match result {
            Ok(body) => {
                if let Some(cache) = &self.cache
                    && let Ok(cache) = cache.lock()
                {
                    let _ = cache.put(key, &body, now);
                }
                Ok((body, Source::Network))
            }
            Err(error) => {
                // A 404 is an answer, not a failure: remember it so the next run
                // does not re-ask a registry that has already said no.
                if let HttpError::Status { status: 404, .. } = &error
                    && let Some(cache) = &self.cache
                    && let Ok(cache) = cache.lock()
                {
                    let _ = cache.put(key, NOT_FOUND_MARKER, now);
                }
                if error.is_transient()
                    && let Some(cache) = &self.cache
                    && let Ok(cache) = cache.lock()
                    && let Ok(Some((body, age_seconds))) = cache.stale_with_age(key, now)
                {
                    // The negative entry is an answer, not data. It may not be
                    // served as a stale body once its own TTL has passed.
                    if marker_status(&body).is_some() {
                        return Err(error);
                    }
                    if advisory && age_seconds > ADVISORY_MAX_STALE_SECONDS {
                        return Err(error);
                    }
                    return Ok((body, Source::Stale { age_seconds }));
                }
                Err(error)
            }
        }
    }

    fn fetch_get(&self, url: &str) -> Result<String, HttpError> {
        if self.offline {
            return Err(self.offline_error(url, "no cached response"));
        }
        match self.get_request(&self.agent, url).call() {
            Ok(response) => read_response(response, url),
            Err(error) => Err(network_error(error, url)),
        }
    }

    fn fetch_get_with_headers(
        &self,
        url: &str,
        headers: &[(&str, &str)],
    ) -> Result<String, HttpError> {
        if self.offline {
            return Err(self.offline_error(url, "no cached response"));
        }
        let mut request = self.get_request(&self.agent, url);
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        match request.call() {
            Ok(response) => read_response(response, url),
            Err(error) => Err(network_error(error, url)),
        }
    }

    fn fetch_get_with_timeout(&self, url: &str, timeout: Duration) -> Result<String, HttpError> {
        if self.offline {
            return Err(self.offline_error(url, "no cached response"));
        }
        let timeout = self.remaining().map_or(timeout, |left| left.min(timeout));
        let request = self
            .agent
            .get(url)
            .config()
            .timeout_global(Some(timeout))
            .build();
        match request.call() {
            Ok(response) => read_response(response, url),
            Err(error) => Err(network_error(error, url)),
        }
    }

    /// Test-only client with a default resolver, so a local listener can be
    /// used to exercise the deadline without weakening the production path.
    #[cfg(test)]
    pub fn for_test(cache: Option<crate::cache::Cache>) -> Self {
        let config = ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(20)))
            .http_status_as_error(false)
            .user_agent(concat!("dep-vet/", env!("CARGO_PKG_VERSION")))
            .build();
        let agent = ureq::Agent::new_with_config(config);
        Self {
            agent: agent.clone(),
            archive_agent: agent,
            cache: cache.map(Mutex::new),
            policy_error: None,
            advisory_base: String::new(),
            deadline: Mutex::new(None),
            offline: false,
        }
    }

    fn fetch_post(&self, url: &str, body: &serde_json::Value) -> Result<String, HttpError> {
        if self.offline {
            return Err(self.offline_error(url, "no cached response"));
        }
        match self.post_request(url).send_json(body) {
            Ok(response) => read_response(response, url),
            Err(error) => Err(network_error(error, url)),
        }
    }
}

/// Resolve a redirect target and enforce the no-downgrade rule before the
/// URL policy sees it. Relative locations are resolved against the current URL.
pub(crate) fn redirect_target(current: &url::Url, location: &str) -> Result<url::Url, String> {
    let next = current
        .join(location)
        .map_err(|error| format!("invalid redirect location: {error}"))?;
    if current.scheme() == "https" && next.scheme() != "https" {
        return Err("redirect would downgrade https to http".to_string());
    }
    Ok(next)
}

fn status_error(response: ureq::http::Response<ureq::Body>, url: &str) -> HttpError {
    let status = response.status().as_u16();
    let retry_after = response
        .headers()
        .get("retry-after")
        .and_then(|value| value.to_str().ok())
        .and_then(parse_retry_after);
    HttpError::Status {
        status,
        url: url.to_string(),
        retry_after,
    }
}

#[derive(Debug, Clone)]
struct PublicOnlyResolver {
    overrides: crate::netpolicy::Overrides,
}

impl Resolver for PublicOnlyResolver {
    fn resolve(
        &self,
        uri: &ureq::http::Uri,
        config: &ureq::config::Config,
        timeout: NextTimeout,
    ) -> Result<ResolvedSocketAddrs, ureq::Error> {
        let addresses = DefaultResolver::default().resolve(uri, config, timeout)?;
        let host = uri
            .host()
            .ok_or_else(|| ureq::Error::BadUri("URL has no host".to_string()))?;
        let port = uri
            .port_u16()
            .or_else(|| match uri.scheme_str() {
                Some("https") => Some(443),
                Some("http") => Some(80),
                _ => None,
            })
            .ok_or_else(|| ureq::Error::BadUri("URL has no port".to_string()))?;
        let filtered = crate::netpolicy::filter_resolved_addresses(
            host,
            port,
            addresses.iter().map(|address| address.ip()),
            &self.overrides,
        )
        .map_err(|error| {
            ureq::Error::Io(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                error.to_string(),
            ))
        })?;
        let mut out = self.empty();
        for address in filtered {
            out.push(address);
        }
        Ok(out)
    }
}

fn network_error(error: ureq::Error, url: &str) -> HttpError {
    let raw = error.to_string();
    let cleaned = without_os_error(&raw);
    let cause = transport_cause(&error).or_else(|| cause_from_text(&raw));
    let message = match cause {
        Some(cause) => format!("{cause}: {cleaned}"),
        None => cleaned,
    };
    HttpError::Network {
        url: url.to_string(),
        message,
    }
}

/// `(... os error 111)` is an errno, not a cause. Keep the readable part.
fn without_os_error(raw: &str) -> String {
    match raw.find(" (os error") {
        Some(index) => raw[..index].to_string(),
        None => raw.to_string(),
    }
}

/// ureq does not always expose its io error through `source()`; its message
/// still names the cause.
fn cause_from_text(raw: &str) -> Option<&'static str> {
    let lower = raw.to_ascii_lowercase();
    if lower.contains("connection refused") || lower.contains("actively refused") {
        Some("connection refused (the host is not listening)")
    } else if lower.contains("connection reset") {
        Some("connection reset")
    } else if lower.contains("timed out") {
        Some("connection timed out")
    } else if lower.contains("failed to lookup")
        || lower.contains("no such host")
        || lower.contains("unknown host")
    {
        Some("host not found")
    } else {
        None
    }
}

/// Turn the kernel's errno into a cause a user can act on.
fn transport_cause(error: &ureq::Error) -> Option<&'static str> {
    let mut source: Option<&(dyn std::error::Error + 'static)> = Some(error);
    while let Some(current) = source {
        if let Some(io) = current.downcast_ref::<std::io::Error>() {
            return match io.kind() {
                std::io::ErrorKind::ConnectionRefused => Some("connection refused"),
                std::io::ErrorKind::ConnectionReset => Some("connection reset"),
                std::io::ErrorKind::ConnectionAborted => Some("connection aborted"),
                std::io::ErrorKind::TimedOut => Some("connection timed out"),
                std::io::ErrorKind::NotFound => Some("host not found"),
                _ => None,
            };
        }
        source = current.source();
    }
    None
}

fn read_response(
    mut response: ureq::http::Response<ureq::Body>,
    url: &str,
) -> Result<String, HttpError> {
    let status = response.status().as_u16();
    if !(200..300).contains(&status) {
        let retry_after = response
            .headers()
            .get("retry-after")
            .and_then(|value| value.to_str().ok())
            .and_then(parse_retry_after);
        return Err(HttpError::Status {
            status,
            url: url.to_string(),
            retry_after,
        });
    }
    read_body(&mut response, url)
}

fn advisory_base_from_env() -> String {
    crate::settings::get()
        .var("DEPVET_OSV_BASE")
        .unwrap_or_else(|| "https://api.osv.dev".to_string())
}

impl HttpClient {
    fn is_advisory(&self, key: &str) -> bool {
        key.contains(self.advisory_base.trim_end_matches('/'))
    }
}

fn parse_retry_after(value: &str) -> Option<u64> {
    value.trim().parse::<u64>().ok()
}

/// Bounded exponential backoff. A server-provided Retry-After wins, capped so
/// one registry cannot stall a whole audit.
/// Same policy, with jitter so parallel clients do not retry in lockstep.
pub(crate) fn retry_delay_jittered(attempt: u32, retry_after: Option<u64>) -> Duration {
    let base = retry_delay(attempt, retry_after);
    let jitter = u64::from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|elapsed| elapsed.subsec_nanos() % 100)
            .unwrap_or(0),
    );
    base + Duration::from_millis(jitter)
}

/// A server asking for longer than we are willing to wait is not worth a
/// retry: waiting 5 s against a 60 s Retry-After just burns the attempt
/// budget and ends as "could not check" anyway. Report it immediately.
pub(crate) fn retry_after_exceeds_budget(retry_after: Option<u64>) -> bool {
    retry_after.is_some_and(|seconds| seconds > RETRY_CAP_SECONDS)
}

fn retry_delay(attempt: u32, retry_after: Option<u64>) -> Duration {
    if let Some(seconds) = retry_after {
        return Duration::from_secs(seconds.min(RETRY_CAP_SECONDS));
    }
    let factor = 1_u64 << attempt.min(5);
    let millis = (RETRY_BASE_MS * factor).min(RETRY_CAP_SECONDS * 1000);
    Duration::from_millis(millis)
}

fn read_body(
    response: &mut ureq::http::Response<ureq::Body>,
    url: &str,
) -> Result<String, HttpError> {
    response
        .body_mut()
        .with_config()
        .limit(MAX_BODY_BYTES)
        .read_to_string()
        .map_err(|error| HttpError::Network {
            url: url.to_string(),
            message: error.to_string(),
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cache(ttl: i64) -> (tempfile::TempDir, Cache) {
        let directory = tempfile::tempdir().unwrap();
        let cache = Cache::open(directory.path().join("cache.db"), ttl).unwrap();
        (directory, cache)
    }

    fn network_error() -> HttpError {
        HttpError::Network {
            url: "https://example.test/x".to_string(),
            message: "offline".to_string(),
        }
    }

    #[test]
    fn a_rate_limit_names_the_wait() {
        let error = HttpError::Status {
            status: 429,
            url: "https://registry.npmjs.org/x".to_string(),
            retry_after: Some(7),
        };
        let message = error.to_string();
        assert!(message.contains("HTTP 429"), "{message}");
        assert!(message.contains("retry after 7s"), "{message}");
    }

    #[test]
    fn an_explicit_ttl_and_attempt_budget_are_honoured() {
        let (_directory, cache) = cache(60);
        let client = HttpClient::for_test(Some(cache));
        let mut calls = 0;
        let fetch = |calls: &mut usize| {
            *calls += 1;
            Ok(format!("body{calls}"))
        };

        let (first, _) = client
            .cached_with_ttl_attempts("k", Some(3600), 1, 1000, || fetch(&mut calls))
            .unwrap();
        assert_eq!(first, "body1");
        let (second, _) = client
            .cached_with_ttl_attempts("k", Some(3600), 1, 1000 + 3599, || fetch(&mut calls))
            .unwrap();
        assert_eq!(second, "body1", "inside the TTL must come from cache");
        let (third, _) = client
            .cached_with_ttl_attempts("k", Some(3600), 1, 1000 + 3600, || fetch(&mut calls))
            .unwrap();
        assert_eq!(third, "body2", "at the TTL boundary it refetches");
        assert_eq!(calls, 2);
    }

    #[test]
    fn one_attempt_means_one_attempt() {
        let client = HttpClient::for_test(None);
        let mut calls = 0;
        let result = client.cached_with_ttl_attempts("k", Some(60), 1, 1000, || {
            calls += 1;
            Err(network_error())
        });
        assert!(result.is_err());
        assert_eq!(calls, 1);
    }

    #[test]
    fn negative_cache_markers_expire_on_their_own_window() {
        let (_directory, cache) = cache(60);
        let client = HttpClient::for_test(Some(cache));
        let now = 1_000;
        client.put_marker_at("update-hint-failed", now);
        assert!(client.has_marker_at("update-hint-failed", 6 * 3600, now));
        assert!(client.has_marker_at("update-hint-failed", 6 * 3600, now + 6 * 3600 - 1));
        assert!(!client.has_marker_at("update-hint-failed", 6 * 3600, now + 6 * 3600));
        assert!(!client.has_marker_at("other", 6 * 3600, now));
    }

    #[test]
    fn an_expired_deadline_does_not_retry_or_sleep() {
        use std::time::Instant;

        let client = HttpClient::for_test(None);
        client.start_deadline(Duration::ZERO);
        let mut calls = 0;
        let start = Instant::now();
        let result = client.cached_with_ttl_attempts("k", Some(60), 3, 1000, || {
            calls += 1;
            Err(network_error())
        });
        assert!(result.is_err());
        assert_eq!(calls, 1, "an expired deadline must not retry");
        assert!(
            start.elapsed() < Duration::from_millis(100),
            "an expired deadline must not sleep: {:?}",
            start.elapsed()
        );
    }

    #[test]
    fn a_hanging_server_hits_the_deadline_after_one_attempt() {
        use std::net::TcpListener;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::thread;
        use std::time::{Duration, Instant};

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let accepts = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&accepts);
        thread::spawn(move || {
            if let Ok(stream) = listener.accept() {
                counter.fetch_add(1, Ordering::SeqCst);
                thread::sleep(Duration::from_secs(10));
                drop(stream);
            }
        });
        let client = HttpClient::for_test(None);
        let start = Instant::now();
        let result = client.get_with_deadline_at(
            &format!("http://{address}/hang"),
            3600,
            Duration::from_secs(2),
            1000,
        );
        assert!(result.is_err());
        assert!(
            start.elapsed() < Duration::from_secs(3),
            "deadline exceeded: {:?}",
            start.elapsed()
        );
        assert_eq!(accepts.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn a_started_deadline_caps_every_request_without_restarting() {
        use std::net::TcpListener;
        use std::thread;
        use std::time::{Duration, Instant};

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else { break };
                thread::sleep(Duration::from_secs(5));
                drop(stream);
            }
        });
        let client = HttpClient::for_test(None);
        client.start_deadline(Duration::from_secs(1));
        let start = Instant::now();
        assert!(
            client.get(&format!("http://{address}/hang")).is_err(),
            "the hanging request must time out"
        );
        assert!(
            start.elapsed() < Duration::from_secs(3),
            "the budget restarted: {:?}",
            start.elapsed()
        );
    }

    #[test]
    fn redirects_cannot_downgrade_https_or_escape_relative_locations() {
        let current = url::Url::parse("https://registry.npmjs.org/lib.tgz").unwrap();
        assert!(redirect_target(&current, "http://registry.npmjs.org/lib.tgz").is_err());
        assert_eq!(
            redirect_target(&current, "/other.tgz").unwrap().as_str(),
            "https://registry.npmjs.org/other.tgz"
        );
        assert_eq!(
            redirect_target(&current, "../x.tgz").unwrap().as_str(),
            "https://registry.npmjs.org/x.tgz"
        );
    }

    #[test]
    fn redirect_hops_revalidate_private_and_untrusted_hosts() {
        let current = url::Url::parse("https://registry.npmjs.org/lib.tgz").unwrap();
        let private = redirect_target(&current, "https://127.0.0.1/evil.tgz").unwrap();
        assert!(matches!(
            crate::netpolicy::validate_archive_url(
                crate::model::Ecosystem::Npm,
                private.as_str(),
                None
            ),
            Err(crate::netpolicy::PolicyError::Address(_))
        ));
        let untrusted = redirect_target(&current, "https://evil.example/evil.tgz").unwrap();
        assert!(matches!(
            crate::netpolicy::validate_archive_url(
                crate::model::Ecosystem::Npm,
                untrusted.as_str(),
                None
            ),
            Err(crate::netpolicy::PolicyError::Untrusted { .. })
        ));
        let public = redirect_target(&current, "/other.tgz").unwrap();
        assert!(
            crate::netpolicy::validate_archive_url(
                crate::model::Ecosystem::Npm,
                public.as_str(),
                None
            )
            .is_ok()
        );
    }

    #[test]
    fn bearer_token_never_enters_cache_keys_or_error_text() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::thread;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let seen = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&seen);
        let server = thread::spawn(move || {
            for _ in 0..2 {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                let mut buffer = [0u8; 4096];
                let _ = stream.read(&mut buffer);
                let index = counter.fetch_add(1, Ordering::SeqCst);
                let response = if index == 0 {
                    "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                } else {
                    "HTTP/1.1 404 Not Found\r\nContent-Length: 4\r\nConnection: close\r\n\r\nnope"
                };
                let _ = stream.write_all(response.as_bytes());
                let _ = stream.flush();
            }
        });

        let (_directory, cache) = cache(60);
        let client = HttpClient::for_test(Some(cache));
        let url = format!("http://{address}/packument");
        client.get_with_token(&url, Some("s3cret-token")).unwrap();
        let error = client
            .get_with_token(&format!("http://{address}/missing"), Some("s3cret-token"))
            .unwrap_err();
        assert!(!error.to_string().contains("s3cret-token"), "{error}");
        server.join().unwrap();
        assert_eq!(seen.load(Ordering::SeqCst), 2);

        let cache = client.cache.as_ref().unwrap().lock().unwrap();
        let entries = cache.entries().unwrap();
        assert!(!entries.is_empty());
        for entry in entries {
            assert!(!entry.key.contains("s3cret-token"), "{}", entry.key);
            assert!(!entry.body.contains("s3cret-token"), "{}", entry.body);
        }
    }

    #[test]
    fn offline_serves_cached_fresh_and_stale_without_network() {
        let (_directory, cache) = cache(60);
        cache.put("fresh", "cached", now_seconds()).unwrap();
        cache
            .put("stale", "old-body", now_seconds() - 3600)
            .unwrap();
        let http = HttpClient::with_cache(Some(cache)).with_offline(true);

        let (body, source) = http
            .cached("fresh", || panic!("offline must not fetch"))
            .unwrap();
        assert_eq!(body, "cached");
        assert_eq!(source, Source::Fresh);

        let (body, source) = http
            .cached("stale", || panic!("offline must not fetch"))
            .unwrap();
        assert_eq!(body, "old-body");
        assert!(matches!(source, Source::Stale { age_seconds } if age_seconds >= 3590));
    }

    #[test]
    fn offline_cache_miss_is_an_error_and_never_fetches() {
        let (_directory, cache) = cache(60);
        let http = HttpClient::with_cache(Some(cache)).with_offline(true);
        let error = http
            .cached("missing", || panic!("offline must not fetch"))
            .unwrap_err();
        assert!(matches!(error, HttpError::Offline { .. }), "{error:?}");
        assert!(error.to_string().contains("offline"), "{error}");

        let no_cache = HttpClient::with_cache(None).with_offline(true);
        let error = no_cache
            .cached("missing", || panic!("offline must not fetch"))
            .unwrap_err();
        assert!(error.to_string().contains("caching is disabled"), "{error}");
    }

    #[test]
    fn offline_refuses_a_stale_advisory_past_the_cap() {
        let (_directory, cache) = cache(60);
        cache
            .put(
                advisory_key(),
                "old",
                now_seconds() - ADVISORY_MAX_STALE_SECONDS - 10,
            )
            .unwrap();
        let http = HttpClient::with_cache(Some(cache)).with_offline(true);
        let error = http
            .cached(advisory_key(), || panic!("offline must not fetch"))
            .unwrap_err();
        assert!(
            error.to_string().contains("older than the offline limit"),
            "{error}"
        );
    }

    #[test]
    fn offline_blocks_paths_that_bypass_the_response_cache() {
        let http = HttpClient::with_cache(None).with_offline(true);
        assert!(matches!(
            http.get_uncached("https://example.test/x"),
            Err(HttpError::Offline { .. })
        ));
        assert!(matches!(
            http.get_raw(crate::model::Ecosystem::Npm, "https://example.test/x.tgz"),
            Err(HttpError::Offline { .. })
        ));
        assert!(matches!(
            http.get("https://example.test/x"),
            Err(HttpError::Offline { .. })
        ));
        assert!(matches!(
            http.get_with_headers("https://example.test/x", &[("Authorization", "x")]),
            Err(HttpError::Offline { .. })
        ));
        assert!(matches!(
            http.get_trusted(crate::model::Ecosystem::Npm, "https://example.test/x"),
            Err(HttpError::Offline { .. })
        ));
        assert!(matches!(
            http.head_trusted(crate::model::Ecosystem::Npm, "https://example.test/x"),
            Err(HttpError::Offline { .. })
        ));
        assert!(matches!(
            http.post_json_with_source("https://example.test/x", &serde_json::json!({})),
            Err(HttpError::Offline { .. })
        ));
    }

    #[test]
    fn an_expired_404_marker_is_not_served_as_a_body() {
        let (_directory, cache) = cache(3600);
        cache
            .put(
                "k",
                NOT_FOUND_MARKER,
                now_seconds() - NEGATIVE_TTL_SECONDS - 10,
            )
            .unwrap();
        let http = HttpClient::with_cache(Some(cache));
        let (body, source) = http.cached("k", || Ok("fresh-body".to_string())).unwrap();
        assert_eq!(body, "fresh-body");
        assert_eq!(source, Source::Network);
    }

    #[test]
    fn offline_treats_an_expired_404_marker_as_missing() {
        let (_directory, cache) = cache(3600);
        cache
            .put(
                "k",
                NOT_FOUND_MARKER,
                now_seconds() - NEGATIVE_TTL_SECONDS - 10,
            )
            .unwrap();
        let http = HttpClient::with_cache(Some(cache)).with_offline(true);
        let error = http
            .cached("k", || panic!("offline must not fetch"))
            .unwrap_err();
        assert!(matches!(error, HttpError::Offline { .. }), "{error:?}");
    }

    #[test]
    fn fresh_cache_entry_skips_the_network() {
        let (_directory, cache) = cache(60);
        cache.put("k", "cached", now_seconds()).unwrap();
        let http = HttpClient::with_cache(Some(cache));

        let body = http
            .cached("k", || panic!("network must not be used on a cache hit"))
            .unwrap();
        assert_eq!(body.0, "cached");
        assert_eq!(body.1, Source::Fresh);
    }

    #[test]
    fn network_failure_falls_back_to_stale_cache() {
        let (_directory, cache) = cache(60);
        cache.put("k", "stale", now_seconds() - 3600).unwrap();
        let http = HttpClient::with_cache(Some(cache));

        let (body, source) = http.cached("k", || Err(network_error())).unwrap();
        assert_eq!(body, "stale");
        assert!(matches!(source, Source::Stale { .. }));
    }

    #[test]
    fn server_error_falls_back_to_stale_cache() {
        let (_directory, cache) = cache(60);
        cache.put("k", "stale", now_seconds() - 3600).unwrap();
        let http = HttpClient::with_cache(Some(cache));

        let body = http
            .cached("k", || {
                Err(HttpError::Status {
                    status: 503,
                    url: "https://example.test/x".to_string(),
                    retry_after: None,
                })
            })
            .unwrap();
        assert_eq!(body.0, "stale");
    }

    #[test]
    fn rate_limited_falls_back_to_stale_cache() {
        let (_directory, cache) = cache(60);
        cache.put("k", "stale", now_seconds() - 3600).unwrap();
        let http = HttpClient::with_cache(Some(cache));

        let body = http
            .cached("k", || {
                Err(HttpError::Status {
                    status: 429,
                    url: "https://example.test/x".to_string(),
                    retry_after: None,
                })
            })
            .unwrap();
        assert_eq!(body.0, "stale");
    }

    fn advisory_key() -> &'static str {
        "POST https://api.osv.dev/v1/querybatch\n{\"queries\":[]}"
    }

    #[test]
    fn detail_gets_report_their_source_too() {
        let (_directory, cache) = cache(60);
        cache.put("k", "cached", now_seconds()).unwrap();
        let http = HttpClient::with_cache(Some(cache));
        let (body, source) = http.get_with_source("k").unwrap();
        assert_eq!(body, "cached");
        assert_eq!(source, Source::Fresh);
    }

    #[test]
    fn a_two_hour_old_advisory_is_served_and_labelled_stale() {
        let (_directory, cache) = cache(60);
        cache
            .put(advisory_key(), "old-advisories", now_seconds() - 2 * 3600)
            .unwrap();
        let http = HttpClient::with_cache(Some(cache));

        let (body, source) = http
            .cached(advisory_key(), || Err(network_error()))
            .unwrap();
        assert_eq!(body, "old-advisories");
        match source {
            Source::Stale { age_seconds } => {
                assert!((7100..=7300).contains(&age_seconds), "{age_seconds}")
            }
            other => panic!("expected stale, got {other:?}"),
        }
    }

    #[test]
    fn a_three_day_old_advisory_is_refused() {
        let (_directory, cache) = cache(60);
        cache
            .put(advisory_key(), "ancient", now_seconds() - 3 * 24 * 3600)
            .unwrap();
        let http = HttpClient::with_cache(Some(cache));

        assert!(
            http.cached(advisory_key(), || Err(network_error()))
                .is_err()
        );
    }

    #[test]
    fn a_configured_osv_base_gets_the_advisory_policy() {
        let (_first, store) = cache(60);
        let key = "POST https://osv.test/v1/querybatch\n{}";
        store
            .put(key, "ancient", now_seconds() - 25 * 3600)
            .unwrap();
        let http = HttpClient::with_cache_and_base(Some(store), "https://osv.test".to_string());

        // Past 24h the advisory stale cap applies: refused, not served.
        assert!(http.cached(key, || Err(network_error())).is_err());

        // Six minutes old is past the five-minute advisory TTL: the network is
        // consulted even though the general TTL would still consider it fresh.
        let (_second, store) = cache(3600);
        store.put(key, "cached", now_seconds() - 360).unwrap();
        let http = HttpClient::with_cache_and_base(Some(store), "https://osv.test".to_string());
        let (body, source) = http.cached(key, || Ok("network".to_string())).unwrap();
        assert_eq!(body, "network");
        assert_eq!(source, Source::Network);
    }

    #[test]
    fn not_found_does_not_use_a_stale_entry() {
        let (_directory, cache) = cache(60);
        cache.put("k", "stale", now_seconds() - 3600).unwrap();
        let http = HttpClient::with_cache(Some(cache));

        let error = http
            .cached("k", || {
                Err(HttpError::Status {
                    status: 404,
                    url: "https://example.test/x".to_string(),
                    retry_after: None,
                })
            })
            .unwrap_err();
        assert!(matches!(error, HttpError::Status { status: 404, .. }));
    }

    #[test]
    fn a_network_error_is_retried_once() {
        let http = HttpClient::with_cache(None);
        let mut attempts = 0;

        let body = http
            .cached("k", || {
                attempts += 1;
                if attempts == 1 {
                    Err(network_error())
                } else {
                    Ok("recovered".to_string())
                }
            })
            .unwrap();

        assert_eq!(body.0, "recovered");
        assert_eq!(body.1, Source::Network);
        assert_eq!(attempts, 2);
    }

    #[test]
    fn a_network_error_retries_up_to_the_cap() {
        let http = HttpClient::with_cache(None);
        let mut attempts = 0;

        let error = http
            .cached("k", || {
                attempts += 1;
                Err(network_error())
            })
            .unwrap_err();

        assert!(matches!(error, HttpError::Network { .. }));
        assert_eq!(attempts, MAX_ATTEMPTS);
    }

    #[test]
    fn not_found_is_not_retried() {
        let http = HttpClient::with_cache(None);
        let mut attempts = 0;

        let _ = http.cached("k", || {
            attempts += 1;
            Err(HttpError::Status {
                status: 404,
                url: "https://example.test/x".to_string(),
                retry_after: None,
            })
        });

        assert_eq!(attempts, 1);
    }

    #[test]
    fn advisories_go_stale_five_minutes_after_fetch() {
        let (_directory, cache) = cache(86_400);
        let http = HttpClient::with_cache(Some(cache));
        let key = "https://api.osv.dev/v1/querybatch";
        let mut calls = 0;

        let first = http
            .cached(key, || {
                calls += 1;
                Ok("live".to_string())
            })
            .unwrap();
        assert_eq!(first.0, "live");
        assert_eq!(first.1, Source::Network);

        {
            let cache = http.cache.as_ref().unwrap().lock().unwrap();
            cache.put(key, "old", now_seconds() - 600).unwrap();
        }
        let again = http
            .cached(key, || {
                calls += 1;
                Ok("refetched".to_string())
            })
            .unwrap();
        assert_eq!(again.0, "refetched");
        assert_eq!(calls, 2);
    }

    #[test]
    fn metadata_keeps_the_default_ttl() {
        let (_directory, cache) = cache(86_400);
        cache
            .put(
                "https://registry.npmjs.org/x",
                "cached",
                now_seconds() - 600,
            )
            .unwrap();
        let http = HttpClient::with_cache(Some(cache));
        let body = http
            .cached("https://registry.npmjs.org/x", || {
                panic!("metadata should still be fresh")
            })
            .unwrap();
        assert_eq!(body.0, "cached");
        assert_eq!(body.1, Source::Fresh);
    }

    #[test]
    fn backoff_grows_and_honours_retry_after() {
        assert_eq!(retry_delay(0, None), Duration::from_millis(150));
        assert_eq!(retry_delay(1, None), Duration::from_millis(300));
        assert_eq!(retry_delay(10, None), Duration::from_millis(4800));
        assert_eq!(retry_delay(0, Some(2)), Duration::from_secs(2));
        assert_eq!(retry_delay(0, Some(99)), Duration::from_secs(5));
        assert_eq!(parse_retry_after("3"), Some(3));
        assert_eq!(parse_retry_after("Wed, 21 Oct 2026 07:28:00 GMT"), None);
    }

    #[test]
    fn a_long_retry_after_is_not_retried_inside_the_budget() {
        // crates.io answers 429 with Retry-After: 60. Waiting 5 s three times
        // cannot satisfy it, so the first response is final.
        assert!(retry_after_exceeds_budget(Some(60)));
        assert!(retry_after_exceeds_budget(Some(6)));
        assert!(!retry_after_exceeds_budget(Some(5)));
        assert!(!retry_after_exceeds_budget(Some(1)));
        assert!(!retry_after_exceeds_budget(None));
    }

    #[test]
    fn a_cached_404_comes_back_as_a_failure_not_an_empty_body() {
        let (_directory, cache) = cache(60);
        let http = HttpClient::with_cache(Some(cache));
        let mut attempts = 0;
        let key = "https://example.invalid/missing";
        // First call: the fetch reports 404 and must be remembered.
        let first = http.cached(key, || {
            attempts += 1;
            Err(HttpError::Status {
                status: 404,
                url: key.to_string(),
                retry_after: None,
            })
        });
        assert!(matches!(first, Err(HttpError::Status { status: 404, .. })));
        // Second call: no network at all, still a 404 rather than "".
        let second = http.cached(key, || {
            attempts += 1;
            Ok("should not be fetched".to_string())
        });
        assert!(
            matches!(second, Err(HttpError::Status { status: 404, .. })),
            "cached 404 must not become a successful body: {second:?}"
        );
        assert_eq!(attempts, 1, "the negative answer must skip the network");
    }

    /// The 404 marker lives in the same cache as real bodies. Once the
    /// negative TTL expired, a transient failure handed the marker back as
    /// "stale data" and the caller treated it as a body.
    #[test]
    fn a_cached_404_is_not_served_as_stale_data() {
        let (_directory, cache) = cache(60);
        let http = HttpClient::with_cache(Some(cache));
        let key = "https://example.invalid/missing";
        let first = http.cached_with_ttl_attempts(key, None, 1, 1_000, || {
            Err(HttpError::Status {
                status: 404,
                url: key.to_string(),
                retry_after: None,
            })
        });
        assert!(matches!(first, Err(HttpError::Status { status: 404, .. })));
        // 400 s later the negative entry has expired and the refresh fails.
        let second = http.cached_with_ttl_attempts(key, None, 1, 1_400, || Err(network_error()));
        assert!(
            second.is_err(),
            "a cached 404 must never return as stale data: {second:?}"
        );
    }

    /// Windows words a refusal differently; the cause must still read as one.
    #[test]
    fn windows_refusal_text_is_a_connection_refusal() {
        let raw = "io: No connection could be made because the target machine actively refused it.";
        assert_eq!(
            cause_from_text(raw),
            Some("connection refused (the host is not listening)")
        );
        assert_eq!(
            cause_from_text("io: failed to lookup address information: No such host is known"),
            Some("host not found")
        );
    }

    #[test]
    fn a_marker_body_reports_the_cached_404() {
        assert_eq!(marker_status(NOT_FOUND_MARKER), Some(404));
        assert_eq!(marker_status("{}"), None);
        assert_eq!(marker_status(""), None);
    }

    #[test]
    fn a_successful_retry_is_cached() {
        let (_directory, cache) = cache(60);
        let http = HttpClient::with_cache(Some(cache));
        let mut attempts = 0;

        let body = http
            .cached("k", || {
                attempts += 1;
                if attempts == 1 {
                    Err(network_error())
                } else {
                    Ok("recovered".to_string())
                }
            })
            .unwrap();
        assert_eq!(body.0, "recovered");

        let again = http
            .cached("k", || panic!("the retried body should be cached"))
            .unwrap();
        assert_eq!(again.0, "recovered");
    }

    #[test]
    fn without_cache_every_call_fetches() {
        let http = HttpClient::with_cache(None);
        let body = http.cached("k", || Ok("fresh".to_string())).unwrap();
        assert_eq!(body.0, "fresh");
        assert_eq!(body.1, Source::Network);
    }

    #[test]
    fn successful_fetch_is_written_to_the_cache() {
        let (_directory, cache) = cache(60);
        let http = HttpClient::with_cache(Some(cache));

        let body = http.cached("k", || Ok("network".to_string())).unwrap();
        assert_eq!(body.0, "network");
        let again = http
            .cached("k", || panic!("second read should be cached"))
            .unwrap();
        assert_eq!(again.0, "network");
    }

    fn pem_block(base64: &str) -> String {
        format!("-----BEGIN CERTIFICATE-----\n{base64}\n-----END CERTIFICATE-----\n")
    }

    #[test]
    fn the_explicit_bundle_wins_over_the_fallback_variable() {
        let source = TrustSource::from_values(
            Some("/etc/corp/ca.pem".to_string()),
            Some("/etc/ssl/certs/ca-bundle.crt".to_string()),
        );
        assert_eq!(source, TrustSource::Explicit("/etc/corp/ca.pem".into()));
    }

    #[test]
    fn ssl_cert_file_is_used_when_no_explicit_bundle_is_set() {
        let source =
            TrustSource::from_values(None, Some("/etc/ssl/certs/ca-bundle.crt".to_string()));
        assert_eq!(
            source,
            TrustSource::SslCertFile("/etc/ssl/certs/ca-bundle.crt".into())
        );
    }

    #[test]
    fn an_empty_environment_value_is_not_a_bundle() {
        let source = TrustSource::from_values(Some("  ".to_string()), Some(String::new()));
        assert_eq!(source, TrustSource::PlatformVerifier);
    }

    #[test]
    fn a_pem_bundle_yields_one_root_per_certificate() {
        let pem = format!("{}{}", pem_block("Y2VydC1vbmU="), pem_block("Y2VydC10d28="));
        let roots = roots_from_pem(pem.as_bytes()).unwrap();
        match roots {
            RootCerts::Specific(certificates) => assert_eq!(certificates.len(), 2),
            other => panic!("expected specific roots, got {other:?}"),
        }
    }

    /// A bundle that cannot be loaded must leave the client trusting nothing:
    /// falling back to the bundled roots is the failure the variable exists to
    /// fix, and one forgotten `guard()` would then trust them silently.
    #[test]
    fn a_broken_bundle_leaves_no_trusted_roots() {
        let source = TrustSource::Explicit("/nonexistent/ca-bundle.pem".to_string());
        let (tls, error) = source.tls_config();
        assert!(error.is_some_and(|message| message.contains("DEPVET_CA_BUNDLE")));
        match tls.root_certs() {
            RootCerts::Specific(certificates) => {
                assert!(certificates.is_empty(), "{certificates:?}")
            }
            other => panic!("a broken bundle must not fall back to {other:?}"),
        }
    }

    #[test]
    fn a_bundle_without_a_certificate_is_an_error() {
        let error = roots_from_pem(b"not a certificate").unwrap_err();
        assert!(error.contains("no CERTIFICATE"), "{error}");
    }

    #[test]
    fn error_without_cache_stays_an_error() {
        let http = HttpClient::with_cache(None);
        let error = http.cached("k", || Err(network_error())).unwrap_err();
        assert!(matches!(error, HttpError::Network { .. }));
    }
}

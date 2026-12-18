//! Outbound URL policy: what dep-vet is willing to fetch.
//!
//! Registry JSON is untrusted. Archive and provenance URLs from it are only
//! fetched after an https/host/address check, and every DNS answer is filtered
//! before a connection is made. Dev registry overrides are gated explicitly.

use std::net::{IpAddr, SocketAddr};

use url::Url;

use crate::model::Ecosystem;

#[derive(Debug, PartialEq, Eq)]
pub enum PolicyError {
    Invalid(String),
    Scheme(String),
    UserInfo(String),
    Port(String),
    HostEncoding(String),
    Address(String),
    Untrusted {
        ecosystem: &'static str,
        host: String,
    },
    ComposerHost(String),
    ComposerHostOutside(String),
    ComposerSourceMismatch {
        dist: String,
        source_host: String,
    },
    ComposerRepo(String),
    OverrideGate(String),
    OverrideInvalid(String),
    NoPublicAddress(String),
}

/// Never echo credentials embedded in a URL or an environment value. The
/// authority is kept so the user can see which host was refused.
pub(crate) fn redact_userinfo(raw: &str) -> String {
    if let Ok(url) = Url::parse(raw)
        && (!url.username().is_empty() || url.password().is_some())
    {
        let mut copy = url;
        let _ = copy.set_username("");
        let _ = copy.set_password(None);
        return copy.to_string();
    }
    // An unparseable authority (for example `https://user:pass@/x`) still has
    // a visible userinfo section to remove.
    if let Some((scheme, rest)) = raw.split_once("://") {
        let end = rest.find('/').unwrap_or(rest.len());
        if let Some((_, host)) = rest[..end].rsplit_once('@') {
            return format!("{scheme}://{host}{}", &rest[end..]);
        }
    }
    raw.to_string()
}

impl std::fmt::Display for PolicyError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid(value) => {
                write!(formatter, "URL is not valid: {}", redact_userinfo(value))
            }
            Self::Scheme(value) => {
                write!(formatter, "URL must use https: {}", redact_userinfo(value))
            }
            Self::UserInfo(value) => write!(
                formatter,
                "URL must not contain credentials: {}",
                redact_userinfo(value)
            ),
            Self::Port(value) => write!(
                formatter,
                "URL uses a port that is not allowed: {}",
                redact_userinfo(value)
            ),
            Self::HostEncoding(value) => write!(
                formatter,
                "URL host is not ASCII or punycode: {}",
                redact_userinfo(value)
            ),
            Self::Address(value) => write!(
                formatter,
                "URL resolves to a non-public address: {}",
                redact_userinfo(value)
            ),
            Self::Untrusted { ecosystem, host } => {
                write!(
                    formatter,
                    "archive host not trusted for {ecosystem}: {host}"
                )
            }
            Self::ComposerHost(value) => write!(
                formatter,
                "dist host not declared by package metadata: {}",
                redact_userinfo(value)
            ),
            Self::ComposerHostOutside(value) => write!(
                formatter,
                "Composer dist hosted outside known code hosts: {}",
                redact_userinfo(value)
            ),
            Self::ComposerSourceMismatch { dist, source_host } => write!(
                formatter,
                "Composer dist host {dist} does not match source host {source_host}"
            ),
            Self::ComposerRepo(value) => write!(
                formatter,
                "dist URL repository does not match package metadata: {}",
                redact_userinfo(value)
            ),
            Self::OverrideGate(value) => write!(
                formatter,
                "dev registry overrides require DEPVET_ALLOW_INSECURE_BASES=1: {}",
                redact_userinfo(value)
            ),
            Self::OverrideInvalid(value) => write!(
                formatter,
                "dev registry override is not a valid http(s) URL: {}",
                redact_userinfo(value)
            ),
            Self::NoPublicAddress(value) => write!(
                formatter,
                "no public address remains for {}",
                redact_userinfo(value)
            ),
        }
    }
}

impl std::error::Error for PolicyError {}

/// Explicitly enabled development overrides. Production runs have this empty.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Overrides {
    pub active: bool,
    pub bases: Vec<String>,
    /// Registry base URLs from configuration. A route the user (or the base
    /// revision of a repository) declared is allowed to resolve to a private
    /// address, because that is what an internal registry is. Everything else,
    /// including archives and provenance, stays public-only.
    pub configured: Vec<String>,
}

impl Overrides {
    pub fn from_env() -> Self {
        let settings = crate::settings::get();
        let active = settings.allow_insecure_bases;
        let bases = settings
            .vars()
            .filter(|(key, _)| key.starts_with("DEPVET_") && key.ends_with("_BASE"))
            .map(|(_, value)| value)
            .collect();
        Self {
            active,
            bases,
            configured: Vec::new(),
        }
    }

    fn parsed(&self) -> impl Iterator<Item = Url> + '_ {
        self.bases.iter().filter_map(|base| Url::parse(base).ok())
    }

    /// Permits exact host:port declared as a registry route, without the
    /// development gate. Only routing uses this; the gate still governs
    /// `DEPVET_*_BASE`.
    pub fn permits_configured(&self, host: &str, port: Option<u16>) -> bool {
        self.configured.iter().any(|base| {
            Url::parse(base).ok().is_some_and(|parsed| {
                parsed
                    .host_str()
                    .is_some_and(|allowed| allowed.eq_ignore_ascii_case(host))
                    && parsed.port_or_known_default() == port
            })
        })
    }

    fn allows(&self, url: &Url) -> bool {
        if !self.active {
            return false;
        }
        let Some(host) = url.host_str() else {
            return false;
        };
        let port = url.port_or_known_default();
        self.parsed().any(|base| {
            base.host_str().is_some_and(|allowed| {
                allowed.eq_ignore_ascii_case(host) && base.port_or_known_default() == port
            })
        })
    }
}

fn allowed_host(host: &str, allowed: &str) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    let allowed = allowed.to_ascii_lowercase();
    host == allowed || host.ends_with(&format!(".{allowed}"))
}

fn allowed_hosts(ecosystem: Ecosystem) -> &'static [&'static str] {
    match ecosystem {
        Ecosystem::Npm => &["registry.npmjs.org"],
        Ecosystem::Pypi => &["files.pythonhosted.org", "pypi.org"],
        Ecosystem::CratesIo => &["static.crates.io", "crates.io"],
        Ecosystem::Go => &["proxy.golang.org"],
        Ecosystem::RubyGems => &["rubygems.org"],
        Ecosystem::NuGet => &["api.nuget.org", "globalcdn.nuget.org"],
        Ecosystem::Maven => &["repo.maven.apache.org", "dl.google.com"],
        Ecosystem::Composer => &["repo.packagist.org", "dist.packagist.org"],
        Ecosystem::Pub => &["pub.dev"],
        Ecosystem::Jsr => &[],
    }
}

/// Composer package metadata: only the package's source URL is trusted.
/// The dist URL is what we are validating, so it must never declare itself.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ComposerOrigin {
    source_host: Option<String>,
    source_path: Option<String>,
}

impl ComposerOrigin {
    pub fn from_metadata(source: Option<&str>) -> Self {
        let parsed = source.and_then(|raw| Url::parse(raw).ok());
        let source_host = parsed
            .as_ref()
            .and_then(Url::host_str)
            .map(|host| host.trim_end_matches('.').to_ascii_lowercase());
        let source_path = parsed
            .as_ref()
            .map(|url| url.path().trim_start_matches('/').to_string())
            .filter(|path| !path.is_empty());
        Self {
            source_host,
            source_path,
        }
    }

    fn source_host(&self) -> Option<&str> {
        self.source_host.as_deref()
    }

    fn github_owner_repo(&self) -> Option<(String, String)> {
        let path = self.source_path.as_deref()?.trim_end_matches(".git");
        let mut parts = path.split('/');
        let owner = parts.next()?;
        let repo = parts.next()?;
        if owner.is_empty() || repo.is_empty() {
            return None;
        }
        Some((owner.to_ascii_lowercase(), repo.to_ascii_lowercase()))
    }

    /// The full source path, which for GitLab includes every subgroup.
    fn full_source_path(&self) -> Option<String> {
        let path = self
            .source_path
            .as_deref()?
            .trim_start_matches('/')
            .trim_end_matches(".git")
            .trim_end_matches('/')
            .to_ascii_lowercase();
        (!path.is_empty()).then_some(path)
    }
}

/// Percent-decode a URL path so GitLab's `projects/group%2Fsubgroup%2Frepo`
/// spelling can be compared with the source path.
fn percent_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%'
            && index + 2 < bytes.len()
            && let (Some(high), Some(low)) =
                (hex_value(bytes[index + 1]), hex_value(bytes[index + 2]))
        {
            out.push(high * 16 + low);
            index += 3;
            continue;
        }
        out.push(bytes[index]);
        index += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn is_github_host(host: &str) -> bool {
    matches!(
        host,
        "github.com" | "api.github.com" | "codeload.github.com"
    )
}

/// Validate one outbound URL against the ecosystem allowlist and address rules.
pub fn validate_url(ecosystem: Ecosystem, raw: &str) -> Result<Url, PolicyError> {
    validate_with(ecosystem, raw, &Overrides::from_env())
}

pub fn validate_with(
    ecosystem: Ecosystem,
    raw: &str,
    overrides: &Overrides,
) -> Result<Url, PolicyError> {
    let url = validate_common(raw, overrides)?;
    if overrides.allows(&url) {
        return Ok(url);
    }
    let host = url.host_str().unwrap_or_default().trim_end_matches('.');
    if allowed_hosts(ecosystem)
        .iter()
        .any(|allowed| allowed_host(host, allowed))
    {
        Ok(url)
    } else {
        Err(PolicyError::Untrusted {
            ecosystem: ecosystem.cli_name(),
            host: host.to_string(),
        })
    }
}

/// Composer archives may live on code hosts, but only when the package's own
/// metadata declared that exact host. GitHub additionally needs owner/repo.
pub fn validate_composer_with(
    raw: &str,
    origin: &ComposerOrigin,
    overrides: &Overrides,
) -> Result<Url, PolicyError> {
    let url = validate_common(raw, overrides)?;
    if overrides.allows(&url) {
        return Ok(url);
    }
    let host = url
        .host_str()
        .unwrap_or_default()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if host == "repo.packagist.org" || host == "dist.packagist.org" {
        return Ok(url);
    }
    let provider = match host.as_str() {
        "github.com" | "api.github.com" | "codeload.github.com" => "github.com",
        "gitlab.com" => "gitlab.com",
        "bitbucket.org" => "bitbucket.org",
        _ => return Err(PolicyError::ComposerHostOutside(host)),
    };
    let Some(source_host) = origin.source_host() else {
        return Err(PolicyError::ComposerHost(host));
    };
    if source_host != provider {
        return Err(PolicyError::ComposerSourceMismatch {
            dist: host,
            source_host: source_host.to_string(),
        });
    }
    if is_github_host(&host) {
        let Some((owner, repo)) = origin.github_owner_repo() else {
            return Err(PolicyError::ComposerRepo(format!(
                "{host} URL has no owner/repo in the package source"
            )));
        };
        let path = url.path().to_ascii_lowercase();
        let api = format!("/repos/{owner}/{repo}/");
        let plain = format!("/{owner}/{repo}/");
        if !path.starts_with(&api) && !path.starts_with(&plain) {
            return Err(PolicyError::ComposerRepo(format!(
                "{host} path does not match {owner}/{repo}"
            )));
        }
    } else {
        // GitLab and Bitbucket dist URLs must still point at the package's own
        // repository. GitLab keeps subgroups in the path, and its API encodes
        // the whole project path in one segment (`projects/group%2Frepo`).
        let Some(source_path) = origin.full_source_path() else {
            return Err(PolicyError::ComposerRepo(format!(
                "{host} URL has no repository path in the package source"
            )));
        };
        let path = url.path().to_ascii_lowercase();
        let plain = format!("/{source_path}/");
        let decoded = percent_decode(&path);
        let api = format!("/projects/{source_path}/");
        let api_root = format!("/api/v4/projects/{source_path}/");
        if !path.starts_with(&plain)
            && !decoded.starts_with(&api)
            && !decoded.starts_with(&api_root)
        {
            return Err(PolicyError::ComposerRepo(format!(
                "{host} path does not match {source_path}"
            )));
        }
    }
    Ok(url)
}

/// Choose the Composer-aware validator when metadata is available.
pub fn validate_archive_with(
    ecosystem: Ecosystem,
    raw: &str,
    origin: Option<&ComposerOrigin>,
    overrides: &Overrides,
) -> Result<Url, PolicyError> {
    match (ecosystem, origin) {
        (Ecosystem::Composer, Some(origin)) => validate_composer_with(raw, origin, overrides),
        _ => validate_with(ecosystem, raw, overrides),
    }
}

pub fn validate_archive_url(
    ecosystem: Ecosystem,
    raw: &str,
    origin: Option<&ComposerOrigin>,
) -> Result<Url, PolicyError> {
    validate_archive_with(ecosystem, raw, origin, &Overrides::from_env())
}

fn validate_common(raw: &str, overrides: &Overrides) -> Result<Url, PolicyError> {
    let url = Url::parse(raw).map_err(|error| PolicyError::Invalid(error.to_string()))?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(PolicyError::Scheme(raw.to_string()));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(PolicyError::UserInfo(raw.to_string()));
    }
    let Some(host) = url.host_str().filter(|host| !host.is_empty()) else {
        return Err(PolicyError::Invalid("URL has no host".to_string()));
    };
    let host = host.trim_end_matches('.');
    if !host.is_ascii() {
        return Err(PolicyError::HostEncoding(host.to_string()));
    }
    let override_ok = overrides.allows(&url);
    if url.scheme() == "http" && !override_ok {
        return Err(PolicyError::Scheme(raw.to_string()));
    }
    let bare = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host);
    if let Ok(address) = bare.parse::<IpAddr>()
        && !is_public_ip(address)
        && !override_ok
    {
        return Err(PolicyError::Address(host.to_string()));
    }
    if !override_ok {
        let expected = if url.scheme() == "https" { 443 } else { 80 };
        if url.port_or_known_default() != Some(expected) {
            return Err(PolicyError::Port(raw.to_string()));
        }
    }
    Ok(url)
}

/// Whether an address is globally routable for this tool's purposes.
pub fn is_public_ip(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => {
            let octets = address.octets();
            !(address.is_private()
                || address.is_loopback()
                || address.is_link_local()
                || address.is_broadcast()
                || address.is_documentation()
                || address.is_unspecified()
                || address.is_multicast()
                || octets[0] == 0
                || (octets[0] == 100 && (64..=127).contains(&octets[1]))
                || (octets[0] == 192 && octets[1] == 0 && octets[2] == 0)
                || (octets[0] == 198 && matches!(octets[1], 18 | 19))
                || (octets[0] == 192 && octets[1] == 88 && octets[2] == 99)
                || octets[0] >= 240)
        }
        IpAddr::V6(address) => {
            if let Some(mapped) = address.to_ipv4_mapped() {
                return is_public_ip(IpAddr::V4(mapped));
            }
            let segments = address.segments();
            // Refuse transition/documentation ranges even if an embedded
            // address looks public: Teredo, discard-only, and 3fff::/20.
            if (segments[0] == 0x2001 && segments[1] == 0)
                || (segments[0] == 0x2001 && segments[1] == 0x0002)
                || (segments[0] == 0x2001 && (segments[1] & 0xfff0) == 0x0010)
                || (segments[0] == 0x2001 && (segments[1] & 0xfff0) == 0x0020)
                || (segments[0] == 0x2001 && (segments[1] & 0xfff0) == 0x0030)
                || (segments[0] == 0x0100
                    && segments[1] == 0
                    && segments[2] == 0
                    && segments[3] == 0)
                || (segments[0] == 0x3fff && (segments[1] & 0xf000) == 0)
                || (segments[0] & 0xff00) == 0x5f00
                // Local-use NAT64 prefix: its embedded IPv4 must not make a
                // local translator look globally routable.
                || (segments[0] == 0x0064 && segments[1] == 0xff9b && segments[2] == 0x0001)
            {
                return false;
            }
            if segments[0] == 0x2001 && segments[1] == 0x0db8 {
                return false;
            }
            if address.is_loopback()
                || address.is_unspecified()
                || address.is_multicast()
                || (segments[0] & 0xfe00) == 0xfc00
                || (segments[0] & 0xffc0) == 0xfe80
                // Deprecated site-local fec0::/10: still routed inside some
                // legacy networks, so it is not public.
                || (segments[0] & 0xffc0) == 0xfec0
            {
                return false;
            }
            // NAT64 64:ff9b::/96.
            if segments[..6] == [0x0064, 0xff9b, 0, 0, 0, 0] {
                return is_public_ip(IpAddr::V4(embedded_ipv4(segments[6], segments[7])));
            }
            // IPv4-compatible ::a.b.c.d (mapped forms were handled above).
            if segments[..6].iter().all(|segment| *segment == 0) {
                return is_public_ip(IpAddr::V4(embedded_ipv4(segments[6], segments[7])));
            }
            // 6to4 2002:V4ADDR::/48.
            if segments[0] == 0x2002 {
                return is_public_ip(IpAddr::V4(embedded_ipv4(segments[1], segments[2])));
            }
            true
        }
    }
}

fn embedded_ipv4(high: u16, low: u16) -> std::net::Ipv4Addr {
    std::net::Ipv4Addr::new((high >> 8) as u8, high as u8, (low >> 8) as u8, low as u8)
}

/// Keep only addresses that may be connected to. Used after one DNS lookup.
pub fn filter_resolved_addresses(
    host: &str,
    port: u16,
    addresses: impl IntoIterator<Item = IpAddr>,
    overrides: &Overrides,
) -> Result<Vec<SocketAddr>, PolicyError> {
    let override_ok = (overrides.active
        && overrides.parsed().any(|base| {
            base.host_str().is_some_and(|allowed| {
                allowed.eq_ignore_ascii_case(host) && base.port_or_known_default() == Some(port)
            })
        }))
        || overrides.permits_configured(host, Some(port));
    let override_ip = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host)
        .parse::<IpAddr>()
        .ok();
    let kept: Vec<SocketAddr> = addresses
        .into_iter()
        .filter(|address| {
            if override_ok {
                override_ip.is_none_or(|expected| *address == expected)
            } else {
                is_public_ip(*address)
            }
        })
        .map(|address| SocketAddr::new(address, port))
        .collect();
    if kept.is_empty() {
        Err(PolicyError::NoPublicAddress(host.to_string()))
    } else {
        Ok(kept)
    }
}

/// Reject any `DEPVET_*_BASE` override unless the explicit gate is set.
pub fn check_overrides_env() -> Result<(), PolicyError> {
    check_overrides(&crate::settings::get().string_map())
}

pub fn check_overrides(env: &std::collections::HashMap<String, String>) -> Result<(), PolicyError> {
    let gate = env
        .get("DEPVET_ALLOW_INSECURE_BASES")
        .is_some_and(|value| value == "1");
    for (key, value) in env {
        if key.starts_with("DEPVET_") && key.ends_with("_BASE") {
            let shown = format!("{key}={}", redact_userinfo(value));
            if !gate {
                return Err(PolicyError::OverrideGate(shown));
            }
            let valid = Url::parse(value).is_ok_and(|url| {
                matches!(url.scheme(), "http" | "https")
                    && url.host_str().is_some()
                    && url.username().is_empty()
                    && url.password().is_none()
            });
            if !valid {
                return Err(PolicyError::OverrideInvalid(shown));
            }
        }
    }
    Ok(())
}

pub fn insecure_active_with(overrides: &Overrides) -> bool {
    overrides.active && !overrides.bases.is_empty()
}

pub fn insecure_active() -> bool {
    insecure_active_with(&Overrides::from_env())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn overrides(base: &str) -> Overrides {
        Overrides {
            active: true,
            bases: vec![base.to_string()],
            configured: Vec::new(),
        }
    }

    #[test]
    fn a_configured_registry_host_may_resolve_privately() {
        let private = IpAddr::from([10, 1, 2, 3]);
        let host = "npm.internal.example";
        let mut overrides = Overrides::default();
        assert!(
            filter_resolved_addresses(host, 443, [private], &overrides).is_err(),
            "an undeclared host must stay public-only"
        );
        overrides.configured.push(format!("https://{host}/"));
        assert!(
            filter_resolved_addresses(host, 443, [private], &overrides).is_ok(),
            "a configured registry may resolve to a private address"
        );
        assert!(
            filter_resolved_addresses(host, 8443, [private], &overrides).is_err(),
            "the exception is exact host:port"
        );
        assert!(
            filter_resolved_addresses("other.example", 443, [private], &overrides).is_err(),
            "the exception does not leak to other hosts"
        );
    }

    #[test]
    fn public_https_urls_on_each_allowlist_are_accepted() {
        for (ecosystem, url) in [
            (
                Ecosystem::Npm,
                "https://registry.npmjs.org/express/-/express-5.1.0.tgz",
            ),
            (
                Ecosystem::Pypi,
                "https://files.pythonhosted.org/packages/x.whl",
            ),
            (
                Ecosystem::CratesIo,
                "https://static.crates.io/crates/serde/serde-1.0.0.crate",
            ),
            (
                Ecosystem::Go,
                "https://proxy.golang.org/github.com/gin-gonic/gin/@v/v1.9.1.zip",
            ),
            (
                Ecosystem::RubyGems,
                "https://rubygems.org/gems/rack-3.0.0.gem",
            ),
            (
                Ecosystem::NuGet,
                "https://api.nuget.org/v3-flatcontainer/x/x.1.0.0.nupkg",
            ),
            (
                Ecosystem::Maven,
                "https://repo.maven.apache.org/maven2/junit/junit/4.13.2/junit-4.13.2.jar",
            ),
            (
                Ecosystem::Composer,
                "https://repo.packagist.org/p2/vendor/pkg.json",
            ),
        ] {
            assert!(
                validate_with(ecosystem, url, &Overrides::default()).is_ok(),
                "{ecosystem}: {url}"
            );
        }
    }

    #[test]
    fn an_untrusted_public_host_is_rejected_for_every_ecosystem() {
        for ecosystem in [
            Ecosystem::Npm,
            Ecosystem::Pypi,
            Ecosystem::CratesIo,
            Ecosystem::Go,
            Ecosystem::RubyGems,
            Ecosystem::NuGet,
            Ecosystem::Maven,
            Ecosystem::Composer,
            Ecosystem::Jsr,
        ] {
            let error = validate_with(
                ecosystem,
                "https://evil.example/archive.tgz",
                &Overrides::default(),
            )
            .unwrap_err();
            assert!(
                matches!(error, PolicyError::Untrusted { .. }),
                "{ecosystem}: {error}"
            );
        }
    }

    #[test]
    fn http_userinfo_ports_and_untrusted_hosts_are_rejected() {
        let overrides = Overrides::default();
        assert!(matches!(
            validate_with(
                Ecosystem::Npm,
                "http://registry.npmjs.org/x.tgz",
                &overrides
            ),
            Err(PolicyError::Scheme(_))
        ));
        assert!(matches!(
            validate_with(
                Ecosystem::Npm,
                "https://user:pass@registry.npmjs.org/x.tgz",
                &overrides
            ),
            Err(PolicyError::UserInfo(_))
        ));
        assert!(matches!(
            validate_with(
                Ecosystem::Npm,
                "https://registry.npmjs.org:8443/x.tgz",
                &overrides
            ),
            Err(PolicyError::Port(_))
        ));
        assert!(matches!(
            validate_with(Ecosystem::Npm, "https://evilcrates.io/x", &overrides),
            Err(PolicyError::Untrusted { .. })
        ));
    }

    #[test]
    fn private_and_special_ip_literals_are_rejected() {
        for host in [
            "169.254.169.254",
            "127.0.0.1",
            "[::1]",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "100.64.0.1",
            "[fc00::1]",
            "[fe80::1]",
            "[::ffff:10.0.0.1]",
            "[2001:db8::1]",
            "0.0.0.0",
            "2130706433",
            "0x7f000001",
        ] {
            let url = format!("https://{host}/x.tgz");
            let error = validate_with(Ecosystem::Npm, &url, &Overrides::default()).unwrap_err();
            assert!(
                matches!(
                    error,
                    PolicyError::Address(_) | PolicyError::Untrusted { .. }
                ),
                "{host}: {error}"
            );
        }
    }

    #[test]
    fn embedded_ipv4_and_transition_ranges_follow_their_embedded_address() {
        for private in [
            "64:ff9b::a9fe:a9fe",
            "::7f00:1",
            "2002:c0a8:0101::",
            "2001:0:4136:e378:8000:63bf:3fff:fdd2",
            "100::1",
            "3fff::1",
            "2001:db8::1",
            "64:ff9b:1::a9fe:a9fe",
            "2001:2::1",
            "2001:10::1",
            "2001:20::1",
            "2001:30::1",
            "5f00::1",
            "5f01::1",
            "fec0::1",
            "fec0:0:0:ffff::1",
            "192.88.99.1",
            "::",
            "::1",
        ] {
            assert!(
                !is_public_ip(private.parse().unwrap()),
                "{private} must not be public"
            );
        }
        for public in [
            "64:ff9b::0808:0808",
            "::0808:0808",
            "2002:0808:0808::",
            "2606:4700:4700::1111",
        ] {
            assert!(
                is_public_ip(public.parse().unwrap()),
                "{public} must stay public"
            );
        }
    }

    #[test]
    fn composer_code_hosts_need_a_fixed_provider_from_the_source_url() {
        let overrides = Overrides::default();
        let github = ComposerOrigin::from_metadata(Some("https://github.com/acme/pkg.git"));
        for url in [
            "https://github.com/acme/pkg/archive/1.0.zip",
            "https://api.github.com/repos/acme/pkg/zipball/abc",
            "https://codeload.github.com/acme/pkg/legacy.zip/abc",
        ] {
            assert!(
                validate_composer_with(url, &github, &overrides).is_ok(),
                "{url}"
            );
        }
        assert!(matches!(
            validate_composer_with(
                "https://api.github.com/repos/evil/pkg/zipball/abc",
                &github,
                &overrides
            ),
            Err(PolicyError::ComposerRepo(_))
        ));
        assert!(matches!(
            validate_composer_with(
                "https://api.github.com/repos/acme/pkg/zipball/abc",
                &ComposerOrigin::from_metadata(Some("https://github.com/evil/pkg")),
                &overrides
            ),
            Err(PolicyError::ComposerRepo(_))
        ));
        assert!(
            validate_composer_with(
                "https://api.github.com/repos/acme/pkg/zipball/abc",
                &ComposerOrigin::from_metadata(Some("https://github.com/AcMe/PkG.git")),
                &overrides
            )
            .is_ok()
        );

        let bitbucket = ComposerOrigin::from_metadata(Some("https://bitbucket.org/acme/pkg"));
        assert!(
            validate_composer_with(
                "https://bitbucket.org/acme/pkg/get/1.0.zip",
                &bitbucket,
                &overrides
            )
            .is_ok()
        );

        let gitlab = ComposerOrigin::from_metadata(Some("https://gitlab.com/acme/pkg"));
        assert!(
            validate_composer_with(
                "https://gitlab.com/acme/pkg/-/archive/1.0/pkg.zip",
                &gitlab,
                &overrides
            )
            .is_ok()
        );
        assert!(matches!(
            validate_composer_with(
                "https://gitlab.com/evil/pkg/-/archive/1.0/pkg.zip",
                &gitlab,
                &overrides
            ),
            Err(PolicyError::ComposerRepo(_))
        ));
        let subgroup = ComposerOrigin::from_metadata(Some("https://gitlab.com/group/subgroup/pkg"));
        for url in [
            "https://gitlab.com/group/subgroup/pkg/-/archive/1.0/pkg.zip",
            "https://gitlab.com/api/v4/projects/group%2Fsubgroup%2Fpkg/repository/archive.zip",
        ] {
            assert!(
                validate_composer_with(url, &subgroup, &overrides).is_ok(),
                "{url}"
            );
        }
        assert!(matches!(
            validate_composer_with(
                "https://gitlab.com/group/other/pkg/-/archive/1.0/pkg.zip",
                &subgroup,
                &overrides
            ),
            Err(PolicyError::ComposerRepo(_))
        ));
        assert!(matches!(
            validate_composer_with(
                "https://bitbucket.org/evil/pkg/get/1.0.zip",
                &bitbucket,
                &overrides
            ),
            Err(PolicyError::ComposerRepo(_))
        ));

        assert!(matches!(
            validate_composer_with(
                "https://evil.example/acme/pkg.zip",
                &ComposerOrigin::from_metadata(Some("https://evil.example/acme/pkg")),
                &overrides
            ),
            Err(PolicyError::ComposerHostOutside(_))
        ));
        assert!(matches!(
            validate_composer_with(
                "https://gitlab.com/acme/pkg/-/archive/1.0/pkg.zip",
                &github,
                &overrides
            ),
            Err(PolicyError::ComposerSourceMismatch { .. })
        ));
        assert!(matches!(
            validate_composer_with("https://evil.gitlab.com/acme/pkg.zip", &gitlab, &overrides),
            Err(PolicyError::ComposerHostOutside(_))
        ));
    }

    #[test]
    fn composer_gitlab_and_bitbucket_paths_must_be_anchored() {
        let overrides = Overrides::default();
        let gitlab = ComposerOrigin::from_metadata(Some("https://gitlab.com/acme/pkg"));
        let bitbucket = ComposerOrigin::from_metadata(Some("https://bitbucket.org/acme/pkg"));
        for url in [
            "https://gitlab.com/evil/prefix/api/v4/projects/acme%2Fpkg/repository/archive.zip",
            "https://gitlab.com/evil/prefix/projects/acme%2Fpkg/repository/archive.zip",
        ] {
            assert!(
                matches!(
                    validate_composer_with(url, &gitlab, &overrides),
                    Err(PolicyError::ComposerRepo(_))
                ),
                "spoofed GitLab path must be rejected: {url}"
            );
        }
        assert!(matches!(
            validate_composer_with(
                "https://bitbucket.org/evil/prefix/api/v4/projects/acme%2Fpkg/repository/archive.zip",
                &bitbucket,
                &overrides
            ),
            Err(PolicyError::ComposerRepo(_))
        ));
        for url in [
            "https://gitlab.com/api/v4/projects/acme%2Fpkg/repository/archive.zip",
            "https://gitlab.com/acme/pkg/-/archive/1.0/pkg.zip",
        ] {
            assert!(
                validate_composer_with(url, &gitlab, &overrides).is_ok(),
                "legitimate anchored path must remain accepted: {url}"
            );
        }
    }

    #[test]
    fn credentials_are_never_echoed_by_a_policy_error_or_override_check() {
        for url in [
            "http://user:s3cret@registry.npmjs.org/x.tgz",
            "https://user:s3cret@registry.npmjs.org:8443/x.tgz",
            "https://user:s3cret@evil.example/x.tgz",
        ] {
            let message = validate_with(Ecosystem::Npm, url, &Overrides::default())
                .unwrap_err()
                .to_string();
            assert!(!message.contains("s3cret"), "{message}");
            assert!(!message.contains("user:"), "{message}");
        }

        let gated = std::collections::HashMap::from([(
            "DEPVET_ALLOW_INSECURE_BASES".to_string(),
            "1".to_string(),
        )]);
        let mut env = gated.clone();
        env.insert(
            "DEPVET_REGISTRY_BASE".to_string(),
            "https://user:s3cret@registry.example/".to_string(),
        );
        let message = check_overrides(&env).unwrap_err().to_string();
        assert!(!message.contains("s3cret"), "{message}");
        assert!(!message.contains("user:"), "{message}");
        assert!(matches!(
            check_overrides(&env),
            Err(PolicyError::OverrideInvalid(_))
        ));

        let mut ungated = std::collections::HashMap::new();
        ungated.insert(
            "DEPVET_REGISTRY_BASE".to_string(),
            "https://user:s3cret@registry.example/".to_string(),
        );
        let message = check_overrides(&ungated).unwrap_err().to_string();
        assert!(!message.contains("s3cret"), "{message}");
    }

    #[test]
    fn the_override_gate_is_required_and_limited_to_its_exact_host() {
        let env = std::collections::HashMap::from([(
            "DEPVET_REGISTRY_BASE".to_string(),
            "http://127.0.0.1:8080".to_string(),
        )]);
        assert!(matches!(
            check_overrides(&env),
            Err(PolicyError::OverrideGate(_))
        ));

        let gated = overrides("http://127.0.0.1:8080");
        assert!(validate_with(Ecosystem::Npm, "http://127.0.0.1:8080/x.tgz", &gated).is_ok());
        assert!(validate_with(Ecosystem::Npm, "http://127.0.0.1:9090/x.tgz", &gated).is_err());
        assert!(validate_with(Ecosystem::Npm, "http://registry.npmjs.org/x.tgz", &gated).is_err());
    }

    #[test]
    fn overrides_reject_invalid_urls_and_allow_explicit_private_bases() {
        let env = std::collections::HashMap::from([
            ("DEPVET_ALLOW_INSECURE_BASES".to_string(), "1".to_string()),
            ("DEPVET_REGISTRY_BASE".to_string(), "not a url".to_string()),
        ]);
        assert!(matches!(
            check_overrides(&env),
            Err(PolicyError::OverrideInvalid(_))
        ));

        let private = overrides("http://10.0.0.1:8080");
        assert!(validate_with(Ecosystem::Npm, "http://10.0.0.1:8080/x.tgz", &private).is_ok());
        assert!(validate_with(Ecosystem::Npm, "http://10.0.0.2:8080/x.tgz", &private).is_err());
    }

    #[test]
    fn resolver_filtering_drops_every_non_public_address() {
        let gated = overrides("http://127.0.0.1:8080");
        let kept = filter_resolved_addresses(
            "127.0.0.1",
            8080,
            [IpAddr::from([127, 0, 0, 1]), IpAddr::from([10, 0, 0, 1])],
            &gated,
        )
        .unwrap();
        assert_eq!(kept, vec![SocketAddr::from(([127, 0, 0, 1], 8080))]);

        let mixed = filter_resolved_addresses(
            "public.example",
            443,
            [
                IpAddr::from([10, 0, 0, 1]),
                IpAddr::from([93, 184, 216, 34]),
            ],
            &Overrides::default(),
        )
        .unwrap();
        assert_eq!(mixed, vec![SocketAddr::from(([93, 184, 216, 34], 443))]);

        let error = filter_resolved_addresses(
            "evil.example",
            443,
            [IpAddr::from([10, 0, 0, 1])],
            &Overrides::default(),
        )
        .unwrap_err();
        assert!(matches!(error, PolicyError::NoPublicAddress(_)));

        assert!(
            filter_resolved_addresses(
                "evil.example",
                443,
                [IpAddr::from([93, 184, 216, 34])],
                &Overrides::default(),
            )
            .is_ok()
        );
    }

    #[test]
    fn trailing_dot_hosts_are_normalized_only_for_allowlisted_registries() {
        let overrides = Overrides::default();
        assert!(
            validate_with(
                Ecosystem::Npm,
                "https://registry.npmjs.org./x.tgz",
                &overrides
            )
            .is_ok()
        );
        let error =
            validate_with(Ecosystem::Npm, "https://evil.example./x.tgz", &overrides).unwrap_err();
        assert!(matches!(error, PolicyError::Untrusted { .. }), "{error}");
    }

    #[test]
    fn ambiguous_ipv4_and_mapped_ipv6_literals_are_rejected() {
        for url in [
            "https://0177.0.0.1/x.tgz",
            "https://0x7f.0.0.1/x.tgz",
            "https://2130706433/x.tgz",
            "https://[::ffff:127.0.0.1]/x.tgz",
            "https://[::ffff:10.0.0.1]/x.tgz",
        ] {
            let error = validate_with(Ecosystem::Npm, url, &Overrides::default()).unwrap_err();
            assert!(
                matches!(
                    error,
                    PolicyError::Address(_)
                        | PolicyError::Untrusted { .. }
                        | PolicyError::Invalid(_)
                ),
                "{url}: {error}"
            );
        }
    }

    #[test]
    fn encoded_and_empty_password_userinfo_is_rejected_without_echo() {
        for url in [
            "https://user%3Apass@registry.npmjs.org/x.tgz",
            "https://user:@registry.npmjs.org/x.tgz",
            "https://:pass@registry.npmjs.org/x.tgz",
        ] {
            let error = validate_with(Ecosystem::Npm, url, &Overrides::default()).unwrap_err();
            assert!(matches!(error, PolicyError::UserInfo(_)), "{url}: {error}");
            let message = error.to_string();
            assert!(!message.contains("pass"), "{message}");
            assert!(!message.contains("user"), "{message}");
        }
    }
}

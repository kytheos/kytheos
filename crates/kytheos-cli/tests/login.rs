//! `kytheos login`, `whoami`, `logout` and signed in checks against a scripted mock console and
//! API (plain std::net, one request per connection). Hermetic: every test has its own config
//! folder and forces the file credential store, so no keychain is touched.

#![allow(clippy::expect_used)] // test code: a panic with a message is the failure report

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

use serde_json::{json, Value};

const BIN: &str = env!("CARGO_BIN_EXE_kytheos");

#[derive(Debug, Clone)]
struct Seen {
    method: String,
    path: String,
    authorization: Option<String>,
    body: String,
}

impl Seen {
    fn form(&self, key: &str) -> Option<String> {
        url::form_urlencoded::parse(self.body.as_bytes())
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.into_owned())
    }
}

/// Answers each request with the next scripted (path prefix, status, body). A request that does
/// not match the next script entry gets a 599, which fails the test through the CLI's output.
struct Mock {
    base: String,
    seen: Arc<Mutex<Vec<Seen>>>,
    handle: Option<JoinHandle<()>>,
}

impl Mock {
    fn start(script: Vec<(&'static str, u16, Value)>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let base = format!(
            "http://127.0.0.1:{}",
            listener.local_addr().expect("addr").port()
        );
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = seen.clone();
        let handle = std::thread::spawn(move || {
            for (prefix, status, body) in script {
                let Ok((stream, _)) = listener.accept() else {
                    return;
                };
                let mut reader = BufReader::new(stream.try_clone().expect("clone"));
                let mut line = String::new();
                reader.read_line(&mut line).expect("request line");
                let mut parts = line.split_whitespace();
                let method = parts.next().unwrap_or_default().to_string();
                let path = parts.next().unwrap_or_default().to_string();
                let mut len = 0usize;
                let mut authorization = None;
                loop {
                    let mut h = String::new();
                    reader.read_line(&mut h).expect("header");
                    let h = h.trim_end();
                    if h.is_empty() {
                        break;
                    }
                    if let Some((k, v)) = h.split_once(':') {
                        match k.trim().to_ascii_lowercase().as_str() {
                            "content-length" => len = v.trim().parse().unwrap_or(0),
                            "authorization" => authorization = Some(v.trim().to_string()),
                            _ => {}
                        }
                    }
                }
                let mut buf = vec![0u8; len];
                reader.read_exact(&mut buf).expect("body");
                let matched = path.starts_with(prefix);
                log.lock().expect("lock").push(Seen {
                    method,
                    path,
                    authorization,
                    body: String::from_utf8_lossy(&buf).into_owned(),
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
        Self {
            base,
            seen,
            handle: Some(handle),
        }
    }

    fn seen(&mut self) -> Vec<Seen> {
        self.seen.lock().expect("lock").clone()
    }
}

impl Drop for Mock {
    fn drop(&mut self) {
        // The server thread ends once its script is used up; never wait on an unfinished one.
        if let Some(h) = self.handle.take() {
            if h.is_finished() {
                let _ = h.join();
            }
        }
    }
}

static COUNTER: AtomicUsize = AtomicUsize::new(0);

fn temp_dir() -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir =
        std::env::temp_dir().join(format!("kytheos-login-{}-{n}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    dir
}

fn run(args: &[&str], base: &str, config: &PathBuf, token: Option<&str>) -> Output {
    let mut cmd = Command::new(BIN);
    cmd.args(args)
        .env("KYTHEOS_CONSOLE_URL", base)
        .env("KYTHEOS_API_URL", base)
        .env("KYTHEOS_CONFIG_DIR", config)
        .env("KYTHEOS_CREDENTIAL_STORE", "file")
        .env("KYTHEOS_NO_BROWSER", "1")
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
    cmd.output().expect("run kytheos")
}

fn code(o: &Output) -> i32 {
    o.status.code().expect("exit code")
}

fn out(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn err(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

fn device_code() -> Value {
    json!({
        "device_code": "dc-secret",
        "user_code": "WDJB-MJHT",
        "verification_uri": "https://app.kytheos.com/device",
        "verification_uri_complete": "https://app.kytheos.com/device?code=WDJB-MJHT",
        "expires_in": 600,
        "interval": 0
    })
}

fn tokens(n: u32) -> Value {
    json!({
        "access_token": format!("kx_at_access{n}"),
        "token_type": "Bearer",
        "expires_in": 3600,
        "refresh_token": format!("kx_rt_refresh{n}"),
        "scope": "checks:run reports:read",
        "organisation": {"id": "org_acme0123456789", "name": "Acme Ltd"},
        "plan": "free"
    })
}

fn oauth_error(code: &str) -> Value {
    json!({"error": code, "error_description": format!("{code} from the mock")})
}

fn credentials_file(config: &std::path::Path) -> PathBuf {
    config.join("credentials.json")
}

fn stored(config: &std::path::Path) -> Value {
    let text = std::fs::read_to_string(credentials_file(config)).expect("credentials file");
    serde_json::from_str(&text).expect("credentials JSON")
}

/// Write a stored login for `base` directly, as `kytheos login` would.
fn seed_login(config: &std::path::Path, base: &str, access_expires_at: u64) {
    let file = json!({
        "version": 1,
        "logins": { base: {
            "console_url": base,
            "refresh_token": "kx_rt_refresh1",
            "access_token": "kx_at_access1",
            "access_expires_at": access_expires_at,
            "organisation": {"id": "org_acme0123456789", "name": "Acme Ltd"},
            "plan": "free",
            "scope": "checks:run reports:read"
        }}
    });
    std::fs::write(credentials_file(config), file.to_string()).expect("seed");
}

fn whoami_body(kind: &str) -> Value {
    json!({
        "organisation": {"id": "org_acme0123456789", "name": "Acme Ltd"},
        "plan": "free",
        "scopes": ["checks:run", "reports:read"],
        "token": {"id": "tok_1", "kind": kind}
    })
}

#[test]
fn login_waits_through_pending_and_slow_down_then_stores_the_sign_in() {
    let mut mock = Mock::start(vec![
        ("/oauth/device/code", 200, device_code()),
        ("/oauth/token", 400, oauth_error("authorization_pending")),
        ("/oauth/token", 400, oauth_error("slow_down")),
        ("/oauth/token", 200, tokens(1)),
    ]);
    // A folder kytheos creates itself, so its own permissions are what is checked.
    let config = temp_dir().join("kytheos");
    let started = std::time::Instant::now();
    let o = run(&["login"], &mock.base, &config, None);
    assert_eq!(code(&o), 0, "{}", err(&o));
    // slow_down adds 5 seconds to the interval before the next poll (RFC 8628 3.5).
    assert!(started.elapsed().as_secs() >= 5);
    assert!(err(&o).contains("WDJB-MJHT"));
    assert!(err(&o).contains("https://app.kytheos.com/device"));
    assert!(out(&o).contains("Signed in to Acme Ltd"));
    assert!(out(&o).contains("Plan: free"));

    let seen = mock.seen();
    assert_eq!(seen.len(), 4);
    assert_eq!(seen[0].method, "POST");
    assert_eq!(seen[0].form("client_id").as_deref(), Some("kytheos-cli"));
    assert_eq!(
        seen[0].form("scope").as_deref(),
        Some("checks:run reports:read scans:run")
    );
    for s in &seen[1..] {
        assert_eq!(
            s.form("grant_type").as_deref(),
            Some("urn:ietf:params:oauth:grant-type:device_code")
        );
        assert_eq!(s.form("device_code").as_deref(), Some("dc-secret"));
        assert_eq!(s.form("client_id").as_deref(), Some("kytheos-cli"));
    }

    let file = stored(&config);
    let login = &file["logins"][&mock.base];
    assert_eq!(login["refresh_token"], "kx_rt_refresh1");
    assert_eq!(login["access_token"], "kx_at_access1");
    assert_eq!(login["organisation"]["name"], "Acme Ltd");
    // The secret never reaches the terminal.
    assert!(!out(&o).contains("kx_rt_") && !err(&o).contains("kx_rt_"));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(credentials_file(&config))
            .expect("meta")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        let dir_mode = std::fs::metadata(&config)
            .expect("meta")
            .permissions()
            .mode();
        assert_eq!(
            dir_mode & 0o077,
            0,
            "config folder must not be open to others"
        );
    }
}

#[test]
fn login_stops_when_the_browser_declines() {
    let mock = Mock::start(vec![
        ("/oauth/device/code", 200, device_code()),
        ("/oauth/token", 400, oauth_error("access_denied")),
    ]);
    let config = temp_dir();
    let o = run(&["login"], &mock.base, &config, None);
    assert_eq!(code(&o), 1);
    assert!(err(&o).contains("declined"));
    assert!(!credentials_file(&config).exists());
}

#[test]
fn login_stops_when_the_code_expires() {
    let mock = Mock::start(vec![
        ("/oauth/device/code", 200, device_code()),
        ("/oauth/token", 400, oauth_error("expired_token")),
    ]);
    let config = temp_dir();
    let o = run(&["login"], &mock.base, &config, None);
    assert_eq!(code(&o), 1);
    assert!(err(&o).contains("expired"));
    assert!(!credentials_file(&config).exists());
}

#[test]
fn login_json_prints_one_document() {
    let mock = Mock::start(vec![
        ("/oauth/device/code", 200, device_code()),
        ("/oauth/token", 200, tokens(1)),
    ]);
    let config = temp_dir();
    let o = run(&["login", "--json"], &mock.base, &config, None);
    assert_eq!(code(&o), 0, "{}", err(&o));
    let v: Value = serde_json::from_slice(&o.stdout).expect("JSON");
    assert_eq!(v["signed_in"], true);
    assert_eq!(v["organisation"]["id"], "org_acme0123456789");
    assert_eq!(v["stored_in"], "file");
    assert_eq!(v["scopes"], json!(["checks:run", "reports:read"]));
}

#[test]
fn whoami_refreshes_an_expired_access_token_and_keeps_the_rotated_refresh_token() {
    let mut mock = Mock::start(vec![
        ("/oauth/token", 200, tokens(2)),
        ("/v1/whoami", 200, whoami_body("cli_session")),
    ]);
    let config = temp_dir();
    seed_login(&config, &mock.base, 0);
    let o = run(&["whoami"], &mock.base, &config, None);
    assert_eq!(code(&o), 0, "{}", err(&o));
    assert!(out(&o).contains("Organisation: Acme Ltd (org_acme0123456789)"));
    assert!(out(&o).contains("Scopes: checks:run, reports:read"));
    assert!(out(&o).contains("CLI sign in"));

    let seen = mock.seen();
    assert_eq!(seen[0].form("grant_type").as_deref(), Some("refresh_token"));
    assert_eq!(
        seen[0].form("refresh_token").as_deref(),
        Some("kx_rt_refresh1")
    );
    assert_eq!(
        seen[1].authorization.as_deref(),
        Some("Bearer kx_at_access2")
    );
    let login = &stored(&config)["logins"][&mock.base];
    assert_eq!(login["refresh_token"], "kx_rt_refresh2");
    assert_eq!(login["access_token"], "kx_at_access2");
}

#[test]
fn whoami_uses_a_fresh_access_token_without_refreshing() {
    let mut mock = Mock::start(vec![("/v1/whoami", 200, whoami_body("cli_session"))]);
    let config = temp_dir();
    seed_login(&config, &mock.base, u64::MAX / 2);
    let o = run(&["whoami", "--json"], &mock.base, &config, None);
    assert_eq!(code(&o), 0, "{}", err(&o));
    let v: Value = serde_json::from_slice(&o.stdout).expect("JSON");
    assert_eq!(v["source"], "login");
    assert_eq!(v["plan"], "free");
    assert_eq!(mock.seen().len(), 1);
    assert_eq!(
        mock.seen()[0].authorization.as_deref(),
        Some("Bearer kx_at_access1")
    );
}

#[test]
fn a_reused_refresh_token_ends_the_sign_in() {
    let mock = Mock::start(vec![("/oauth/token", 400, oauth_error("invalid_grant"))]);
    let config = temp_dir();
    seed_login(&config, &mock.base, 0);
    let o = run(&["whoami"], &mock.base, &config, None);
    assert_eq!(code(&o), 2);
    assert!(err(&o).contains("kytheos login"));
    // The dead refresh token is removed, so the next command says "not signed in".
    assert!(!credentials_file(&config).exists());
}

#[test]
fn a_401_refreshes_once_and_retries() {
    let mut mock = Mock::start(vec![
        (
            "/v1/whoami",
            401,
            json!({"error": "This token has expired."}),
        ),
        ("/oauth/token", 200, tokens(3)),
        ("/v1/whoami", 200, whoami_body("cli_session")),
    ]);
    let config = temp_dir();
    seed_login(&config, &mock.base, u64::MAX / 2);
    let o = run(&["whoami"], &mock.base, &config, None);
    assert_eq!(code(&o), 0, "{}", err(&o));
    assert_eq!(
        mock.seen()[2].authorization.as_deref(),
        Some("Bearer kx_at_access3")
    );
}

#[test]
fn whoami_says_when_nobody_is_signed_in() {
    let config = temp_dir();
    let o = run(&["whoami"], "http://127.0.0.1:9", &config, None);
    assert_eq!(code(&o), 1);
    assert!(err(&o).contains("not signed in"));
    let o = run(&["whoami", "--json"], "http://127.0.0.1:9", &config, None);
    let v: Value = serde_json::from_slice(&o.stdout).expect("JSON");
    assert_eq!(v["signed_in"], false);
}

#[test]
fn kytheos_token_wins_over_a_stored_login() {
    let mut mock = Mock::start(vec![("/v1/whoami", 200, whoami_body("api_token"))]);
    let config = temp_dir();
    seed_login(&config, &mock.base, 0);
    let o = run(
        &["whoami"],
        &mock.base,
        &config,
        Some("kx_live_CIEXAMPLETOKEN"),
    );
    assert_eq!(code(&o), 0, "{}", err(&o));
    assert!(out(&o).contains("KYTHEOS_TOKEN"));
    let seen = mock.seen();
    // No refresh: the stored login was not used at all.
    assert_eq!(seen.len(), 1);
    assert_eq!(
        seen[0].authorization.as_deref(),
        Some("Bearer kx_live_CIEXAMPLETOKEN")
    );
}

#[test]
fn a_refused_kytheos_token_is_an_error_never_an_anonymous_run() {
    let mock = Mock::start(vec![(
        "/v1/domain-check",
        401,
        json!({"error": "This token is not valid. Create a new one in the console."}),
    )]);
    let config = temp_dir();
    let o = run(
        &["domain-check", "example.com"],
        &mock.base,
        &config,
        Some("kx_live_BAD"),
    );
    assert_eq!(code(&o), 2);
    assert!(err(&o).contains("did not accept KYTHEOS_TOKEN"));
    assert!(out(&o).is_empty());
}

#[test]
fn a_malformed_kytheos_token_is_bad_input() {
    let config = temp_dir();
    let o = run(
        &["whoami"],
        "http://127.0.0.1:9",
        &config,
        Some("not a token"),
    );
    assert_eq!(code(&o), 2);
    assert!(err(&o).contains("kx_"));
}

#[test]
fn signed_in_domain_check_runs_on_the_api_with_the_bearer() {
    let report = kytheos_core::Report::new(
        "example.com",
        "domain-check",
        "domain-check/test",
        vec![kytheos_core::Check::new(
            "dmarc.policy",
            "DMARC policy",
            kytheos_core::Status::Fail,
            kytheos_core::Severity::High,
            "No DMARC record.",
        )],
    );
    let mut mock = Mock::start(vec![(
        "/v1/domain-check",
        200,
        serde_json::to_value(&report).expect("report"),
    )]);
    let config = temp_dir();
    let o = run(
        &["domain-check", "Example.COM", "--json", "--fail-on", "high"],
        &mock.base,
        &config,
        Some("kx_live_CIEXAMPLETOKEN"),
    );
    assert_eq!(code(&o), 1, "{}", err(&o));
    let v: Value = serde_json::from_slice(&o.stdout).expect("JSON");
    assert_eq!(v, serde_json::to_value(&report).expect("report"));
    let seen = mock.seen();
    assert_eq!(seen[0].path, "/v1/domain-check?domain=example.com");
    assert_eq!(
        seen[0].authorization.as_deref(),
        Some("Bearer kx_live_CIEXAMPLETOKEN")
    );
}

#[test]
fn signed_in_headers_check_runs_on_the_api() {
    let body = json!({
        "report": kytheos_core::Report::new("https://example.com/", "headers-check", "headers-check/test", vec![]),
        "url": "https://example.com/",
        "upgraded_from_http": false,
        "redirects": [],
        "final_url": "https://example.com/",
        "http_status": 200,
        "cookie_names": []
    });
    let mut mock = Mock::start(vec![("/v1/headers-check", 200, body.clone())]);
    let config = temp_dir();
    let o = run(
        &["headers-check", "https://example.com/", "--json"],
        &mock.base,
        &config,
        Some("kx_live_CIEXAMPLETOKEN"),
    );
    assert_eq!(code(&o), 0, "{}", err(&o));
    let v: Value = serde_json::from_slice(&o.stdout).expect("JSON");
    assert_eq!(v, body);
    assert!(mock.seen()[0]
        .path
        .starts_with("/v1/headers-check?url=https%3A%2F%2Fexample.com%2F"));
}

#[test]
fn local_flag_never_calls_the_api() {
    // The mock would answer 599 to anything; an invalid domain stops before any lookup.
    let mut mock = Mock::start(vec![]);
    let config = temp_dir();
    let o = run(
        &["domain-check", "not a domain", "--local"],
        &mock.base,
        &config,
        Some("kx_live_CIEXAMPLETOKEN"),
    );
    assert_eq!(code(&o), 2);
    assert!(mock.seen().is_empty());
}

#[test]
fn offline_checks_never_send_anything_when_signed_in() {
    let mut mock = Mock::start(vec![]);
    let config = temp_dir();
    seed_login(&config, &mock.base, u64::MAX / 2);
    let mut cmd = Command::new(BIN);
    let o = cmd
        .args(["prompt-check", "-"])
        .env("KYTHEOS_CONSOLE_URL", &mock.base)
        .env("KYTHEOS_API_URL", &mock.base)
        .env("KYTHEOS_CONFIG_DIR", &config)
        .env("KYTHEOS_CREDENTIAL_STORE", "file")
        .env("KYTHEOS_TOKEN", "kx_live_CIEXAMPLETOKEN")
        .stdin(Stdio::null())
        .output()
        .expect("run");
    assert!(String::from_utf8_lossy(&o.stderr).contains("empty") || o.status.code() == Some(2));
    assert!(mock.seen().is_empty());
}

#[test]
fn logout_revokes_at_the_console_and_removes_the_file() {
    let mut mock = Mock::start(vec![("/oauth/revoke", 200, json!({}))]);
    let config = temp_dir();
    seed_login(&config, &mock.base, 0);
    let o = run(&["logout"], &mock.base, &config, None);
    assert_eq!(code(&o), 0, "{}", err(&o));
    assert!(out(&o).contains("Signed out"));
    let seen = mock.seen();
    assert_eq!(seen[0].form("token").as_deref(), Some("kx_rt_refresh1"));
    assert_eq!(seen[0].form("client_id").as_deref(), Some("kytheos-cli"));
    assert!(!credentials_file(&config).exists());
}

#[test]
fn logout_works_offline() {
    let config = temp_dir();
    // Port 9 (discard) on loopback: nothing listens, the connection is refused at once.
    seed_login(&config, "http://127.0.0.1:9", 0);
    let o = run(&["logout"], "http://127.0.0.1:9", &config, None);
    assert_eq!(code(&o), 0, "{}", err(&o));
    assert!(out(&o).contains("could not be reached"));
    assert!(!credentials_file(&config).exists());
}

#[test]
fn tokens_never_travel_over_plain_http_to_another_host() {
    let config = temp_dir();
    for url in [
        "http://app.kytheos.com",
        "ftp://localhost",
        "https://user:pw@app.kytheos.com",
    ] {
        let o = run(&["login"], url, &config, None);
        assert_eq!(code(&o), 2, "{url}");
        assert!(
            err(&o).contains("KYTHEOS_CONSOLE_URL"),
            "{url}: {}",
            err(&o)
        );
    }
    let mut cmd = Command::new(BIN);
    let o = cmd
        .args(["whoami"])
        .env("KYTHEOS_API_URL", "http://api.kytheos.com")
        .env("KYTHEOS_CONFIG_DIR", &config)
        .env("KYTHEOS_CREDENTIAL_STORE", "file")
        .env("KYTHEOS_TOKEN", "kx_live_CIEXAMPLETOKEN")
        .output()
        .expect("run");
    assert_eq!(o.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&o.stderr).contains("KYTHEOS_API_URL"));
}

fn credits_body() -> Value {
    json!({
        "org_id": "org_acme0123456789",
        "plan": "free",
        "plan_name": "Free",
        "monthly_credits": 100,
        "balance": 100,
        "spendable": 99,
        "reserved": 1,
        "remaining": 99,
        "next_expiry": {"at": 1_798_761_600_000_i64, "amount": 99},
        "monthly_grant": {"month": "2026-11", "granted": true, "amount": 100, "next_at": 1_796_083_200_000_i64},
        "recent": [{"kind": "grant", "product": null, "amount": 100, "at": 1_795_867_200_000_i64}]
    })
}

#[test]
fn credits_shows_the_balance_plan_and_recent_use() {
    let mut mock = Mock::start(vec![("/v1/credits", 200, credits_body())]);
    let config = temp_dir();
    let o = run(
        &["credits"],
        &mock.base,
        &config,
        Some("kx_live_CIEXAMPLETOKEN"),
    );
    assert_eq!(code(&o), 0, "{}", err(&o));
    let text = out(&o);
    assert!(text.contains("Available now: 99 credits"), "{text}");
    assert!(
        text.contains("Held for runs in progress: 1 credit"),
        "{text}"
    );
    assert!(
        text.contains("Plan: Free, 100 free credits a month, next on 1 Dec 2026"),
        "{text}"
    );
    assert!(
        text.contains("Next expiry: 99 credits, use by 31 Dec 2026"),
        "{text}"
    );
    assert!(text.contains("Recent use"), "{text}");
    let seen = mock.seen();
    assert_eq!(seen[0].method, "GET");
    assert_eq!(
        seen[0].authorization.as_deref(),
        Some("Bearer kx_live_CIEXAMPLETOKEN")
    );
}

#[test]
fn credits_json_prints_the_api_answer() {
    let mock = Mock::start(vec![("/v1/credits", 200, credits_body())]);
    let config = temp_dir();
    let o = run(
        &["credits", "--json"],
        &mock.base,
        &config,
        Some("kx_live_CIEXAMPLETOKEN"),
    );
    assert_eq!(code(&o), 0, "{}", err(&o));
    let v: Value = serde_json::from_slice(&o.stdout).expect("JSON");
    assert_eq!(v["spendable"], 99);
    assert_eq!(v["plan"], "free");
}

#[test]
fn credits_needs_a_sign_in() {
    let config = temp_dir();
    let o = run(&["credits"], "http://127.0.0.1:9", &config, None);
    assert_eq!(code(&o), 1);
    assert!(err(&o).contains("not signed in"));
}

#[test]
fn credits_passes_on_a_console_that_is_not_ready() {
    let mock = Mock::start(vec![(
        "/v1/credits",
        503,
        json!({"error": "Signed in use of the API is not available yet."}),
    )]);
    let config = temp_dir();
    let o = run(
        &["credits"],
        &mock.base,
        &config,
        Some("kx_live_CIEXAMPLETOKEN"),
    );
    assert_eq!(code(&o), 3);
    assert!(err(&o).contains("not available yet"), "{}", err(&o));
}

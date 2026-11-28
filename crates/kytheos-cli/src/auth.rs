//! `kytheos login`, `whoami`, `logout`, and the bearer token the network checks send.
//!
//! Sign in uses the OAuth 2.0 device authorisation grant (RFC 8628) against the Kytheos console
//! (`KYTHEOS_CONSOLE_URL`, default https://app.kytheos.com). The console gives a short code; the
//! person approves it in the browser; the CLI polls the token endpoint, honouring `interval` and
//! `slow_down`, and stores the refresh token (see `store.rs`). Access tokens live one hour and
//! are refreshed on demand; every refresh rotates the refresh token.
//!
//! In CI, `KYTHEOS_TOKEN` (an organisation API token, `kx_live_...`) takes precedence over any
//! stored sign in.
//!
//! Refreshes are serialised across processes with a lock file (`lock.rs`), so two commands run
//! at once never send the same refresh token twice (the console would treat that as theft and
//! end the sign in).
//!
//! Tokens only travel over HTTPS. Plain http is accepted for a console or API on this machine
//! (localhost, 127.0.0.1, [::1]) so the flow can be tried against a local console.

use std::process::ExitCode;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::Deserialize;
use serde_json::Value;

use crate::output::{self, print_json};
use crate::store::{self, Credentials, Organisation, Where};

pub const CLIENT_ID: &str = "kytheos-cli";
const DEFAULT_CONSOLE: &str = "https://app.kytheos.com";
const DEFAULT_API: &str = "https://api.kytheos.com";
const DEVICE_GRANT: &str = "urn:ietf:params:oauth:grant-type:device_code";
/// What `kytheos login` asks for. The console grants only what the approver's role allows (a
/// Viewer's sign in gets no `scans:run`, so paid checks stay with Owners, Admins and Members).
const SCOPE: &str = "checks:run reports:read scans:run";
/// RFC 8628 section 3.5: on slow_down, poll 5 seconds less often from then on.
const SLOW_DOWN_STEP: u64 = 5;
/// Never wait longer than this between polls, whatever the server asks.
const MAX_INTERVAL: u64 = 60;
/// Refresh an access token this long before it expires.
const EXPIRY_MARGIN: u64 = 60;

/// A problem that ends a command, with the exit code it maps to.
#[derive(Debug)]
pub struct Fail {
    pub code: u8,
    pub message: String,
}

impl Fail {
    pub(crate) fn new(code: u8, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
    pub fn exit(self) -> ExitCode {
        eprintln!("{}", self.message);
        ExitCode::from(self.code)
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Validate a console or API base URL: https, or http to this machine only. No credentials,
/// query or fragment. Returns it without a trailing slash.
pub fn base_url(value: &str, name: &str) -> Result<String, Fail> {
    let bad = |why: &str| Fail::new(output::EXIT_BAD_INPUT, format!("{name} {why}"));
    let url = url::Url::parse(value.trim()).map_err(|_| bad("is not a valid URL."))?;
    let local = matches!(
        url.host(),
        Some(url::Host::Domain("localhost"))
            | Some(url::Host::Ipv4(std::net::Ipv4Addr::LOCALHOST))
            | Some(url::Host::Ipv6(std::net::Ipv6Addr::LOCALHOST))
    );
    match url.scheme() {
        "https" => {}
        "http" if local => {}
        _ => {
            return Err(bad(
                "must start with https:// (plain http is accepted only for localhost), so tokens never travel unencrypted.",
            ))
        }
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(bad("must not contain a user name or password."));
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err(bad("must not contain a query or fragment."));
    }
    Ok(url.as_str().trim_end_matches('/').to_string())
}

fn env_url(var: &str, default: &str) -> Result<String, Fail> {
    match std::env::var(var) {
        Ok(v) if !v.trim().is_empty() => base_url(&v, var),
        _ => Ok(default.to_string()),
    }
}

pub fn console_url() -> Result<String, Fail> {
    env_url("KYTHEOS_CONSOLE_URL", DEFAULT_CONSOLE)
}

pub fn api_url() -> Result<String, Fail> {
    env_url("KYTHEOS_API_URL", DEFAULT_API)
}

/// HTTP client for the console and the API: no redirects (a token never follows one), a timeout.
pub fn client() -> Result<reqwest::Client, Fail> {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(30))
        .user_agent(concat!(
            "kytheos-cli/",
            env!("CARGO_PKG_VERSION"),
            " (+https://kytheos.com)"
        ))
        .build()
        .map_err(|e| {
            Fail::new(
                output::EXIT_INTERNAL,
                format!("Could not start the HTTP client: {e}"),
            )
        })
}

/// A JSON answer: status and body (an empty object when the body is not JSON).
struct Answer {
    status: u16,
    json: Value,
}

impl Answer {
    fn error_code(&self) -> &str {
        self.json.get("error").and_then(Value::as_str).unwrap_or("")
    }
    fn message(&self) -> Option<String> {
        self.json
            .get("error_description")
            .or_else(|| self.json.get("error"))
            .and_then(Value::as_str)
            .map(str::to_string)
    }
}

async fn read(resp: reqwest::Response) -> Answer {
    let status = resp.status().as_u16();
    let text = resp.text().await.unwrap_or_default();
    let json = serde_json::from_str(&text).unwrap_or(Value::Object(Default::default()));
    Answer { status, json }
}

fn unreachable(what: &str, e: &reqwest::Error) -> Fail {
    let why = if e.is_timeout() {
        "it did not answer in time".to_string()
    } else {
        "the connection failed".to_string()
    };
    Fail::new(
        output::EXIT_INTERNAL,
        format!("Could not reach {what}: {why}. Check your connection and try again."),
    )
}

async fn post_form(
    http: &reqwest::Client,
    url: &str,
    pairs: &[(&str, &str)],
) -> Result<Answer, reqwest::Error> {
    let body = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(pairs)
        .finish();
    let resp = http
        .post(url)
        .header("content-type", "application/x-www-form-urlencoded")
        .header("accept", "application/json")
        .body(body)
        .send()
        .await?;
    Ok(read(resp).await)
}

#[derive(Deserialize)]
struct DeviceCode {
    device_code: String,
    user_code: String,
    verification_uri: String,
    #[serde(default)]
    verification_uri_complete: Option<String>,
    expires_in: u64,
    #[serde(default)]
    interval: Option<u64>,
}

#[derive(Deserialize)]
struct TokenSet {
    access_token: String,
    #[serde(default)]
    expires_in: Option<u64>,
    refresh_token: String,
    #[serde(default)]
    scope: Option<String>,
    #[serde(default)]
    organisation: Option<Organisation>,
    #[serde(default)]
    plan: Option<String>,
}

impl TokenSet {
    fn into_credentials(self, console: &str) -> Credentials {
        Credentials {
            console_url: console.to_string(),
            refresh_token: self.refresh_token,
            access_token: Some(self.access_token),
            access_expires_at: Some(now() + self.expires_in.unwrap_or(3600)),
            organisation: self.organisation,
            plan: self.plan,
            scope: self.scope,
        }
    }
}

fn token_shaped(t: &str) -> bool {
    t.starts_with("kx_")
        && t.len() <= 512
        && t.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Open the approval page in the browser, only when it is on the console itself. Never fails.
fn open_browser(url: &str, console: &str) -> bool {
    let same_origin = url::Url::parse(url)
        .ok()
        .zip(url::Url::parse(console).ok())
        .is_some_and(|(a, b)| a.origin() == b.origin());
    if !same_origin {
        return false;
    }
    let mut cmd = if cfg!(target_os = "macos") {
        let mut c = std::process::Command::new("open");
        c.arg(url);
        c
    } else if cfg!(target_os = "windows") {
        // rundll32 takes the URL as one argument; `cmd /c start` would split it at every `&`.
        let mut c = std::process::Command::new("rundll32");
        c.arg("url.dll,FileProtocolHandler").arg(url);
        c
    } else {
        let mut c = std::process::Command::new("xdg-open");
        c.arg(url);
        c
    };
    cmd.stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .is_ok()
}

/// `kytheos login`.
pub async fn login(no_browser: bool, json: bool) -> ExitCode {
    match login_inner(no_browser, json).await {
        Ok(code) => code,
        Err(f) => f.exit(),
    }
}

async fn login_inner(no_browser: bool, json: bool) -> Result<ExitCode, Fail> {
    let console = console_url()?;
    let http = client()?;
    let previous = store::load(&console).ok().flatten();

    let start = post_form(
        &http,
        &format!("{console}/oauth/device/code"),
        &[("client_id", CLIENT_ID), ("scope", SCOPE)],
    )
    .await
    .map_err(|e| unreachable("the Kytheos console", &e))?;
    if start.status != 200 {
        let msg = start
            .message()
            .unwrap_or_else(|| format!("The console answered {}.", start.status));
        return Err(Fail::new(
            output::EXIT_INTERNAL,
            format!("Sign in could not start: {msg}"),
        ));
    }
    let device: DeviceCode = serde_json::from_value(start.json).map_err(|_| {
        Fail::new(
            output::EXIT_INTERNAL,
            "The console sent an answer this version of kytheos does not understand.",
        )
    })?;

    // The code and link go to standard error, so `--json` output stays one JSON document.
    eprintln!();
    eprintln!("To sign in, open {}", device.verification_uri);
    eprintln!("and enter the code  {}", device.user_code);
    let complete = device
        .verification_uri_complete
        .clone()
        .unwrap_or_else(|| device.verification_uri.clone());
    let skip = no_browser || std::env::var_os("KYTHEOS_NO_BROWSER").is_some();
    if !skip && open_browser(&complete, &console) {
        eprintln!("Your browser is opening the page. Check the code matches before you approve.");
    }
    eprintln!(
        "Waiting for approval (the code works for {} minutes)...",
        device.expires_in.div_ceil(60)
    );

    let deadline = Instant::now() + Duration::from_secs(device.expires_in.min(3600));
    let mut interval = device.interval.unwrap_or(5).min(MAX_INTERVAL);
    let tokens = loop {
        tokio::time::sleep(Duration::from_secs(interval)).await;
        if Instant::now() >= deadline {
            return Err(Fail::new(
                output::EXIT_FINDINGS,
                "The code has expired. Run kytheos login again for a new one.",
            ));
        }
        let answer = match post_form(
            &http,
            &format!("{console}/oauth/token"),
            &[
                ("grant_type", DEVICE_GRANT),
                ("device_code", &device.device_code),
                ("client_id", CLIENT_ID),
            ],
        )
        .await
        {
            Ok(a) => a,
            // A dropped connection while waiting is worth another try at the next interval.
            Err(_) => continue,
        };
        if answer.status == 200 {
            break serde_json::from_value::<TokenSet>(answer.json).map_err(|_| {
                Fail::new(
                    output::EXIT_INTERNAL,
                    "The console sent an answer this version of kytheos does not understand.",
                )
            })?;
        }
        match answer.error_code() {
            "authorization_pending" => {}
            "slow_down" | "too_many_requests" => {
                interval = (interval + SLOW_DOWN_STEP).min(MAX_INTERVAL);
            }
            "expired_token" => {
                return Err(Fail::new(
                    output::EXIT_FINDINGS,
                    "The code has expired. Run kytheos login again for a new one.",
                ))
            }
            "access_denied" => {
                return Err(Fail::new(
                    output::EXIT_FINDINGS,
                    "The sign in was declined in the browser. Run kytheos login to try again.",
                ))
            }
            _ => {
                let msg = answer
                    .message()
                    .unwrap_or_else(|| format!("The console answered {}.", answer.status));
                return Err(Fail::new(
                    output::EXIT_INTERNAL,
                    format!("Sign in stopped: {msg}"),
                ));
            }
        }
    };

    if !token_shaped(&tokens.access_token) || !token_shaped(&tokens.refresh_token) {
        return Err(Fail::new(
            output::EXIT_INTERNAL,
            "The console sent tokens this version of kytheos does not understand.",
        ));
    }
    let creds = tokens.into_credentials(&console);
    let place = store::save(&creds, None).map_err(|e| Fail::new(output::EXIT_INTERNAL, e))?;

    // A sign in that this one replaces is ended at the console too.
    if let Some((old, _)) = previous {
        if old.refresh_token != creds.refresh_token {
            let _ = revoke(&http, &console, &old.refresh_token).await;
        }
    }

    if json {
        let out = serde_json::json!({
            "signed_in": true,
            "console": console,
            "organisation": creds.organisation,
            "plan": creds.plan,
            "scopes": scopes(creds.scope.as_deref()),
            "stored_in": match place { Where::Keychain => "keychain", Where::File => "file" },
        });
        if let Err(code) = print_json(&out) {
            return Ok(code);
        }
    } else {
        match &creds.organisation {
            Some(o) => println!("\nSigned in to {} ({}).", o.name, o.id),
            None => println!("\nSigned in."),
        }
        if let Some(p) = &creds.plan {
            println!("Plan: {p}");
        }
        println!("Sign in kept in {}.", place.describe());
        println!(
            "Network checks (domain-check, headers-check) now run on the Kytheos API with your organisation's limits, and the paid checks (secrets-check, dependency-check, config-check) use its credits. Offline checks still run only on this computer."
        );
    }
    Ok(ExitCode::SUCCESS)
}

fn scopes(scope: Option<&str>) -> Vec<String> {
    scope
        .unwrap_or("")
        .split_whitespace()
        .map(str::to_string)
        .collect()
}

async fn revoke(http: &reqwest::Client, console: &str, token: &str) -> Result<(), reqwest::Error> {
    post_form(
        http,
        &format!("{console}/oauth/revoke"),
        &[("token", token), ("client_id", CLIENT_ID)],
    )
    .await
    .map(|_| ())
}

/// Where the bearer token came from.
pub enum Source {
    /// `KYTHEOS_TOKEN`.
    Env(String),
    /// `kytheos login`, with where it is stored.
    Login(Credentials, Where),
}

/// The sign in to use, if any. `KYTHEOS_TOKEN` wins over a stored login.
pub fn signed_in() -> Result<Option<Source>, Fail> {
    if let Ok(t) = std::env::var("KYTHEOS_TOKEN") {
        let t = t.trim().to_string();
        if !t.is_empty() {
            if !token_shaped(&t) {
                return Err(Fail::new(
                    output::EXIT_BAD_INPUT,
                    "KYTHEOS_TOKEN does not look like a Kytheos token (they start with kx_). Create one on the API tokens page of the console.",
                ));
            }
            return Ok(Some(Source::Env(t)));
        }
    }
    let console = console_url()?;
    store::load(&console)
        .map(|found| found.map(|(c, w)| Source::Login(c, w)))
        .map_err(|e| Fail::new(output::EXIT_INTERNAL, e))
}

const LOGIN_AGAIN: &str = "Your sign in has ended. Run kytheos login to sign in again.";

/// Exchange the refresh token for a new pair and store it.
async fn refresh(
    http: &reqwest::Client,
    creds: &mut Credentials,
    place: Where,
) -> Result<(), Fail> {
    let answer = post_form(
        http,
        &format!("{}/oauth/token", creds.console_url),
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", &creds.refresh_token),
            ("client_id", CLIENT_ID),
        ],
    )
    .await
    .map_err(|e| unreachable("the Kytheos console", &e))?;
    if answer.status != 200 {
        if matches!(answer.error_code(), "invalid_grant" | "invalid_token") {
            let _ = store::delete(&creds.console_url);
            return Err(Fail::new(output::EXIT_BAD_INPUT, LOGIN_AGAIN));
        }
        let msg = answer
            .message()
            .unwrap_or_else(|| format!("The console answered {}.", answer.status));
        return Err(Fail::new(
            output::EXIT_INTERNAL,
            format!("Could not renew your sign in: {msg}"),
        ));
    }
    let set: TokenSet = serde_json::from_value(answer.json).map_err(|_| {
        Fail::new(
            output::EXIT_INTERNAL,
            "The console sent an answer this version of kytheos does not understand.",
        )
    })?;
    if !token_shaped(&set.access_token) || !token_shaped(&set.refresh_token) {
        return Err(Fail::new(
            output::EXIT_INTERNAL,
            "The console sent tokens this version of kytheos does not understand.",
        ));
    }
    let mut next = set.into_credentials(&creds.console_url);
    next.organisation = next.organisation.or(creds.organisation.take());
    next.plan = next.plan.or(creds.plan.take());
    next.scope = next.scope.or(creds.scope.take());
    *creds = next;
    // Keep the rotated refresh token: the old one no longer works.
    store::save(creds, Some(place)).map_err(|e| Fail::new(output::EXIT_INTERNAL, e))?;
    Ok(())
}

/// Refresh under the cross process lock. After waiting for it, the stored sign in is read again:
/// when another kytheos process rotated the tokens meanwhile, its fresh access token is used and
/// the old refresh token is never sent.
async fn refresh_locked(
    http: &reqwest::Client,
    creds: &mut Credentials,
    place: Where,
    force: bool,
) -> Result<(), Fail> {
    let path = crate::lock::path_for(&store::config_dir(), &creds.console_url);
    let _lock = crate::lock::acquire(&path, crate::lock::WAIT_FOR, crate::lock::STALE_AFTER)
        .await
        .map_err(|e| Fail::new(output::EXIT_INTERNAL, e))?;
    match store::load(&creds.console_url) {
        Ok(Some((stored, _))) if stored.refresh_token != creds.refresh_token => {
            let fresh = stored.access_token.is_some()
                && stored
                    .access_expires_at
                    .is_some_and(|at| at > now() + EXPIRY_MARGIN);
            // Our own tokens are already spent; continue from the other process's.
            let rejected = creds.access_token.clone();
            *creds = stored;
            if fresh && (!force || creds.access_token != rejected) {
                return Ok(());
            }
        }
        // Signed out meanwhile (kytheos logout, or reuse detection in another process).
        Ok(None) => return Err(Fail::new(output::EXIT_BAD_INPUT, LOGIN_AGAIN)),
        _ => {}
    }
    refresh(http, creds, place).await
}

/// A bearer token ready to send, refreshed when needed.
pub struct Bearer {
    source: Source,
}

impl Bearer {
    pub fn new(source: Source) -> Self {
        Self { source }
    }

    pub fn is_env(&self) -> bool {
        matches!(self.source, Source::Env(_))
    }

    async fn token(&mut self, http: &reqwest::Client, force: bool) -> Result<String, Fail> {
        match &mut self.source {
            Source::Env(t) => Ok(t.clone()),
            Source::Login(creds, place) => {
                let fresh = creds.access_token.is_some()
                    && creds
                        .access_expires_at
                        .is_some_and(|at| at > now() + EXPIRY_MARGIN);
                if force || !fresh {
                    refresh_locked(http, creds, *place, force).await?;
                }
                creds
                    .access_token
                    .clone()
                    .ok_or_else(|| Fail::new(output::EXIT_BAD_INPUT, LOGIN_AGAIN))
            }
        }
    }
}

/// A body to POST: bytes, its content type and the file name the report shows.
pub struct Upload {
    pub bytes: Vec<u8>,
    pub content_type: &'static str,
    pub filename: String,
}

/// GET a Kytheos API path with the bearer token. A 401 with a stored login refreshes once and
/// tries again. Answers other than 2xx become a `Fail` with the API's own message.
pub async fn api_get(
    http: &reqwest::Client,
    bearer: &mut Bearer,
    url: &str,
) -> Result<Value, Fail> {
    api_send(http, bearer, url, None).await
}

/// GET (no upload) or POST (with one) a Kytheos API path with the bearer token, as `api_get`.
pub async fn api_send(
    http: &reqwest::Client,
    bearer: &mut Bearer,
    url: &str,
    upload: Option<&Upload>,
) -> Result<Value, Fail> {
    let mut retried = false;
    loop {
        let token = bearer.token(http, retried).await?;
        let req = match upload {
            None => http.get(url),
            Some(u) => http
                .post(url)
                .header("content-type", u.content_type)
                .header("x-kytheos-filename", u.filename.as_str())
                .body(u.bytes.clone()),
        };
        let resp = req
            .bearer_auth(&token)
            .header("accept", "application/json")
            .send()
            .await
            .map_err(|e| unreachable("the Kytheos API", &e))?;
        let answer = read(resp).await;
        if (200..300).contains(&answer.status) {
            return Ok(answer.json);
        }
        if answer.status == 401 && !retried && !bearer.is_env() {
            retried = true;
            continue;
        }
        let api_msg = answer.message();
        let (code, msg) = match answer.status {
            401 if bearer.is_env() => (
                output::EXIT_BAD_INPUT,
                format!(
                    "The Kytheos API did not accept KYTHEOS_TOKEN: {}",
                    api_msg.unwrap_or_else(|| "the token is not valid.".into())
                ),
            ),
            401 => (output::EXIT_BAD_INPUT, LOGIN_AGAIN.to_string()),
            402 => (
                output::EXIT_BAD_INPUT,
                api_msg
                    .unwrap_or_else(|| "Your organisation needs more credits for this run.".into()),
            ),
            403 => (
                output::EXIT_BAD_INPUT,
                match api_msg {
                    Some(m) if m.contains("scans:run") && !bearer.is_env() => {
                        format!("{m} Run kytheos login again to sign in with paid checks included.")
                    }
                    Some(m) => m,
                    None => "This token does not include this check.".into(),
                },
            ),
            429 if upload.is_some() => (
                output::EXIT_INTERNAL,
                api_msg.unwrap_or_else(|| "Too many scans for now. Try again in a minute.".into()),
            ),
            429 => (
                output::EXIT_INTERNAL,
                format!(
                    "{} Run with --local to check from this computer instead.",
                    api_msg.unwrap_or_else(|| "Your plan's limit is reached for now.".into())
                ),
            ),
            503 if upload.is_some() => (
                output::EXIT_INTERNAL,
                api_msg.unwrap_or_else(|| {
                    "The scanner is not available right now. Try again later.".into()
                }),
            ),
            503 => (
                output::EXIT_INTERNAL,
                format!(
                    "{} Run with --local to check from this computer instead.",
                    api_msg.unwrap_or_else(|| "Signed in checks are not available yet.".into())
                ),
            ),
            400 | 404 | 413 => (
                output::EXIT_BAD_INPUT,
                api_msg.unwrap_or_else(|| format!("The API answered {}.", answer.status)),
            ),
            s => (
                output::EXIT_INTERNAL,
                api_msg.unwrap_or_else(|| {
                    format!("The Kytheos API answered {s}. Try again in a minute.")
                }),
            ),
        };
        return Err(Fail::new(code, msg));
    }
}

/// `kytheos whoami`.
pub async fn whoami(json: bool) -> ExitCode {
    match whoami_inner(json).await {
        Ok(code) => code,
        Err(f) => f.exit(),
    }
}

async fn whoami_inner(json: bool) -> Result<ExitCode, Fail> {
    let Some(source) = signed_in()? else {
        if json {
            if let Err(code) = print_json(&serde_json::json!({ "signed_in": false })) {
                return Ok(code);
            }
        }
        return Err(Fail::new(
            output::EXIT_FINDINGS,
            "You are not signed in. Run kytheos login, or set KYTHEOS_TOKEN in CI.",
        ));
    };
    let api = api_url()?;
    let http = client()?;
    let mut bearer = Bearer::new(source);
    let from_env = bearer.is_env();
    let mut info = api_get(&http, &mut bearer, &format!("{api}/v1/whoami")).await?;
    if json {
        if let Value::Object(map) = &mut info {
            map.insert("signed_in".into(), Value::Bool(true));
            map.insert(
                "source".into(),
                Value::String(if from_env { "KYTHEOS_TOKEN" } else { "login" }.into()),
            );
        }
        if let Err(code) = print_json(&info) {
            return Ok(code);
        }
        return Ok(ExitCode::SUCCESS);
    }
    let text = |v: &Value, path: &[&str]| {
        path.iter()
            .try_fold(v, |v, k| v.get(*k))
            .and_then(Value::as_str)
            .map(str::to_string)
    };
    let org_name = text(&info, &["organisation", "name"]).unwrap_or_default();
    let org_id = text(&info, &["organisation", "id"]).unwrap_or_default();
    println!("Organisation: {org_name} ({org_id})");
    if let Some(p) = text(&info, &["plan"]) {
        println!("Plan: {p}");
    }
    let scopes: Vec<&str> = info
        .get("scopes")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    println!("Scopes: {}", scopes.join(", "));
    let kind = match text(&info, &["token", "kind"]).as_deref() {
        Some("api_token") => "organisation API token",
        Some("cli_session") => "CLI sign in",
        _ => "token",
    };
    if from_env {
        println!("Signed in with an {kind} from KYTHEOS_TOKEN.");
    } else {
        println!("Signed in with a {kind} (kytheos login).");
    }
    Ok(ExitCode::SUCCESS)
}

/// `kytheos logout`: end the sign in at the console, then remove it from this computer.
pub async fn logout(json: bool) -> ExitCode {
    match logout_inner(json).await {
        Ok(code) => code,
        Err(f) => f.exit(),
    }
}

async fn logout_inner(json: bool) -> Result<ExitCode, Fail> {
    let console = console_url()?;
    let found = store::load(&console).map_err(|e| Fail::new(output::EXIT_INTERNAL, e))?;
    let mut revoked = false;
    let mut reached = true;
    if let Some((creds, _)) = &found {
        let http = client()?;
        // Revoking the refresh token ends its whole family at the console, access token included.
        match revoke(&http, &console, &creds.refresh_token).await {
            Ok(()) => revoked = true,
            Err(_) => reached = false,
        }
    }
    let removed = store::delete(&console).map_err(|e| Fail::new(output::EXIT_INTERNAL, e))?;
    let env_set = std::env::var("KYTHEOS_TOKEN").is_ok_and(|t| !t.trim().is_empty());
    if json {
        let out = serde_json::json!({
            "signed_in": false,
            "removed": removed,
            "revoked": revoked,
            "kytheos_token_set": env_set,
        });
        if let Err(code) = print_json(&out) {
            return Ok(code);
        }
    } else if found.is_none() && !removed {
        println!("You were not signed in on this computer.");
    } else if reached {
        println!("Signed out. The sign in is ended at Kytheos and removed from this computer.");
    } else {
        println!(
            "Signed out on this computer. The console could not be reached to end the sign in there; it ends by itself within 30 days, or revoke it from the console."
        );
    }
    if env_set && !json {
        eprintln!("KYTHEOS_TOKEN is still set in this shell, so checks keep using it.");
    }
    Ok(ExitCode::SUCCESS)
}

//! The checks: pure functions from one HTTP response to [`Check`]s. No I/O.
//!
//! Cookie values are never read into a check: only names and attributes.

use crate::fetch::PROBE_ORIGIN;
use kytheos_core::net::HttpResponse;
use kytheos_core::{Check, Severity, Status};
use kytheos_domain::headers::{directive, frame_ancestors_restrictive, script_weaknesses};

const REF_HSTS: &str = "https://www.rfc-editor.org/rfc/rfc6797";
const REF_PRELOAD: &str = "https://hstspreload.org/";
const REF_CSP: &str = "https://www.w3.org/TR/CSP3/";
const REF_CSP_STRICT: &str =
    "https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html";
const REF_FRAMING: &str =
    "https://cheatsheetseries.owasp.org/cheatsheets/Clickjacking_Defense_Cheat_Sheet.html";
const REF_NOSNIFF: &str = "https://fetch.spec.whatwg.org/#x-content-type-options-header";
const REF_REFERRER: &str = "https://www.w3.org/TR/referrer-policy/";
const REF_PERMISSIONS: &str = "https://www.w3.org/TR/permissions-policy/";
const REF_ISOLATION: &str =
    "https://html.spec.whatwg.org/multipage/browsers.html#cross-origin-opener-policies";
const REF_COOKIES: &str = "https://httpwg.org/http-extensions/draft-ietf-httpbis-rfc6265bis.html";
const REF_HEADERS: &str = "https://owasp.org/www-project-secure-headers/";
const REF_CORS: &str = "https://fetch.spec.whatwg.org/#http-cors-protocol";
const REF_CACHE: &str = "https://www.rfc-editor.org/rfc/rfc9111";

/// Six months: the shortest HSTS max-age we accept as protection.
const HSTS_MIN: u64 = 15_552_000;
/// One year: the max-age the preload list asks for.
const HSTS_PRELOAD: u64 = 31_536_000;
/// Longest header value shown in evidence.
const SHOW_CHARS: usize = 300;
/// Most cookies listed in evidence.
const SHOW_COOKIES: usize = 20;

/// A header value made safe to show: control characters removed and cut to a readable length.
pub fn shown(value: &str) -> String {
    let clean: String = value
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let clean = clean.trim();
    if clean.chars().count() > SHOW_CHARS {
        let cut: String = clean.chars().take(SHOW_CHARS).collect();
        format!("{cut}…")
    } else {
        clean.to_string()
    }
}

/// Every value of a header, in order. Names in `HttpResponse` are lower case already.
fn values<'a>(r: &'a HttpResponse, name: &str) -> Vec<&'a str> {
    r.headers
        .iter()
        .filter(|(k, _)| k == name)
        .map(|(_, v)| v.as_str())
        .collect()
}

fn evidence_of(r: &HttpResponse, name: &str, label: &str) -> String {
    let v = values(r, name);
    if v.is_empty() {
        format!("No {label} header")
    } else {
        shown(&v.join(", "))
    }
}

// ───────────────────────── Strict-Transport-Security ─────────────────────────

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Hsts {
    pub max_age: Option<u64>,
    pub include_subdomains: bool,
    pub preload: bool,
}

pub fn parse_hsts(value: &str) -> Hsts {
    let mut h = Hsts::default();
    for part in value.split(';') {
        let part = part.trim();
        let (k, v) = part.split_once('=').unwrap_or((part, ""));
        match k.trim().to_ascii_lowercase().as_str() {
            "max-age" => h.max_age = v.trim().trim_matches('"').parse().ok(),
            "includesubdomains" => h.include_subdomains = true,
            "preload" => h.preload = true,
            _ => {}
        }
    }
    h
}

pub fn hsts(r: &HttpResponse) -> Check {
    let title = "Strict Transport Security";
    // Browsers use the first header when several are sent (RFC 6797 section 8.1).
    let Some(raw) = values(r, "strict-transport-security").first().copied() else {
        return Check::new(
            "headers.hsts",
            title,
            Status::Fail,
            Severity::Medium,
            "HSTS is not set, so a visitor's first request can be downgraded to plain HTTP by an attacker on the network.",
        )
        .evidence("Strict-Transport-Security", "No Strict-Transport-Security header")
        .fix("Send Strict-Transport-Security: max-age=31536000; includeSubDomains on every HTTPS response.")
        .reference(REF_HSTS);
    };
    let h = parse_hsts(raw);
    let ev = shown(raw);
    let base = |status, severity, summary: &str| {
        Check::new("headers.hsts", title, status, severity, summary)
            .evidence("Strict-Transport-Security", ev.clone())
            .reference(REF_HSTS)
    };
    match h.max_age {
        None => base(
            Status::Fail,
            Severity::Medium,
            "The HSTS header has no valid max-age, so browsers ignore it.",
        )
        .fix("Use Strict-Transport-Security: max-age=31536000; includeSubDomains"),
        Some(0) => base(
            Status::Fail,
            Severity::Medium,
            "HSTS is switched off with max-age=0, which tells browsers to forget it.",
        )
        .fix("Set max-age to at least 31536000 (one year) once every subdomain serves HTTPS."),
        Some(age) if age < HSTS_MIN => base(
            Status::Warn,
            Severity::Medium,
            &format!(
                "HSTS lasts only {}, so protection lapses between visits.",
                duration_text(age)
            ),
        )
        .fix("Raise max-age to at least 31536000 (one year)."),
        Some(age) if !h.include_subdomains => base(
            Status::Warn,
            Severity::Low,
            &format!(
                "HSTS lasts {} but does not cover subdomains, so cookies for the whole domain can still leak over plain HTTP on a subdomain.",
                duration_text(age)
            ),
        )
        .fix("Add includeSubDomains once every subdomain serves HTTPS."),
        Some(age) if h.preload && age < HSTS_PRELOAD => base(
            Status::Warn,
            Severity::Low,
            "The header asks for preload, but the preload list needs a max-age of at least one year.",
        )
        .fix("Set max-age=31536000 or more, keep includeSubDomains and preload, then submit the domain at hstspreload.org.")
        .reference(REF_PRELOAD),
        Some(age) => {
            let preload = if h.preload {
                " It asks to be preloaded into browsers."
            } else {
                ""
            };
            base(
                Status::Pass,
                Severity::Medium,
                &format!(
                    "Browsers use HTTPS only for this site and its subdomains for {}.{preload}",
                    duration_text(age)
                ),
            )
        }
    }
}

fn duration_text(seconds: u64) -> String {
    const DAY: u64 = 86_400;
    if seconds >= 365 * DAY {
        let years = seconds / (365 * DAY);
        if years == 1 {
            "one year".into()
        } else {
            format!("{years} years")
        }
    } else if seconds >= DAY {
        let days = seconds / DAY;
        if days == 1 {
            "one day".into()
        } else {
            format!("{days} days")
        }
    } else {
        format!("{seconds} seconds")
    }
}

// ───────────────────────── Content-Security-Policy ─────────────────────────

/// Every enforced policy. One header can carry several policies separated by commas.
fn policies<'a>(r: &'a HttpResponse, name: &str) -> Vec<&'a str> {
    values(r, name)
        .into_iter()
        .flat_map(|v| v.split(','))
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .collect()
}

fn uses_nonce_or_strict_dynamic(policy: &str) -> bool {
    let sources = directive(policy, "script-src").or_else(|| directive(policy, "default-src"));
    sources.is_some_and(|s| {
        s.iter()
            .any(|x| x.starts_with("'nonce-") || x.starts_with("'sha") || x == "'strict-dynamic'")
    })
}

pub fn csp(r: &HttpResponse) -> Check {
    let title = "Content Security Policy";
    let enforced = policies(r, "content-security-policy");
    let report_only = policies(r, "content-security-policy-report-only");
    if enforced.is_empty() {
        let c = if report_only.is_empty() {
            Check::new(
                "headers.csp",
                title,
                Status::Fail,
                Severity::Medium,
                "No Content Security Policy, so a script injected into the page runs without restriction.",
            )
            .evidence("Content-Security-Policy", "No Content-Security-Policy header")
        } else {
            Check::new(
                "headers.csp",
                title,
                Status::Warn,
                Severity::Medium,
                "A Content Security Policy is set in report only mode, so it reports problems but blocks nothing.",
            )
            .evidence(
                "Content-Security-Policy-Report-Only",
                shown(&report_only.join(", ")),
            )
        };
        return c
            .fix("Send Content-Security-Policy with a script-src that uses nonces and 'strict-dynamic', plus object-src 'none' and base-uri 'none'. Test it in report only mode first, then enforce it.")
            .reference(REF_CSP_STRICT);
    }
    // Each policy is enforced on its own, so the strictest one bounds what scripts may do.
    let weaknesses: Vec<Vec<&'static str>> =
        enforced.iter().map(|p| script_weaknesses(p)).collect();
    let strongest = weaknesses
        .iter()
        .min_by_key(|w| w.len())
        .cloned()
        .unwrap_or_default();
    let mut c = if strongest.is_empty() {
        let how = if enforced.iter().any(|p| uses_nonce_or_strict_dynamic(p)) {
            "It uses nonces or hashes, the strongest way to limit scripts."
        } else {
            "It limits scripts to named sources; nonces with 'strict-dynamic' are stronger still."
        };
        Check::new(
            "headers.csp",
            title,
            Status::Pass,
            Severity::Medium,
            format!("A Content Security Policy limits which scripts can run. {how}"),
        )
    } else {
        Check::new(
            "headers.csp",
            title,
            Status::Warn,
            Severity::Medium,
            format!(
                "A Content Security Policy is set but does not stop injected scripts well: {}.",
                strongest.join("; ")
            ),
        )
        .fix("Use script-src 'nonce-{random}' 'strict-dynamic' (or 'self' and named hosts) without 'unsafe-inline', 'unsafe-eval', * or bare schemes such as https:.")
    };
    for p in &enforced {
        c = c.evidence("Content-Security-Policy", shown(p));
    }
    c.reference(REF_CSP_STRICT)
}

/// object-src and base-uri: two directives a strict policy needs besides script-src.
pub fn csp_directives(r: &HttpResponse) -> Check {
    let title = "Content Security Policy: object-src and base-uri";
    let enforced = policies(r, "content-security-policy");
    if enforced.is_empty() {
        return Check::new(
            "headers.csp_directives",
            title,
            Status::Info,
            Severity::Info,
            "Not assessed: there is no enforced Content Security Policy (see the check above).",
        )
        .evidence(
            "Content-Security-Policy",
            "No Content-Security-Policy header",
        )
        .reference(REF_CSP);
    }
    let object_none = enforced.iter().any(|p| {
        directive(p, "object-src")
            .or_else(|| directive(p, "default-src"))
            .is_some_and(|s| s.is_empty() || s == ["'none'"])
    });
    // base-uri does not fall back to default-src.
    let base_ok = enforced.iter().any(|p| {
        directive(p, "base-uri")
            .is_some_and(|s| s.is_empty() || s.iter().all(|x| x == "'none'" || x == "'self'"))
    });
    let mut missing = Vec::new();
    if !object_none {
        missing.push(
            "object-src is not 'none', so plugin content such as <object> and <embed> can load",
        );
    }
    if !base_ok {
        missing.push("base-uri is not limited, so injected <base> tags can redirect the page's relative script links");
    }
    let mut c = if missing.is_empty() {
        Check::new(
            "headers.csp_directives",
            title,
            Status::Pass,
            Severity::Low,
            "Plugins are blocked (object-src 'none') and base-uri is limited.",
        )
    } else {
        Check::new(
            "headers.csp_directives",
            title,
            Status::Warn,
            Severity::Low,
            format!("{}.", missing.join("; ")),
        )
        .fix(
            "Add object-src 'none' and base-uri 'none' (or 'self') to the Content-Security-Policy.",
        )
    };
    for p in &enforced {
        let pick = |name: &str| {
            directive(p, name)
                .map(|s| format!("{name} {}", s.join(" ")))
                .unwrap_or_else(|| format!("no {name}"))
        };
        c = c.evidence(
            "Content-Security-Policy",
            format!(
                "{}; {}; {}",
                pick("object-src"),
                pick("default-src"),
                pick("base-uri")
            ),
        );
    }
    c.reference(REF_CSP)
}

// ───────────────────────── Framing ─────────────────────────

pub fn framing(r: &HttpResponse) -> Check {
    let title = "Clickjacking protection";
    let enforced = policies(r, "content-security-policy");
    // Browsers obey CSP frame-ancestors over X-Frame-Options when both are sent.
    let ancestors: Vec<Vec<String>> = enforced
        .iter()
        .filter_map(|p| directive(p, "frame-ancestors"))
        .collect();
    let xfo = values(r, "x-frame-options");
    let xfo_tokens: Vec<String> = xfo
        .iter()
        .flat_map(|v| v.split(','))
        .map(|t| t.trim().to_ascii_lowercase())
        .filter(|t| !t.is_empty())
        .collect();
    // Several different X-Frame-Options values make the header invalid in browsers.
    let xfo_ok = !xfo_tokens.is_empty()
        && xfo_tokens.iter().all(|t| *t == xfo_tokens[0])
        && (xfo_tokens[0] == "deny" || xfo_tokens[0] == "sameorigin");
    let (protected, how) = if !ancestors.is_empty() {
        (
            ancestors.iter().any(|s| frame_ancestors_restrictive(s)),
            "CSP frame-ancestors",
        )
    } else {
        (xfo_ok, "X-Frame-Options")
    };
    let mut c = if protected {
        Check::new(
            "headers.framing",
            title,
            Status::Pass,
            Severity::Medium,
            format!("Other sites cannot show this page in a frame ({how})."),
        )
    } else {
        let why = if !ancestors.is_empty() {
            "frame-ancestors allows any site".to_string()
        } else if xfo_tokens.iter().any(|t| t.starts_with("allow-from")) {
            "X-Frame-Options ALLOW-FROM is obsolete and browsers ignore it".to_string()
        } else if !xfo.is_empty() {
            "the X-Frame-Options value is not DENY or SAMEORIGIN, so browsers ignore it".to_string()
        } else {
            "neither CSP frame-ancestors nor X-Frame-Options is set".to_string()
        };
        Check::new(
            "headers.framing",
            title,
            Status::Warn,
            Severity::Medium,
            format!(
                "Other sites can show this page in a hidden frame and trick visitors into clicking it: {why}."
            ),
        )
        .fix("Add frame-ancestors 'none' (or 'self') to the Content-Security-Policy, and X-Frame-Options: DENY for older browsers.")
    };
    for s in &ancestors {
        c = c.evidence(
            "Content-Security-Policy",
            shown(&format!("frame-ancestors {}", s.join(" "))),
        );
    }
    c.evidence(
        "X-Frame-Options",
        evidence_of(r, "x-frame-options", "X-Frame-Options"),
    )
    .reference(REF_FRAMING)
}

// ───────────────────────── X-Content-Type-Options ─────────────────────────

pub fn nosniff(r: &HttpResponse) -> Check {
    let ok = values(r, "x-content-type-options")
        .first()
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("nosniff"));
    let c = Check::new(
        "headers.nosniff",
        "MIME sniffing protection",
        if ok { Status::Pass } else { Status::Warn },
        Severity::Low,
        if ok {
            "Browsers are told not to guess file types, so an upload cannot be run as a script."
        } else {
            "X-Content-Type-Options: nosniff is not set, so browsers may guess a file's type and run it as a script."
        },
    )
    .evidence(
        "X-Content-Type-Options",
        evidence_of(r, "x-content-type-options", "X-Content-Type-Options"),
    )
    .reference(REF_NOSNIFF);
    if ok {
        c
    } else {
        c.fix("Send X-Content-Type-Options: nosniff on every response.")
    }
}

// ───────────────────────── Referrer-Policy ─────────────────────────

const REFERRER_TOKENS: &[&str] = &[
    "no-referrer",
    "no-referrer-when-downgrade",
    "origin",
    "origin-when-cross-origin",
    "same-origin",
    "strict-origin",
    "strict-origin-when-cross-origin",
    "unsafe-url",
];

pub fn referrer(r: &HttpResponse) -> Check {
    let title = "Referrer policy";
    let raw = values(r, "referrer-policy");
    let ev = evidence_of(r, "referrer-policy", "Referrer-Policy");
    // Browsers use the last value they recognise (Referrer Policy section 11.1).
    let effective = raw
        .iter()
        .flat_map(|v| v.split(','))
        .map(|t| t.trim().to_ascii_lowercase())
        .rfind(|t| REFERRER_TOKENS.contains(&t.as_str()));
    let c = match effective.as_deref() {
        None if raw.is_empty() => Check::new(
            "headers.referrer",
            title,
            Status::Info,
            Severity::Low,
            "No referrer policy is set. Current browsers then default to strict-origin-when-cross-origin, which is fine; older ones send the full address.",
        ),
        None => Check::new(
            "headers.referrer",
            title,
            Status::Warn,
            Severity::Low,
            "The referrer policy has no value browsers recognise, so they ignore it.",
        )
        .fix("Use Referrer-Policy: strict-origin-when-cross-origin (or no-referrer)."),
        Some("unsafe-url") => Check::new(
            "headers.referrer",
            title,
            Status::Warn,
            Severity::Medium,
            "unsafe-url sends the full address of the page, with any tokens in it, to every site it links to, even over plain HTTP.",
        )
        .fix("Use Referrer-Policy: strict-origin-when-cross-origin (or no-referrer)."),
        Some("no-referrer-when-downgrade") => Check::new(
            "headers.referrer",
            title,
            Status::Warn,
            Severity::Low,
            "no-referrer-when-downgrade sends the full address of the page, with its path and query, to every other HTTPS site.",
        )
        .fix("Use Referrer-Policy: strict-origin-when-cross-origin (or no-referrer)."),
        Some(p) => Check::new(
            "headers.referrer",
            title,
            Status::Pass,
            Severity::Low,
            format!("The referrer policy ({p}) keeps page addresses from leaking to other sites."),
        ),
    };
    c.evidence("Referrer-Policy", ev).reference(REF_REFERRER)
}

// ───────────────────────── Permissions-Policy ─────────────────────────

pub fn permissions(r: &HttpResponse) -> Check {
    let title = "Permissions policy";
    let pp = values(r, "permissions-policy");
    let fp = values(r, "feature-policy");
    if !pp.is_empty() {
        return Check::new(
            "headers.permissions",
            title,
            Status::Pass,
            Severity::Low,
            "A permissions policy limits which browser features (camera, microphone, location and others) the page and its frames may use.",
        )
        .evidence("Permissions-Policy", shown(&pp.join(", ")))
        .reference(REF_PERMISSIONS);
    }
    let c = Check::new(
        "headers.permissions",
        title,
        Status::Warn,
        Severity::Low,
        if fp.is_empty() {
            "No permissions policy, so any script or frame on the page may ask for the camera, microphone, location and other features."
        } else {
            "Only the old Feature-Policy header is set; current browsers read Permissions-Policy instead."
        },
    )
    .evidence(
        "Permissions-Policy",
        "No Permissions-Policy header",
    );
    let c = if fp.is_empty() {
        c
    } else {
        c.evidence("Feature-Policy", shown(&fp.join(", ")))
    };
    c.fix("Send Permissions-Policy turning off what the site does not use, for example camera=(), microphone=(), geolocation=(), payment=().")
        .reference(REF_PERMISSIONS)
}

// ───────────────────────── Cross origin isolation (information) ─────────────────────────

pub fn cross_origin(r: &HttpResponse) -> Check {
    let get = |name: &str| values(r, name).first().map(|v| shown(v));
    let coop = get("cross-origin-opener-policy");
    let corp = get("cross-origin-resource-policy");
    let coep = get("cross-origin-embedder-policy");
    let set: Vec<&str> = [
        coop.as_ref().map(|_| "COOP"),
        corp.as_ref().map(|_| "CORP"),
        coep.as_ref().map(|_| "COEP"),
    ]
    .into_iter()
    .flatten()
    .collect();
    let summary = if set.is_empty() {
        "No cross origin isolation headers. They are optional: COOP same-origin stops pop ups opened by other sites from reaching this window.".to_string()
    } else {
        format!(
            "Cross origin isolation headers set: {}. They limit how other sites' windows and pages can interact with this one.",
            set.join(", ")
        )
    };
    let not_set = || "Not set".to_string();
    Check::new(
        "headers.cross_origin",
        "Cross origin isolation",
        Status::Info,
        Severity::Info,
        summary,
    )
    .evidence("Cross-Origin-Opener-Policy", coop.unwrap_or_else(not_set))
    .evidence("Cross-Origin-Resource-Policy", corp.unwrap_or_else(not_set))
    .evidence("Cross-Origin-Embedder-Policy", coep.unwrap_or_else(not_set))
    .reference(REF_ISOLATION)
}

// ───────────────────────── Cookies ─────────────────────────

/// A cookie's name and attributes. Its value is dropped as soon as it is parsed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cookie {
    pub name: String,
    pub secure: bool,
    pub http_only: bool,
    /// `strict`, `lax`, `none` or something else, lower case; `None` when absent.
    pub same_site: Option<String>,
}

fn is_token_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || "!#$%&'*+-.^_`|~".contains(c)
}

/// Split one header value that may hold several cookies joined by commas (some hosts join
/// repeated Set-Cookie headers). A comma starts a new cookie only when `name=` follows, so the
/// comma inside `Expires=Wed, 21 Oct 2026 ...` stays in place.
fn split_set_cookie(value: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut start = 0;
    for (i, _) in value.match_indices(',') {
        let rest = value[i + 1..].trim_start();
        let name_len = rest.chars().take_while(|c| is_token_char(*c)).count();
        if name_len > 0 && rest[name_len..].starts_with('=') {
            out.push(&value[start..i]);
            start = i + 1;
        }
    }
    out.push(&value[start..]);
    out.into_iter()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect()
}

/// Make a cookie name safe to show: token characters only, at most 64 of them.
fn safe_name(name: &str) -> String {
    let n: String = name
        .trim()
        .chars()
        .take(64)
        .map(|c| if is_token_char(c) { c } else { '?' })
        .collect();
    if n.is_empty() {
        "(no name)".into()
    } else {
        n
    }
}

pub fn parse_cookies(r: &HttpResponse) -> Vec<Cookie> {
    values(r, "set-cookie")
        .into_iter()
        .flat_map(split_set_cookie)
        .map(|c| {
            let mut parts = c.split(';');
            let first = parts.next().unwrap_or_default();
            // Only the name survives; the value is never kept.
            let name = first.split_once('=').map(|(n, _)| n).unwrap_or(first);
            let mut cookie = Cookie {
                name: safe_name(name),
                secure: false,
                http_only: false,
                same_site: None,
            };
            for attr in parts {
                let attr = attr.trim();
                let (k, v) = attr.split_once('=').unwrap_or((attr, ""));
                match k.trim().to_ascii_lowercase().as_str() {
                    "secure" => cookie.secure = true,
                    "httponly" => cookie.http_only = true,
                    "samesite" => cookie.same_site = Some(v.trim().to_ascii_lowercase()),
                    _ => {}
                }
            }
            cookie
        })
        .collect()
}

/// Names that usually carry a session or a sign in.
fn looks_like_session(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    n == "id"
        || [
            "sess", "sid", "auth", "token", "jwt", "login", "remember", "csrf", "xsrf",
        ]
        .iter()
        .any(|k| n.contains(k))
}

pub fn cookies(r: &HttpResponse) -> Check {
    let title = "Cookies";
    let list = parse_cookies(r);
    if list.is_empty() {
        return Check::new(
            "headers.cookies",
            title,
            Status::Info,
            Severity::Info,
            "This page sets no cookies, so there is nothing to check. Pages after sign in may set some.",
        )
        .evidence("Set-Cookie", "No Set-Cookie header")
        .reference(REF_COOKIES);
    }
    let no_secure: Vec<&Cookie> = list.iter().filter(|c| !c.secure).collect();
    // CSRF tokens are often read by scripts on purpose, so they are not asked to be HttpOnly.
    let session_scripts: Vec<&Cookie> = list
        .iter()
        .filter(|c| {
            !c.http_only && looks_like_session(&c.name) && {
                let n = c.name.to_ascii_lowercase();
                !n.contains("csrf") && !n.contains("xsrf")
            }
        })
        .collect();
    let loose: Vec<&Cookie> = list
        .iter()
        .filter(|c| !c.http_only || c.same_site.is_none())
        .collect();
    let names = |v: &[&Cookie]| {
        v.iter()
            .map(|c| c.name.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    };
    let n = list.len();
    let plural = if n == 1 { "cookie" } else { "cookies" };
    let mut c = if !no_secure.is_empty() {
        Check::new(
            "headers.cookies",
            title,
            Status::Fail,
            Severity::Medium,
            format!(
                "{} of {n} {plural} lack the Secure flag and can be sent over plain HTTP, where anyone on the network can read them: {}.",
                no_secure.len(),
                names(&no_secure)
            ),
        )
        .fix("Add Secure to every cookie, HttpOnly to every cookie scripts do not need to read, and SameSite=Lax (or Strict).")
    } else if !session_scripts.is_empty() {
        Check::new(
            "headers.cookies",
            title,
            Status::Warn,
            Severity::Medium,
            format!(
                "Cookies that look like sessions can be read by scripts on the page, so an injected script could steal them: {}.",
                names(&session_scripts)
            ),
        )
        .fix("Add HttpOnly to session and sign in cookies, and SameSite=Lax (or Strict).")
    } else if !loose.is_empty() {
        Check::new(
            "headers.cookies",
            title,
            Status::Warn,
            Severity::Low,
            format!(
                "Some cookies miss HttpOnly or SameSite: {}. Browsers default SameSite to Lax, but saying so protects older browsers too.",
                names(&loose)
            ),
        )
        .fix("Add HttpOnly to cookies scripts do not need to read, and an explicit SameSite=Lax (or Strict).")
    } else {
        Check::new(
            "headers.cookies",
            title,
            Status::Pass,
            Severity::Medium,
            format!("All {n} {plural} set here are Secure, HttpOnly and have a SameSite setting."),
        )
    };
    for k in list.iter().take(SHOW_COOKIES) {
        let mut flags = vec![
            if k.secure { "Secure" } else { "no Secure" }.to_string(),
            if k.http_only {
                "HttpOnly"
            } else {
                "no HttpOnly"
            }
            .to_string(),
        ];
        flags.push(match &k.same_site {
            Some(s) => format!("SameSite={}", shown(s)),
            None => "no SameSite".into(),
        });
        c = c.evidence(format!("Set-Cookie {}", k.name), flags.join(", "));
    }
    if list.len() > SHOW_COOKIES {
        c = c.evidence(
            "Set-Cookie",
            format!("and {} more", list.len() - SHOW_COOKIES),
        );
    }
    c.reference(REF_COOKIES)
}

// ───────────────────────── Version disclosure ─────────────────────────

const DISCLOSURE_HEADERS: &[(&str, &str)] = &[
    ("server", "Server"),
    ("x-powered-by", "X-Powered-By"),
    ("x-aspnet-version", "X-AspNet-Version"),
    ("x-aspnetmvc-version", "X-AspNetMvc-Version"),
    ("x-generator", "X-Generator"),
];

/// True when the value names a version: digits, a dot and a digit (`nginx/1.18.0`, `PHP/8.2`).
fn has_version(value: &str) -> bool {
    let b = value.as_bytes();
    b.windows(3)
        .any(|w| w[0].is_ascii_digit() && w[1] == b'.' && w[2].is_ascii_digit())
}

pub fn disclosure(r: &HttpResponse) -> Check {
    let title = "Software version disclosure";
    let mut found: Vec<(&str, String)> = Vec::new();
    for (name, label) in DISCLOSURE_HEADERS {
        for v in values(r, name) {
            found.push((label, shown(v)));
        }
    }
    let versioned: Vec<&(&str, String)> = found.iter().filter(|(_, v)| has_version(v)).collect();
    let mut c = if found.is_empty() {
        Check::new(
            "headers.disclosure",
            title,
            Status::Pass,
            Severity::Low,
            "The response does not name the server software or framework.",
        )
        .evidence("Server, X-Powered-By", "Not set")
    } else if versioned.is_empty() {
        Check::new(
            "headers.disclosure",
            title,
            Status::Info,
            Severity::Low,
            "The response names its server software but no version, which tells attackers little.",
        )
    } else {
        Check::new(
            "headers.disclosure",
            title,
            Status::Warn,
            Severity::Low,
            "The response names software versions, which helps attackers pick known vulnerabilities to try.",
        )
        .fix("Remove version numbers from Server and drop X-Powered-By and X-AspNet-Version (for example server_tokens off in nginx, expose_php = Off in PHP). Keep the software patched either way.")
    };
    for (label, v) in &found {
        c = c.evidence(*label, v.clone());
    }
    c.reference(REF_HEADERS)
}

// ───────────────────────── CORS ─────────────────────────

pub fn cors(r: &HttpResponse) -> Check {
    let title = "Cross origin access (CORS)";
    let acao = values(r, "access-control-allow-origin")
        .first()
        .map(|v| v.trim().to_string());
    let creds = values(r, "access-control-allow-credentials")
        .first()
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("true"));
    let ev_origin = evidence_of(
        r,
        "access-control-allow-origin",
        "Access-Control-Allow-Origin",
    );
    let ev_creds = evidence_of(
        r,
        "access-control-allow-credentials",
        "Access-Control-Allow-Credentials",
    );
    let reflected = acao
        .as_deref()
        .is_some_and(|a| a.eq_ignore_ascii_case(PROBE_ORIGIN));
    let c = match acao.as_deref() {
        None => Check::new(
            "headers.cors",
            title,
            Status::Pass,
            Severity::High,
            "Other sites cannot read this page from a visitor's browser.",
        ),
        Some(_) if reflected && creds => Check::new(
            "headers.cors",
            title,
            Status::Fail,
            Severity::High,
            "The page trusts any origin it is shown, with credentials: any website a signed in visitor opens can read this page as them.",
        )
        .fix("Allow only a fixed list of trusted origins, and send Access-Control-Allow-Credentials only to them. Never copy the Origin header back unchecked."),
        Some(_) if reflected => Check::new(
            "headers.cors",
            title,
            Status::Info,
            Severity::High,
            "The page copies back any origin it is shown, without credentials, so any site can read its public content. Make sure no private data is served this way.",
        ),
        Some("*") if creds => Check::new(
            "headers.cors",
            title,
            Status::Warn,
            Severity::Medium,
            "Access-Control-Allow-Origin: * is sent with Access-Control-Allow-Credentials: true. Browsers refuse that pair, but it shows the site means to share signed in data with every origin.",
        )
        .fix("Drop Access-Control-Allow-Credentials, or replace * with a fixed list of trusted origins."),
        Some("*") => Check::new(
            "headers.cors",
            title,
            Status::Info,
            Severity::High,
            "Any site may read this page without credentials (Access-Control-Allow-Origin: *). That is fine for public content.",
        ),
        Some(o) if o.eq_ignore_ascii_case("null") && creds => Check::new(
            "headers.cors",
            title,
            Status::Warn,
            Severity::Medium,
            "The page trusts the origin null with credentials. Sandboxed frames and local files send null, so any site can get that origin.",
        )
        .fix("Never allow the null origin. Allow only a fixed list of trusted origins."),
        Some(_) => Check::new(
            "headers.cors",
            title,
            Status::Pass,
            Severity::High,
            "Only a named origin may read this page from a browser; it did not trust our test origin.",
        ),
    };
    c.evidence("Request Origin", PROBE_ORIGIN)
        .evidence("Access-Control-Allow-Origin", ev_origin)
        .evidence("Access-Control-Allow-Credentials", ev_creds)
        .reference(REF_CORS)
}

// ───────────────────────── Cache-Control (information) ─────────────────────────

pub fn cache(r: &HttpResponse) -> Check {
    let cc = values(r, "cache-control").join(", ");
    let lower = cc.to_ascii_lowercase();
    let sets_cookies = !values(r, "set-cookie").is_empty();
    let summary = if cc.is_empty() {
        if sets_cookies {
            "No Cache-Control header, yet the page sets cookies. If it ever shows personal data, send Cache-Control: no-store (or private) so shared caches do not keep it."
        } else {
            "No Cache-Control header. Fine for public pages; pages with personal data should send no-store."
        }
    } else if lower.contains("no-store") {
        "The page is never stored by caches (no-store)."
    } else if lower.contains("private") {
        "Only the visitor's own browser may store the page (private)."
    } else if lower.contains("public") || lower.contains("s-maxage") {
        if sets_cookies {
            "Shared caches may store this page although it sets cookies. Make sure no personal data or cookie is cached for others."
        } else {
            "Shared caches may store this page. Fine for public content."
        }
    } else {
        "The page sets caching rules. Pages with personal data should send no-store."
    };
    Check::new(
        "headers.cache",
        "Caching of the page",
        Status::Info,
        Severity::Info,
        summary,
    )
    .evidence(
        "Cache-Control",
        if cc.is_empty() {
            "No Cache-Control header".to_string()
        } else {
            shown(&cc)
        },
    )
    .reference(REF_CACHE)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn resp(headers: &[(&str, &str)]) -> HttpResponse {
        HttpResponse {
            status: 200,
            headers: headers
                .iter()
                .map(|(k, v)| (k.to_ascii_lowercase(), v.to_string()))
                .collect(),
            body: String::new(),
        }
    }

    #[test]
    fn hsts_grades() {
        let s = |v: &str| hsts(&resp(&[("strict-transport-security", v)])).status;
        assert_eq!(
            s("max-age=63072000; includeSubDomains; preload"),
            Status::Pass
        );
        assert_eq!(s("max-age=31536000; includeSubDomains"), Status::Pass);
        assert_eq!(s("max-age=31536000"), Status::Warn);
        assert_eq!(s("max-age=300; includeSubDomains"), Status::Warn);
        assert_eq!(s("max-age=0"), Status::Fail);
        assert_eq!(s("includeSubDomains"), Status::Fail);
        assert_eq!(
            s("max-age=20000000; includeSubDomains; preload"),
            Status::Warn
        );
        assert_eq!(hsts(&resp(&[])).status, Status::Fail);
        let h = parse_hsts("Max-Age=\"100\"; INCLUDESUBDOMAINS");
        assert_eq!(h.max_age, Some(100));
        assert!(h.include_subdomains && !h.preload);
    }

    #[test]
    fn csp_grades() {
        let c = |v: &str| csp(&resp(&[("content-security-policy", v)]));
        assert_eq!(c("default-src 'self'").status, Status::Pass);
        let strict = c("script-src 'nonce-r4nd0m' 'strict-dynamic'; object-src 'none'");
        assert_eq!(strict.status, Status::Pass);
        assert!(strict.summary.contains("nonces"));
        let weak = c("default-src * 'unsafe-inline' 'unsafe-eval'");
        assert_eq!(weak.status, Status::Warn);
        assert!(weak.summary.contains("unsafe-inline"));
        assert!(weak.summary.contains("unsafe-eval"));
        assert!(weak.fix.is_some());
        assert_eq!(c("frame-ancestors 'none'").status, Status::Warn);
        assert_eq!(csp(&resp(&[])).status, Status::Fail);
        let ro = csp(&resp(&[(
            "content-security-policy-report-only",
            "default-src 'self'",
        )]));
        assert_eq!(ro.status, Status::Warn);
        assert!(ro.summary.contains("report only"));
        // Two policies: the strict one bounds scripts.
        let two = csp(&resp(&[
            ("content-security-policy", "frame-ancestors 'none'"),
            ("content-security-policy", "script-src 'self'"),
        ]));
        assert_eq!(two.status, Status::Pass);
        assert_eq!(two.evidence.len(), 2);
    }

    #[test]
    fn csp_directive_checks() {
        let d = |v: &str| csp_directives(&resp(&[("content-security-policy", v)])).status;
        assert_eq!(
            d("script-src 'self'; object-src 'none'; base-uri 'none'"),
            Status::Pass
        );
        assert_eq!(d("default-src 'none'; base-uri 'self'"), Status::Pass);
        assert_eq!(d("default-src 'self'; base-uri 'self'"), Status::Warn);
        assert_eq!(d("object-src 'none'"), Status::Warn);
        assert_eq!(csp_directives(&resp(&[])).status, Status::Info);
    }

    #[test]
    fn framing_prefers_frame_ancestors() {
        let f = |h: &[(&str, &str)]| framing(&resp(h)).status;
        assert_eq!(f(&[("x-frame-options", "DENY")]), Status::Pass);
        assert_eq!(f(&[("x-frame-options", "sameorigin")]), Status::Pass);
        assert_eq!(
            f(&[("x-frame-options", "ALLOW-FROM https://a.example")]),
            Status::Warn
        );
        assert_eq!(f(&[("x-frame-options", "DENY, SAMEORIGIN")]), Status::Warn);
        assert_eq!(f(&[]), Status::Warn);
        assert_eq!(
            f(&[("content-security-policy", "frame-ancestors 'self'")]),
            Status::Pass
        );
        // frame-ancestors * wins over a good X-Frame-Options.
        assert_eq!(
            f(&[
                ("content-security-policy", "frame-ancestors *"),
                ("x-frame-options", "DENY")
            ]),
            Status::Warn
        );
    }

    #[test]
    fn nosniff_and_referrer() {
        assert_eq!(
            nosniff(&resp(&[("x-content-type-options", "nosniff")])).status,
            Status::Pass
        );
        assert_eq!(nosniff(&resp(&[])).status, Status::Warn);
        let r = |v: &str| referrer(&resp(&[("referrer-policy", v)])).status;
        assert_eq!(r("strict-origin-when-cross-origin"), Status::Pass);
        assert_eq!(r("no-referrer"), Status::Pass);
        assert_eq!(r("unsafe-url"), Status::Warn);
        assert_eq!(r("no-referrer-when-downgrade"), Status::Warn);
        assert_eq!(r("nonsense"), Status::Warn);
        // The last recognised value wins.
        assert_eq!(r("unsafe-url, strict-origin, made-up"), Status::Pass);
        assert_eq!(referrer(&resp(&[])).status, Status::Info);
    }

    #[test]
    fn permissions_and_isolation() {
        assert_eq!(
            permissions(&resp(&[("permissions-policy", "camera=()")])).status,
            Status::Pass
        );
        assert_eq!(permissions(&resp(&[])).status, Status::Warn);
        let fp = permissions(&resp(&[("feature-policy", "camera 'none'")]));
        assert_eq!(fp.status, Status::Warn);
        assert!(fp.summary.contains("Feature-Policy"));
        let x = cross_origin(&resp(&[("cross-origin-opener-policy", "same-origin")]));
        assert_eq!(x.status, Status::Info);
        assert!(x.summary.contains("COOP"));
        assert_eq!(cross_origin(&resp(&[])).status, Status::Info);
    }

    #[test]
    fn cookies_never_show_values() {
        let r = resp(&[
            (
                "set-cookie",
                "session=SECRETVALUE123; Path=/; HttpOnly; Secure; SameSite=Lax",
            ),
            ("set-cookie", "theme=dark-SECRET2; Path=/"),
        ]);
        let c = cookies(&r);
        assert_eq!(c.status, Status::Fail);
        assert!(c.summary.contains("theme"));
        let json = serde_json::to_string(&c).unwrap_or_default();
        assert!(!json.contains("SECRETVALUE123"));
        assert!(!json.contains("SECRET2"));
        assert!(json.contains("session"));
    }

    #[test]
    fn cookie_grades() {
        let g = |v: &str| cookies(&resp(&[("set-cookie", v)])).status;
        assert_eq!(g("a=1; Secure; HttpOnly; SameSite=Strict"), Status::Pass);
        assert_eq!(g("sid=1; Secure; SameSite=Lax"), Status::Warn);
        assert_eq!(
            cookies(&resp(&[("set-cookie", "sid=1; Secure; SameSite=Lax")])).severity,
            Severity::Medium
        );
        assert_eq!(g("pref=1; Secure; HttpOnly"), Status::Warn);
        assert_eq!(
            cookies(&resp(&[("set-cookie", "pref=1; Secure; HttpOnly")])).severity,
            Severity::Low
        );
        // A CSRF token is meant to be read by scripts; it only needs Secure and SameSite.
        assert_eq!(
            cookies(&resp(&[(
                "set-cookie",
                "csrftoken=1; Secure; SameSite=Lax"
            )]))
            .severity,
            Severity::Low
        );
        assert_eq!(g("x=1; HttpOnly; SameSite=None"), Status::Fail);
        assert_eq!(cookies(&resp(&[])).status, Status::Info);
    }

    #[test]
    fn joined_set_cookie_headers_are_split_without_breaking_expires() {
        let r = resp(&[(
            "set-cookie",
            "a=1; Expires=Wed, 21 Oct 2026 07:28:00 GMT; Secure, b=2; HttpOnly",
        )]);
        let list = parse_cookies(&r);
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].name, "a");
        assert!(list[0].secure);
        assert_eq!(list[1].name, "b");
        assert!(list[1].http_only && !list[1].secure);
        // Odd names are made safe to show.
        let odd = parse_cookies(&resp(&[("set-cookie", "<script>=1")]));
        assert_eq!(odd[0].name, "?script?");
    }

    #[test]
    fn disclosure_grades() {
        let d = |h: &[(&str, &str)]| disclosure(&resp(h)).status;
        assert_eq!(d(&[]), Status::Pass);
        assert_eq!(d(&[("server", "cloudflare")]), Status::Info);
        assert_eq!(d(&[("server", "ECS (dcb/7F84)")]), Status::Info);
        assert_eq!(d(&[("server", "nginx/1.18.0 (Ubuntu)")]), Status::Warn);
        assert_eq!(d(&[("x-powered-by", "PHP/8.2.7")]), Status::Warn);
        assert_eq!(d(&[("x-aspnet-version", "4.0.30319")]), Status::Warn);
    }

    #[test]
    fn cors_grades() {
        let c = |h: &[(&str, &str)]| cors(&resp(h)).status;
        assert_eq!(c(&[]), Status::Pass);
        assert_eq!(c(&[("access-control-allow-origin", "*")]), Status::Info);
        assert_eq!(
            c(&[
                ("access-control-allow-origin", "*"),
                ("access-control-allow-credentials", "true")
            ]),
            Status::Warn
        );
        assert_eq!(
            c(&[
                ("access-control-allow-origin", PROBE_ORIGIN),
                ("access-control-allow-credentials", "true")
            ]),
            Status::Fail
        );
        assert_eq!(
            c(&[("access-control-allow-origin", PROBE_ORIGIN)]),
            Status::Info
        );
        assert_eq!(
            c(&[
                ("access-control-allow-origin", "null"),
                ("access-control-allow-credentials", "true")
            ]),
            Status::Warn
        );
        assert_eq!(
            c(&[("access-control-allow-origin", "https://app.example.com")]),
            Status::Pass
        );
    }

    #[test]
    fn cache_is_information_only() {
        for h in [
            vec![],
            vec![("cache-control", "no-store")],
            vec![
                ("cache-control", "public, max-age=600"),
                ("set-cookie", "a=1"),
            ],
        ] {
            let c = cache(&resp(&h));
            assert_eq!(c.status, Status::Info);
            assert!(c.fix.is_none());
        }
    }

    #[test]
    fn shown_cuts_and_cleans() {
        assert_eq!(shown("a\r\nb"), "a  b");
        assert_eq!(shown(&"x".repeat(400)).chars().count(), SHOW_CHARS + 1);
    }
}

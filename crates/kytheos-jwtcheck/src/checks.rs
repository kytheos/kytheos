//! The JWT checks. Each returns a [`Check`] with evidence and a fix. Nothing is verified:
//! we read what the token says about itself.

use crate::decode::{Kind, Object, Parsed};
use crate::mask::{self, Sensitive};
use kytheos_core::{Check, Severity, Status};
use serde_json::Value;

const RFC7519: &str = "https://www.rfc-editor.org/rfc/rfc7519";
const RFC7515: &str = "https://www.rfc-editor.org/rfc/rfc7515";
const RFC7518: &str = "https://www.rfc-editor.org/rfc/rfc7518";
const RFC8725: &str = "https://www.rfc-editor.org/rfc/rfc8725";

/// Access tokens longer-lived than this are flagged. A heuristic: refresh tokens, ID tokens and
/// API keys written as JWTs are legitimately longer.
pub const LONG_LIFETIME_SECS: i64 = 24 * 3600;
/// Clock differences below this are normal between machines.
pub const SKEW_SECS: i64 = 300;
/// Many servers and proxies reject request headers above this size (a common default).
pub const LARGE_TOKEN_CHARS: usize = 8 * 1024;
/// A cookie holds about this much, so a larger token will not fit in one.
pub const COOKIE_TOKEN_CHARS: usize = 4 * 1024;

const JWS_ALGS: &[&str] = &[
    "HS256", "HS384", "HS512", "RS256", "RS384", "RS512", "ES256", "ES384", "ES512", "PS256",
    "PS384", "PS512", "EdDSA", "ES256K", "Ed25519", "Ed448",
];
const JWE_ALGS: &[&str] = &[
    "RSA1_5",
    "RSA-OAEP",
    "RSA-OAEP-256",
    "RSA-OAEP-384",
    "RSA-OAEP-512",
    "A128KW",
    "A192KW",
    "A256KW",
    "dir",
    "ECDH-ES",
    "ECDH-ES+A128KW",
    "ECDH-ES+A192KW",
    "ECDH-ES+A256KW",
    "A128GCMKW",
    "A192GCMKW",
    "A256GCMKW",
    "PBES2-HS256+A128KW",
    "PBES2-HS384+A192KW",
    "PBES2-HS512+A256KW",
];
const JWE_ENCS: &[&str] = &[
    "A128CBC-HS256",
    "A192CBC-HS384",
    "A256CBC-HS512",
    "A128GCM",
    "A192GCM",
    "A256GCM",
];

fn text(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// Header and claim values shown in evidence: control characters replaced, length capped.
fn show(s: &str) -> String {
    let clean: String = s
        .chars()
        .map(|c| if c.is_control() { '\u{FFFD}' } else { c })
        .collect();
    if clean.chars().count() > 80 {
        let head: String = clean.chars().take(80).collect();
        format!("{head}...")
    } else {
        clean
    }
}

fn alg_of(p: &Parsed) -> Option<&str> {
    p.header.map.get("alg").and_then(Value::as_str)
}

fn is_hmac(alg: &str) -> bool {
    matches!(alg, "HS256" | "HS384" | "HS512")
}

fn not_readable(id: &str, title: &str, p: &Parsed, reference: &str) -> Check {
    Check::new(
        id,
        title,
        Status::Error,
        Severity::Medium,
        format!(
            "Not assessed: {}",
            p.payload_note.unwrap_or("the claims cannot be read.")
        ),
    )
    .evidence("Token payload", "not readable")
    .reference(reference)
}

fn claims(p: &Parsed) -> Option<&Object> {
    p.payload.as_ref()
}

fn num(v: &Value) -> Option<f64> {
    v.as_f64().filter(|n| n.is_finite())
}

// ---------- structure ----------

pub fn structure(p: &Parsed) -> Check {
    let id = "jwt.structure";
    let title = "Token format";
    let mut problems: Vec<String> = Vec::new();
    let mut fix: Vec<&str> = Vec::new();
    let mut c = Check::new(id, title, Status::Pass, Severity::Medium, "").reference(RFC7515);
    c = c.evidence(
        "Token",
        format!(
            "{} with {} parts, {} characters",
            match p.kind {
                Kind::Jws => "JWS (signed)",
                Kind::Jwe => "JWE (encrypted)",
            },
            p.segments,
            p.length
        ),
    );
    if !p.nonconformant.is_empty() {
        problems.push(format!(
            "Not strict base64url (padding or + and / used) in: {}. RFC 7515 section 2 forbids it; lenient parsers and strict ones may read the token differently.",
            p.nonconformant.join(", ")
        ));
        fix.push("Encode every part as base64url without padding.");
    }
    let mut dup = |name: &str, o: &Object| {
        if !o.duplicates.is_empty() {
            problems.push(format!(
                "The {name} repeats the name {}. Parsers disagree on which value wins, which can bypass a check (RFC 7515 section 4, RFC 7519 section 4).",
                o.duplicates.join(", ")
            ));
            fix.push("Reject tokens with repeated names, or use a JSON parser that does.");
        }
    };
    dup("header", &p.header);
    if let Some(o) = claims(p) {
        dup("claims", o);
    }
    match (p.kind, p.header.map.contains_key("enc")) {
        (Kind::Jws, true) => problems.push("A signed (3 part) token has an \"enc\" header, which belongs to encrypted tokens.".into()),
        (Kind::Jwe, false) => problems.push("An encrypted (5 part) token has no \"enc\" header, which RFC 7516 section 4.1.2 requires.".into()),
        _ => {}
    }
    if problems.is_empty() {
        c.summary = "The token is well formed: strict base64url, no repeated names.".into();
        return c;
    }
    c.status = Status::Warn;
    c.summary = problems.join(" ");
    c.fix(if fix.is_empty() {
        "Check how the token is produced.".to_string()
    } else {
        fix.join(" ")
    })
}

// ---------- algorithm ----------

pub fn algorithm(p: &Parsed) -> Check {
    let id = "jwt.alg";
    let title = "Signing or encryption algorithm";
    let c = Check::new(id, title, Status::Pass, Severity::High, "").reference(RFC8725);
    match p.header.map.get("alg") {
        None => Check::new(id, title, Status::Fail, Severity::Critical, "The header has no \"alg\". The algorithm is required (RFC 7515 section 4.1.1); a verifier that guesses or defaults may accept an unsigned token.")
            .evidence("Header", "no alg parameter")
            .fix("Reject tokens without an alg. Never let the token choose the algorithm: configure the algorithm you expect (RFC 8725 section 3.1).")
            .reference(RFC7515),
        Some(Value::String(a)) if a.eq_ignore_ascii_case("none") => {
            let mut c = Check::new(id, title, Status::Fail, Severity::Critical, "The algorithm is \"none\": the token is unsigned, so anyone can write any claims. Servers that accept it can be logged into by anyone.")
                .evidence("Header alg", a.clone())
                .fix("Never accept alg none. Verify with a fixed, allowed list of algorithms and reject everything else (RFC 8725 section 3.2). Tell whoever issued this token to sign it.")
                .reference("https://www.rfc-editor.org/rfc/rfc8725#section-3.2");
            if p.kind == Kind::Jws && p.signature_len > 0 {
                c = c.evidence("Signature part", format!("{} bytes present although alg is none", p.signature_len));
            }
            c
        }
        Some(Value::String(a)) => {
            let known: &[&str] = if p.kind == Kind::Jws { JWS_ALGS } else { JWE_ALGS };
            if a == "RSA1_5" {
                return Check::new(id, title, Status::Warn, Severity::High, "RSA1_5 (RSA PKCS#1 v1.5 key encryption) is deprecated: it is open to padding oracle attacks that can reveal the key or the content.")
                    .evidence("Header alg", a.clone())
                    .fix("Use RSA-OAEP or RSA-OAEP-256 instead (RFC 8725 section 3.2).")
                    .reference("https://www.rfc-editor.org/rfc/rfc8725#section-3.2");
            }
            if known.contains(&a.as_str()) {
                let mut c = c.evidence("Header alg", a.clone());
                c.summary = format!("{a} is a standard algorithm for this kind of token.");
                return c;
            }
            let other: &[&str] = if p.kind == Kind::Jws { JWE_ALGS } else { JWS_ALGS };
            let (summary, what) = if other.contains(&a.as_str()) {
                (
                    format!("{a} is an algorithm for {} tokens, but this token is {}.", if p.kind == Kind::Jws { "encrypted" } else { "signed" }, if p.kind == Kind::Jws { "signed" } else { "encrypted" }),
                    "mismatch",
                )
            } else {
                (format!("{a} is not a standard JOSE algorithm name (RFC 7518), so many libraries will reject it and others may treat it unpredictably."), "unknown")
            };
            Check::new(id, title, Status::Warn, Severity::Medium, summary)
                .evidence("Header alg", a.clone())
                .evidence("Reading", what)
                .fix("Use an algorithm from the IANA JOSE registry and allow only the ones you expect (RFC 8725 section 3.1).")
                .reference(RFC7518)
        }
        Some(other) => Check::new(id, title, Status::Fail, Severity::High, "The \"alg\" header is not a string, so it cannot be a valid algorithm name.")
            .evidence("Header alg", show(&text(other)))
            .fix("Reject the token. A verifier that coerces this value may be tricked.")
            .reference(RFC7515),
    }
}

/// HMAC algorithms share one secret between issuer and verifier.
pub fn symmetric(p: &Parsed) -> Check {
    let id = "jwt.symmetric";
    let title = "Shared secret (HS) algorithm";
    let c = Check::new(id, title, Status::Pass, Severity::Info, "").reference(RFC8725);
    let Some(alg) = alg_of(p).filter(|a| is_hmac(a)) else {
        let mut c = c;
        c.summary = "The algorithm does not use a shared secret.".into();
        return c.evidence(
            "Header alg",
            alg_of(p).unwrap_or("none or unreadable").to_string(),
        );
    };
    let mut third_party = Vec::new();
    if let Some(o) = claims(p) {
        let iss = o.map.get("iss").and_then(Value::as_str);
        match o.map.get("aud") {
            Some(Value::Array(a)) if !a.is_empty() => {
                third_party.push("aud lists audiences".to_string())
            }
            Some(Value::String(a)) if !a.is_empty() && Some(a.as_str()) != iss => {
                third_party.push("aud names a different party than iss".to_string())
            }
            _ => {}
        }
        for k in ["azp", "client_id", "scope", "scp"] {
            if o.map.contains_key(k) {
                third_party.push(format!("{k} claim present"));
            }
        }
    }
    let mut c = c.evidence("Header alg", alg.to_string());
    c.status = Status::Info;
    c.summary = if third_party.is_empty() {
        format!("{alg} uses one shared secret: anyone who can verify a token can also forge one. Fine when issuer and verifier are the same service; not confirmed from the token alone which applies.")
    } else {
        for t in &third_party {
            c = c.evidence("Looks meant for other parties", t.clone());
        }
        format!("{alg} uses one shared secret, and the claims suggest the token is meant for other parties. Every party that verifies it can also forge it. Not confirmed from the token alone.")
    };
    c.fix("If other services verify this token, sign with RS256, ES256 or EdDSA and give them only the public key. Use a random secret of at least 32 bytes for HS256 (RFC 8725 section 3.5), and do not let a service that expects RS256 accept HS256 (RFC 8725 section 2.1).")
}

// ---------- signature ----------

fn fixed_signature_len(alg: &str) -> Option<usize> {
    Some(match alg {
        "ES256" | "ES256K" | "EdDSA" | "Ed25519" | "HS512" => 64,
        "HS256" => 32,
        "HS384" => 48,
        "ES384" => 96,
        "ES512" => 132,
        "Ed448" => 114,
        _ => return None,
    })
}

pub fn signature(p: &Parsed) -> Option<Check> {
    if p.kind != Kind::Jws {
        return None;
    }
    let id = "jwt.signature";
    let title = "Signature part";
    let len = p.signature_len;
    let mut c = Check::new(id, title, Status::Pass, Severity::High, "")
        .reference("https://www.rfc-editor.org/rfc/rfc8725#section-3.3")
        .evidence(
            "Signature",
            format!("{len} bytes (content not shown, not verified)"),
        );
    let alg = alg_of(p).unwrap_or("");
    if alg.eq_ignore_ascii_case("none") || alg.is_empty() {
        c.status = Status::Info;
        c.severity = Severity::Info;
        c.summary = "The token has no usable algorithm, so there is nothing to compare the signature with. See the algorithm check.".into();
        return Some(c);
    }
    if len == 0 {
        c.status = Status::Fail;
        c.summary = format!("The token says it is signed with {alg} but the signature is empty. Stripping the signature is a common attack on verifiers that skip the check.");
        c = c.fix("Reject tokens with an empty signature and always validate the signature before reading any claim (RFC 8725 section 3.3).");
        return Some(c);
    }
    if let Some(want) = fixed_signature_len(alg) {
        if len != want {
            c.status = Status::Warn;
            c.severity = Severity::Medium;
            c.summary = format!("A {alg} signature is {want} bytes, but this one is {len}. It is damaged, truncated or forged.");
            c = c.fix("Reject the token; a valid signer never produces this length.");
            return Some(c);
        }
    } else if alg.starts_with("RS") || alg.starts_with("PS") {
        let bits = len * 8;
        if len < 256 {
            c.status = Status::Warn;
            c.summary = format!("The signature length suggests an RSA key of about {bits} bits. RFC 7518 section 3.3 requires 2048 bits or more; smaller keys can be factored.");
            c = c.evidence(
                "RSA modulus (from signature length)",
                format!("about {bits} bits"),
            );
            c = c.fix("Issue a new key of at least 2048 bits (3072 is a good choice today) and retire this one.");
            return Some(c);
        }
        c = c.evidence(
            "RSA modulus (from signature length)",
            format!("about {bits} bits"),
        );
    }
    c.summary = format!("A {len} byte signature is present and the right size for {alg}. It was not verified; only the key holder can do that.");
    Some(c)
}

// ---------- time ----------

fn format_utc(t: i64) -> String {
    let days = t.div_euclid(86_400);
    let rem = t.rem_euclid(86_400);
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02} UTC",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

fn human(secs: i64) -> String {
    let s = secs.abs();
    if s >= 86_400 {
        format!("{} days", s / 86_400)
    } else if s >= 3600 {
        format!("{} hours", s / 3600)
    } else {
        format!("{} minutes", s / 60)
    }
}

/// Seconds since the epoch, or `None` when the number is out of range for a date.
fn secs(n: f64) -> Option<i64> {
    (n.abs() < 1e15).then_some(n as i64)
}

pub fn expiry(p: &Parsed, now: i64) -> Check {
    let id = "jwt.expiry";
    let title = "Expiry";
    let Some(o) = claims(p) else {
        return not_readable(id, title, p, RFC7519);
    };
    let mut c = Check::new(id, title, Status::Pass, Severity::Medium, "")
        .reference("https://www.rfc-editor.org/rfc/rfc7519#section-4.1.4");
    let Some(exp) = o.map.get("exp") else {
        c.status = Status::Warn;
        c.summary =
            "The token has no \"exp\": it never expires, so a stolen copy works forever.".into();
        return c
            .evidence("Claims", "no exp claim")
            .fix("Add an exp claim with a short lifetime (minutes for access tokens) and have the verifier reject expired tokens (RFC 7519 section 4.1.4).");
    };
    let Some(n) = num(exp) else {
        c.status = Status::Fail;
        c.summary = "The \"exp\" claim is not a number, so verifiers may read it as no expiry at all (NumericDate, RFC 7519 section 2).".into();
        return c
            .evidence("exp", show(&text(exp)))
            .fix("Issue exp as a number of seconds since 1970-01-01 UTC, and reject tokens where it is anything else.");
    };
    if n.abs() >= 1e11 {
        c.status = Status::Warn;
        c.summary = "The \"exp\" value is too large to be seconds: it looks like milliseconds. A verifier would read it as a date thousands of years away, so the token effectively never expires.".into();
        return c
            .evidence("exp", format!("{n}"))
            .fix("NumericDate is in seconds (RFC 7519 section 2). Divide by 1000 when issuing.");
    }
    let Some(e) = secs(n) else {
        c.status = Status::Warn;
        c.summary = "The \"exp\" value is out of range.".into();
        return c
            .evidence("exp", format!("{n}"))
            .fix("Issue a valid expiry time.");
    };
    c = c.evidence("exp", format!("{e} ({})", format_utc(e)));
    let iat = o.map.get("iat").and_then(num).and_then(secs);
    let nbf = o.map.get("nbf").and_then(num).and_then(secs);
    let start = iat.or(nbf);
    let (lifetime, basis) = match start {
        Some(s) if e >= s => (
            e - s,
            if iat.is_some() {
                "from iat to exp"
            } else {
                "from nbf to exp"
            },
        ),
        _ => (e - now, "from now to exp"),
    };
    if lifetime > LONG_LIFETIME_SECS {
        c.status = Status::Warn;
        c.severity = Severity::Medium;
        c.summary = format!(
            "The token is valid for {} ({basis}). Over 24 hours is long for an access token (a heuristic: refresh tokens, ID tokens and long-lived API tokens are meant to last longer).",
            human(lifetime)
        );
        c = c.evidence("Lifetime", format!("{} {basis}", human(lifetime)));
        return c.fix("Give access tokens a lifetime of minutes to an hour and use refresh tokens for long sessions. If this is a refresh or API token, store it like a password.");
    }
    if e < now {
        c.status = Status::Info;
        c.severity = Severity::Info;
        c.summary = format!(
            "The token expired {} ago. A correct verifier rejects it.",
            human(now - e)
        );
        return c;
    }
    c.summary = format!(
        "The token expires in {} and lives {} in total.",
        human(e - now),
        human(lifetime.max(0))
    );
    c
}

pub fn time_claims(p: &Parsed, now: i64) -> Check {
    let id = "jwt.time_claims";
    let title = "Issued and not-before times";
    let Some(o) = claims(p) else {
        return not_readable(id, title, p, RFC7519);
    };
    let mut c = Check::new(id, title, Status::Pass, Severity::Medium, "")
        .reference("https://www.rfc-editor.org/rfc/rfc7519#section-4.1.5");
    let mut problems: Vec<String> = Vec::new();
    let mut present = false;
    let mut vals: Vec<(&str, i64)> = Vec::new();
    for name in ["iat", "nbf", "exp"] {
        let Some(v) = o.map.get(name) else { continue };
        present = true;
        match num(v).and_then(|n| if n.abs() < 1e11 { secs(n) } else { None }) {
            Some(t) => {
                c = c.evidence(name, format!("{t} ({})", format_utc(t)));
                vals.push((name, t));
            }
            None => {
                if name != "exp" {
                    problems.push(format!(
                        "{name} is not a valid time in seconds (RFC 7519 section 2)."
                    ));
                }
                c = c.evidence(name, show(&text(v)));
            }
        }
    }
    let get = |n: &str| vals.iter().find(|(k, _)| *k == n).map(|(_, t)| *t);
    if let Some(t) = get("iat") {
        if t > now + SKEW_SECS {
            problems.push(format!(
                "iat is {} in the future: the issuer's clock is wrong or the token was made up.",
                human(t - now)
            ));
        }
    }
    if let Some(t) = get("nbf") {
        if t > now + SKEW_SECS {
            problems.push(format!(
                "nbf is {} in the future: the token is not valid yet.",
                human(t - now)
            ));
        }
    }
    if let (Some(n), Some(e)) = (get("nbf"), get("exp")) {
        if n > e {
            problems.push("nbf is after exp: the token is never valid.".into());
        }
    }
    if let (Some(i), Some(e)) = (get("iat"), get("exp")) {
        if i > e {
            problems.push("iat is after exp: the token expires before it was issued.".into());
        }
    }
    if !present {
        c.status = Status::Info;
        c.severity = Severity::Info;
        c.summary = "There are no iat, nbf or exp claims.".into();
        return c.evidence("Claims", "no time claims");
    }
    if problems.is_empty() {
        c.summary =
            "The time claims are consistent with each other and with the current time.".into();
        return c;
    }
    c.status = Status::Warn;
    c.summary = problems.join(" ");
    c.fix("Check the issuer's clock (use NTP) and reject tokens whose iat or nbf lies in the future, allowing a few minutes of drift (RFC 7519 sections 4.1.5 and 4.1.6).")
}

// ---------- issuer and audience ----------

pub fn audience_issuer(p: &Parsed) -> Check {
    let id = "jwt.audience_issuer";
    let title = "Issuer and audience";
    let Some(o) = claims(p) else {
        return not_readable(id, title, p, RFC8725);
    };
    let mut c = Check::new(id, title, Status::Pass, Severity::Info, "")
        .reference("https://www.rfc-editor.org/rfc/rfc8725#section-3.9");
    let iss = o.map.get("iss");
    let aud = o.map.get("aud");
    let aud_empty = matches!(aud, Some(Value::Array(a)) if a.is_empty())
        || matches!(aud, Some(Value::String(s)) if s.is_empty());
    let mut missing = Vec::new();
    match iss {
        Some(v) => c = c.evidence("iss", show(&text(v))),
        None => missing.push("iss"),
    }
    match aud {
        Some(v) if !aud_empty => c = c.evidence("aud", show(&text(v))),
        _ => missing.push("aud"),
    }
    if missing.is_empty() {
        c.summary = "The token names its issuer and its audience. Your verifier must still check both against what it expects (RFC 8725 sections 3.8 and 3.9).".into();
        return c;
    }
    c.status = Status::Info;
    c.summary = format!(
        "The token has no {}. Without them a token meant for one service can be replayed at another. Not confirmed from the token alone whether your service checks them.",
        missing.join(" and no ")
    );
    for m in &missing {
        c = c.evidence(*m, "missing");
    }
    c.fix("Issue iss and aud, and make every verifier require the exact issuer and its own audience (RFC 7519 sections 4.1.1 and 4.1.3, RFC 8725 sections 3.8 and 3.9).")
}

// ---------- key injection ----------

/// Scheme and host of a URL, or why it is risky. Paths and queries are never shown.
fn url_summary(u: &str) -> (String, bool) {
    let (scheme, rest) = match u.split_once("://") {
        Some((s, r)) => (s.to_ascii_lowercase(), r),
        None => {
            return (
                show(&format!(
                    "not a URL: {}",
                    u.chars().take(30).collect::<String>()
                )),
                true,
            )
        }
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let has_userinfo = authority.contains('@');
    let host_port = authority.rsplit('@').next().unwrap_or("");
    let host = host_port
        .split(':')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    let is_ip = host.parse::<std::net::IpAddr>().is_ok() || host.starts_with('[');
    let internal = host == "localhost"
        || host.ends_with(".local")
        || host.ends_with(".internal")
        || host.ends_with(".localhost")
        || !host.contains('.') && !is_ip;
    let risky = scheme != "https" || has_userinfo || is_ip || internal;
    let mut why = Vec::new();
    if scheme != "https" {
        why.push("not https");
    }
    if has_userinfo {
        why.push("has a user part before the host");
    }
    if is_ip {
        why.push("IP address");
    }
    if internal {
        why.push("internal name");
    }
    let shown = format!("{scheme}://{}", show(&host));
    if why.is_empty() {
        (shown, risky)
    } else {
        (format!("{shown} ({})", why.join(", ")), risky)
    }
}

pub fn key_injection(p: &Parsed) -> Check {
    let id = "jwt.key_injection";
    let title = "Header parameters that point to a key";
    let reference = "https://www.rfc-editor.org/rfc/rfc8725#section-3.10";
    let mut c = Check::new(id, title, Status::Pass, Severity::High, "").reference(reference);
    let h = &p.header.map;
    let mut found: Vec<&str> = Vec::new();
    let mut risky = false;
    for name in ["jku", "x5u"] {
        if let Some(v) = h.get(name) {
            found.push(name);
            let (shown, r) = match v.as_str() {
                Some(u) => url_summary(u),
                None => ("not a string".to_string(), true),
            };
            risky |= r;
            c = c.evidence(format!("Header {name}"), shown);
        }
    }
    if h.contains_key("jwk") {
        found.push("jwk");
        c = c.evidence("Header jwk", "a public key is embedded in the token");
    }
    if h.contains_key("x5c") {
        found.push("x5c");
        c = c.evidence("Header x5c", "a certificate chain is embedded in the token");
    }
    if found.is_empty() {
        c.summary = "The header carries no key or key URL (jku, x5u, jwk, x5c).".into();
        return c;
    }
    c.status = if risky { Status::Fail } else { Status::Warn };
    c.summary = format!(
        "The header contains {}: the token tells the verifier where to find, or what, key to check it with. A verifier that trusts this lets an attacker sign with their own key. Not confirmed from the token alone whether your verifier does.",
        found.join(", ")
    );
    if risky {
        c.summary
            .push_str(" The URL is also unsafe, which allows server-side request attacks.");
    }
    c.fix("Ignore jku, x5u, jwk and x5c from the token. Verify against keys you configured or fetched from a fixed, trusted issuer address (RFC 8725 section 3.10, RFC 7515 section 4.1).")
}

// ---------- kid ----------

fn kid_problems(kid: &str) -> Vec<(&'static str, Status)> {
    let l = kid.to_ascii_lowercase();
    let mut out = Vec::new();
    if l.contains("../")
        || l.contains("..\\")
        || l.contains("%2e%2e")
        || l.contains("..%2f")
        || l.starts_with('/')
        || l.starts_with('\\')
        || l.contains("/etc/")
        || l.contains("/proc/")
        || l.contains("/dev/null")
        || (l.len() > 2 && l.as_bytes()[1] == b':' && l.as_bytes()[2] == b'\\')
    {
        out.push(("path traversal characters (file path)", Status::Fail));
    }
    if kid.contains('\0') || l.contains("%00") {
        out.push(("a null byte", Status::Fail));
    }
    if kid.contains('\'')
        || kid.contains('"')
        || l.contains("--")
        || kid.contains(';')
        || l.contains("/*")
        || l.contains("union select")
        || l.contains(" or ")
        || l.contains(" and ")
        || l.contains("1=1")
    {
        out.push(("SQL injection characters", Status::Fail));
    }
    if kid.contains('|')
        || kid.contains('`')
        || l.contains("$(")
        || l.contains("&&")
        || kid.contains('<')
        || kid.contains('>')
    {
        out.push(("shell or markup characters", Status::Fail));
    }
    if l.starts_with("http://")
        || l.starts_with("https://")
        || l.starts_with("file://")
        || l.starts_with("ftp://")
    {
        out.push(("a URL (the verifier might fetch it)", Status::Warn));
    }
    if kid.chars().count() > 256 {
        out.push(("an unusually long value", Status::Warn));
    }
    out
}

pub fn kid(p: &Parsed) -> Check {
    let id = "jwt.kid";
    let title = "Key id (kid)";
    let reference = "https://www.rfc-editor.org/rfc/rfc8725#section-2.9";
    let mut c = Check::new(id, title, Status::Pass, Severity::High, "").reference(reference);
    let Some(v) = p.header.map.get("kid") else {
        c.status = Status::Info;
        c.severity = Severity::Info;
        c.summary = "The header has no kid.".into();
        return c.evidence("Header kid", "absent");
    };
    let Some(kid) = v.as_str() else {
        c.status = Status::Warn;
        c.summary =
            "The kid is not a string (RFC 7515 section 4.1.4), which some verifiers mishandle."
                .into();
        return c
            .evidence("Header kid", show(&text(v)))
            .fix("Reject tokens whose kid is not a plain string.");
    };
    c = c.evidence("Header kid", show(kid));
    let problems = kid_problems(kid);
    if problems.is_empty() {
        c.summary = "The kid is a plain identifier.".into();
        return c;
    }
    let fail = problems.iter().any(|(_, s)| *s == Status::Fail);
    c.status = if fail { Status::Fail } else { Status::Warn };
    c.summary = format!(
        "The kid contains {}. Servers that put kid into a file path, a database query or a command can be attacked through it (RFC 8725 section 2.9). Not confirmed from the token alone whether yours does.",
        problems.iter().map(|(w, _)| *w).collect::<Vec<_>>().join(", ")
    );
    c.fix("Treat kid as untrusted text: look it up in a fixed list of known key ids and never build a file path, query or command from it (RFC 8725 section 3.10).")
}

// ---------- sensitive data ----------

pub fn sensitive(p: &Parsed) -> Check {
    let id = "jwt.sensitive_claims";
    let title = "Sensitive data in the token";
    let reference = "https://www.rfc-editor.org/rfc/rfc7519#section-12";
    let mut c = Check::new(id, title, Status::Pass, Severity::High, "").reference(reference);
    let Some(o) = claims(p) else {
        return not_readable(id, title, p, reference);
    };
    let mut findings = mask::scan("header", &p.header.map, &["x5c", "jwk", "x5t", "x5t#S256"]);
    findings.extend(mask::scan("", &o.map, &[]));
    if findings.is_empty() {
        c.summary =
            "No emails, phone numbers, keys, passwords or card numbers found in the claims.".into();
        return c.evidence("Claims scanned", format!("{} claim names", o.map.len()));
    }
    let secret = findings.iter().any(|f| f.kind == Sensitive::Secret);
    for f in findings.iter().take(10) {
        c = c.evidence(
            format!("Claim {}", f.path),
            format!("{} (masked): {}", f.what, f.masked),
        );
    }
    if findings.len() > 10 {
        c = c.evidence(
            "More",
            format!("{} further values not listed", findings.len() - 10),
        );
    }
    if secret {
        c.status = Status::Fail;
        c.severity = Severity::High;
        c.summary = "The claims contain a secret, key or card number. A token is only encoded, not encrypted: anyone who sees it, in a log, a URL or a browser, can read it.".into();
        c.fix("Remove the secret from the token and rotate it, because it must be treated as exposed. Put only an opaque user id in the claims, or encrypt the token (JWE) if the content must stay private (RFC 7519 section 12).")
    } else {
        c.status = Status::Warn;
        c.severity = Severity::Low;
        c.summary = "The claims contain personal data (email address or phone number). Anyone who holds the token can read it. ID tokens often carry this on purpose; access tokens passed to other services usually should not (not confirmed from the token alone which this is).".into();
        c.fix("Keep personal data out of access tokens: use an opaque user id and fetch details from a user info endpoint, or encrypt the token (RFC 7519 section 12).")
    }
}

// ---------- size ----------

pub fn size(p: &Parsed) -> Check {
    let id = "jwt.size";
    let title = "Token size";
    let mut c = Check::new(id, title, Status::Pass, Severity::Low, "")
        .reference(RFC7519)
        .evidence("Token length", format!("{} characters", p.length));
    if p.length > LARGE_TOKEN_CHARS {
        c.status = Status::Warn;
        c.summary = format!("The token is {} characters. Many servers and proxies refuse request headers over 8 KB (a common default, not a rule), and big tokens slow every request.", p.length);
        return c.fix("Keep only what the verifier needs in the claims (ids, scopes) and look up the rest server-side. Avoid embedding roles lists, profiles or certificates.");
    }
    if p.length > COOKIE_TOKEN_CHARS {
        c.status = Status::Info;
        c.severity = Severity::Info;
        c.summary = format!("The token is {} characters, more than a cookie holds (about 4 KB). Not a problem if it travels in a header.", p.length);
        return c;
    }
    c.summary = "The token is a normal size.".into();
    c
}

// ---------- type and unusual header parameters ----------

pub fn typing(p: &Parsed) -> Check {
    let id = "jwt.typ";
    let title = "Token type and header parameters";
    let reference = "https://www.rfc-editor.org/rfc/rfc8725#section-3.11";
    let h = &p.header.map;
    let mut c = Check::new(id, title, Status::Info, Severity::Info, "").reference(reference);
    let mut notes: Vec<String> = Vec::new();
    match h.get("typ").and_then(Value::as_str) {
        Some(t) => c = c.evidence("Header typ", show(t)),
        None => {
            c = c.evidence("Header typ", "absent");
            notes.push(
                "There is no typ, so a token of one kind could be confused with another.".into(),
            );
        }
    }
    if let Some(v) = h.get("crit") {
        c = c.evidence("Header crit", show(&text(v)));
        notes.push("A crit header lists extensions the verifier must understand, or reject the token (RFC 7515 section 4.1.11).".into());
    }
    if h.get("b64") == Some(&Value::Bool(false)) {
        c = c.evidence("Header b64", "false");
        notes.push("b64=false means an unencoded payload (RFC 7797), which most JWT libraries do not support.".into());
    }
    if let Some(v) = h.get("cty") {
        c = c.evidence("Header cty", show(&text(v)));
        notes.push("A cty header marks nested content; verify every layer.".into());
    }
    let names: Vec<&str> = h.keys().map(String::as_str).collect();
    c = c.evidence("Header parameters", names.join(", "));
    c.summary = if notes.is_empty() {
        "The header is a plain JWT header. Explicit typing helps stop one kind of token being used as another (RFC 8725 section 3.11). Not confirmed from the token alone how your service uses it.".into()
    } else {
        notes.join(" ")
    };
    c.fix("Give each kind of token its own typ (for example at+jwt for access tokens, RFC 9068) and check it when verifying.")
}

// ---------- JWE ----------

pub fn jwe(p: &Parsed) -> Option<Check> {
    if p.kind != Kind::Jwe {
        return None;
    }
    let id = "jwt.jwe";
    let title = "Encrypted token (JWE)";
    let reference = "https://www.rfc-editor.org/rfc/rfc7516";
    let h = &p.header.map;
    let mut c = Check::new(id, title, Status::Info, Severity::Info, "").reference(reference);
    let mut notes: Vec<String> = vec![
        "The content is encrypted, so this tool reads only the header. Not confirmed from the token alone what it contains.".to_string(),
    ];
    let mut warn = false;
    let mut fix: Vec<&str> = Vec::new();
    let alg = alg_of(p).unwrap_or("?");
    c = c.evidence("alg", alg.to_string());
    match h.get("enc").and_then(Value::as_str) {
        Some(e) if JWE_ENCS.contains(&e) => c = c.evidence("enc", e.to_string()),
        Some(e) => {
            c = c.evidence("enc", show(e));
            notes.push(format!(
                "{e} is not a standard content encryption algorithm (RFC 7518 section 5)."
            ));
            warn = true;
        }
        None => {
            notes
                .push("There is no enc header, which is required (RFC 7516 section 4.1.2).".into());
            warn = true;
        }
    }
    if h.get("zip").is_some() {
        c = c.evidence("zip", show(&text(&h["zip"])));
        notes.push("Compression before encryption can leak content through the size of the result (RFC 8725 section 3.6).".into());
        warn = true;
        fix.push("Do not compress data that includes secrets before encrypting.");
    }
    if let Some(p2c) = h.get("p2c").and_then(Value::as_f64) {
        c = c.evidence("p2c (password iterations)", format!("{p2c}"));
        if p2c < 1000.0 {
            notes.push("The password-based key has fewer than 1000 iterations; RFC 7518 section 4.8.1.2 recommends at least 1000, and far more is common today.".into());
            warn = true;
            fix.push(
                "Use many more PBES2 iterations, or better a random key instead of a password.",
            );
        }
    }
    if alg.starts_with("PBES2") {
        notes.push(
            "The key comes from a password, so anyone who guesses it can read the token.".into(),
        );
    }
    if alg == "dir" {
        notes.push("alg dir uses one shared key directly.".into());
    }
    if alg.starts_with("RSA") || alg.starts_with("ECDH") {
        notes.push("Anyone with the public key can create a valid encrypted token, so a JWE alone does not prove who sent it (RFC 8725 section 2.3). Sign it too if identity matters.".into());
        fix.push("If the sender matters, sign first and encrypt second (a nested JWT), and verify both layers.");
    }
    c.status = if warn { Status::Warn } else { Status::Info };
    if warn {
        c.severity = Severity::Medium;
    }
    c.summary = notes.join(" ");
    if !fix.is_empty() {
        c = c.fix(fix.join(" "));
    }
    Some(c)
}

pub fn verification() -> Check {
    Check::new(
        "jwt.verification",
        "Signature verification",
        Status::Info,
        Severity::Info,
        "This token was decoded on its own and never checked against a key or sent anywhere. A token that looks fine here can still be forged: only a verifier that holds the right key can tell. Not confirmed from the token alone.",
    )
    .evidence("Verification", "not performed")
    .fix("In your service, verify the signature with a configured key and an allowed list of algorithms, then check exp, nbf, iss and aud, before using any claim (RFC 8725 sections 3.1 to 3.3, 3.8 and 3.9).")
    .reference(RFC8725)
}

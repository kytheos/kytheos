//! Finding sensitive data in claims, and masking it. A token's claims are only encoded, not
//! encrypted, so anyone who holds the token can read them (RFC 7519 section 12). Whatever we
//! find is masked before it reaches any evidence: the raw value is never kept.

use serde_json::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sensitive {
    /// A secret, key, password, bearer token or card number: usable by an attacker.
    Secret,
    Email,
    Phone,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    /// Where it was found, for example `email` or `data.contacts[0]`.
    pub path: String,
    pub kind: Sensitive,
    pub what: &'static str,
    /// Masked form, safe to show.
    pub masked: String,
}

/// Claim names that hold secrets (case-insensitive substring match). Standard names such as
/// `token_type` or `token_use` are not secrets and are not listed.
const SECRET_KEYS: &[&str] = &[
    "password",
    "passwd",
    "pwd",
    "secret",
    "api_key",
    "apikey",
    "api-key",
    "private_key",
    "privatekey",
    "access_key",
    "accesskey",
    "credential",
    "access_token",
    "refresh_token",
    "auth_token",
    "session_token",
    "api_token",
    "bearer",
    "connection_string",
    "cvv",
    "pin_code",
];

/// Value prefixes of well-known credentials. Only the start is matched; the rest of the value is
/// never inspected or kept.
const SECRET_PREFIXES: &[(&str, &str)] = &[
    ("AKIA", "AWS access key id"),
    ("ASIA", "AWS temporary access key id"),
    ("ghp_", "GitHub token"),
    ("gho_", "GitHub token"),
    ("github_pat_", "GitHub token"),
    ("sk_live_", "payment provider live key"),
    ("rk_live_", "payment provider live key"),
    ("xoxb-", "Slack token"),
    ("xoxp-", "Slack token"),
    ("AIza", "Google API key"),
    ("-----BEGIN ", "private key or certificate block"),
    ("sk-", "API key"),
];

/// Mask an email address: first letter of the local part and the domain stay.
pub fn mask_email(email: &str) -> String {
    match email.split_once('@') {
        Some((local, domain)) => {
            let first: String = local.chars().take(1).collect();
            format!("{first}***@{domain}")
        }
        None => mask_secret(email),
    }
}

/// Mask a phone number: first three characters and last two digits stay.
pub fn mask_phone(phone: &str) -> String {
    let chars: Vec<char> = phone.chars().collect();
    let n = chars.len();
    if n <= 6 {
        return "*".repeat(n);
    }
    let head: String = chars[..3].iter().collect();
    let tail: String = chars[n - 2..].iter().collect();
    format!("{head}{}{tail}", "*".repeat(n - 5))
}

/// Mask any secret: at most two leading characters, and the length.
pub fn mask_secret(s: &str) -> String {
    let n = s.chars().count();
    if n <= 6 {
        return format!("*** ({n} characters)");
    }
    let head: String = s.chars().take(2).collect();
    format!("{head}*** ({n} characters)")
}

fn luhn(digits: &[u8]) -> bool {
    let mut sum = 0u32;
    for (i, d) in digits.iter().rev().enumerate() {
        let mut v = u32::from(*d);
        if i % 2 == 1 {
            v *= 2;
            if v > 9 {
                v -= 9;
            }
        }
        sum += v;
    }
    sum % 10 == 0
}

fn card_number(s: &str) -> Option<String> {
    if !s
        .chars()
        .all(|c| c.is_ascii_digit() || c == ' ' || c == '-')
    {
        return None;
    }
    let digits: Vec<u8> = s
        .bytes()
        .filter(u8::is_ascii_digit)
        .map(|b| b - b'0')
        .collect();
    if (13..=19).contains(&digits.len()) && luhn(&digits) {
        let last4: String = digits[digits.len() - 4..]
            .iter()
            .map(|d| char::from(b'0' + d))
            .collect();
        Some(format!("**** **** **** {last4}"))
    } else {
        None
    }
}

fn email_in(s: &str) -> Option<String> {
    for word in s.split(|c: char| c.is_whitespace() || "<>()[]\",;:'".contains(c)) {
        let w = word.trim_matches('.');
        if let Some((local, domain)) = w.split_once('@') {
            let local_ok = !local.is_empty()
                && local
                    .chars()
                    .all(|c| c.is_alphanumeric() || "._%+-".contains(c));
            let domain_ok = domain.contains('.')
                && !domain.starts_with('.')
                && !domain.ends_with('.')
                && domain
                    .chars()
                    .all(|c| c.is_alphanumeric() || c == '.' || c == '-');
            if local_ok && domain_ok {
                return Some(w.to_string());
            }
        }
    }
    None
}

/// A claim or header name that is safe to show: one that is an email address is masked.
pub fn safe_name(name: &str) -> String {
    if email_in(name).is_some() {
        mask_email(name)
    } else {
        name.to_string()
    }
}

fn phone_value(s: &str, key_hint: bool) -> bool {
    let digits = s.chars().filter(char::is_ascii_digit).count();
    let only_phone_chars = s
        .chars()
        .all(|c| c.is_ascii_digit() || " -.()+".contains(c));
    if !only_phone_chars || !(8..=15).contains(&digits) {
        return false;
    }
    // A bare run of digits is far more often an id: require a plus sign or a phone-like claim name.
    s.trim_start().starts_with('+') || key_hint
}

fn key_is_phone(key: &str) -> bool {
    let k = key.to_ascii_lowercase();
    ["phone", "mobile", "msisdn", "tel"]
        .iter()
        .any(|p| k.contains(p))
}

fn key_is_secret(key: &str) -> bool {
    let k = key.to_ascii_lowercase();
    // `credential_type`, `password_policy_type` and the like describe, they do not hold.
    if k.ends_with("type") || k.ends_with("_use") {
        return false;
    }
    SECRET_KEYS.iter().any(|s| k.contains(s))
}

fn scan_string(path: &str, key: &str, s: &str, out: &mut Vec<Finding>) {
    if s.is_empty() {
        return;
    }
    if let Some((_, what)) = SECRET_PREFIXES.iter().find(|(p, _)| {
        s.starts_with(p) && s.len() >= p.len() + if *p == "-----BEGIN " { 0 } else { 8 }
    }) {
        out.push(Finding {
            path: path.to_string(),
            kind: Sensitive::Secret,
            what,
            masked: mask_secret(s),
        });
        return;
    }
    if key_is_secret(key) && s.chars().count() >= 4 {
        out.push(Finding {
            path: path.to_string(),
            kind: Sensitive::Secret,
            what: "value under a secret-like claim name",
            masked: mask_secret(s),
        });
        return;
    }
    if let Some(m) = card_number(s) {
        out.push(Finding {
            path: path.to_string(),
            kind: Sensitive::Secret,
            what: "payment card number",
            masked: m,
        });
        return;
    }
    if let Some(e) = email_in(s) {
        out.push(Finding {
            path: path.to_string(),
            kind: Sensitive::Email,
            what: "email address",
            masked: mask_email(&e),
        });
        return;
    }
    if phone_value(s, key_is_phone(key)) {
        out.push(Finding {
            path: path.to_string(),
            kind: Sensitive::Phone,
            what: "phone number",
            masked: mask_phone(s.trim()),
        });
    }
}

const MAX_DEPTH: usize = 6;
const MAX_VALUES: usize = 1000;

fn walk(
    path: &str,
    key: &str,
    v: &Value,
    depth: usize,
    budget: &mut usize,
    out: &mut Vec<Finding>,
) {
    if *budget == 0 || depth > MAX_DEPTH {
        return;
    }
    *budget -= 1;
    match v {
        Value::String(s) => scan_string(path, key, s, out),
        Value::Array(a) => {
            for (i, x) in a.iter().enumerate() {
                walk(&format!("{path}[{i}]"), key, x, depth + 1, budget, out);
            }
        }
        Value::Object(m) => {
            for (k, x) in m {
                // A claim name that is itself an address must not be echoed raw.
                let shown = if email_in(k).is_some() {
                    mask_email(k)
                } else {
                    k.clone()
                };
                let p = if path.is_empty() {
                    shown
                } else {
                    format!("{path}.{shown}")
                };
                walk(&p, k, x, depth + 1, budget, out);
            }
        }
        _ => {}
    }
}

/// Every sensitive value under `root`, masked. `skip` lists top-level names not to scan (for
/// example `x5c` in a header, which is certificate data, not a secret).
pub fn scan(prefix: &str, root: &serde_json::Map<String, Value>, skip: &[&str]) -> Vec<Finding> {
    let mut out = Vec::new();
    let mut budget = MAX_VALUES;
    for (k, v) in root {
        if skip.contains(&k.as_str()) {
            continue;
        }
        let shown = if email_in(k).is_some() {
            mask_email(k)
        } else {
            k.clone()
        };
        let path = if prefix.is_empty() {
            shown
        } else {
            format!("{prefix}.{shown}")
        };
        walk(&path, k, v, 1, &mut budget, &mut out);
    }
    out
}

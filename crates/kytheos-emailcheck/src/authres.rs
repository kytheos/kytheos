//! Authentication-Results header parser (RFC 8601 section 2.2) and the related
//! Received-SPF (RFC 7208 section 9.1) and DKIM-Signature (RFC 6376 section 3.5) headers.

use crate::parse::strip_comments;

/// One `method=result` entry with its reason and `ptype.property=value` pairs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MethodResult {
    /// `spf`, `dkim`, `dmarc`, `arc`, `iprev` ... lower case.
    pub method: String,
    /// `pass`, `fail`, `softfail`, `neutral`, `none`, `temperror`, `permerror`, `policy` ... lower case.
    pub result: String,
    pub reason: Option<String>,
    /// Properties such as (`smtp.mailfrom`, `bounce@example.com`), keys lower case.
    pub props: Vec<(String, String)>,
}

impl MethodResult {
    pub fn prop(&self, key: &str) -> Option<&str> {
        self.props
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }
}

/// A parsed Authentication-Results header field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthResults {
    /// The host that added it, for example `mx.example.net`.
    pub authserv_id: String,
    pub results: Vec<MethodResult>,
}

/// Split on whitespace outside quotes, joining `a = b`, `a= b` and `a =b` into `a=b`.
fn tokens(s: &str) -> Vec<String> {
    let mut raw: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut in_quote = false;
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' if in_quote => {
                cur.push(c);
                if let Some(n) = chars.next() {
                    cur.push(n);
                }
            }
            '"' => {
                in_quote = !in_quote;
                cur.push(c);
            }
            c if c.is_whitespace() && !in_quote => {
                if !cur.is_empty() {
                    raw.push(std::mem::take(&mut cur));
                }
            }
            _ => cur.push(c),
        }
    }
    if !cur.is_empty() {
        raw.push(cur);
    }
    let mut out: Vec<String> = Vec::new();
    let mut join_next = false;
    for t in raw {
        if join_next || t.starts_with('=') {
            match out.last_mut() {
                Some(last) => last.push_str(&t),
                None => out.push(t.clone()),
            }
        } else {
            out.push(t.clone());
        }
        join_next = t.ends_with('=');
    }
    out
}

fn unquote(v: &str) -> String {
    let v = v.trim();
    match v.strip_prefix('"') {
        Some(r) => {
            let mut out = String::new();
            let mut chars = r.chars();
            while let Some(c) = chars.next() {
                match c {
                    '\\' => {
                        if let Some(n) = chars.next() {
                            out.push(n);
                        }
                    }
                    '"' => break,
                    c => out.push(c),
                }
            }
            out
        }
        None => v.to_string(),
    }
}

fn split_semicolons(s: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut cur = String::new();
    let mut in_quote = false;
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' if in_quote => {
                cur.push(c);
                if let Some(n) = chars.next() {
                    cur.push(n);
                }
            }
            '"' => {
                in_quote = !in_quote;
                cur.push(c);
            }
            ';' if !in_quote => parts.push(std::mem::take(&mut cur)),
            _ => cur.push(c),
        }
    }
    parts.push(cur);
    parts
}

/// Parse the value of an Authentication-Results field. `None` when there is no authserv-id.
pub fn parse_authentication_results(value: &str) -> Option<AuthResults> {
    let clean = strip_comments(value);
    let parts = split_semicolons(&clean);
    let head = tokens(parts.first()?);
    let authserv_id = head.first()?.to_lowercase();
    let mut results = Vec::new();
    for part in &parts[1..] {
        let toks = tokens(part);
        let Some(first) = toks.first() else { continue };
        // A bare `none` means "no authentication was attempted" (RFC 8601 section 2.2).
        let Some((method_ver, result)) = first.split_once('=') else {
            continue;
        };
        let method = method_ver.split('/').next().unwrap_or(method_ver);
        let mut m = MethodResult {
            method: method.to_lowercase(),
            result: unquote(result).to_lowercase(),
            reason: None,
            props: Vec::new(),
        };
        for t in &toks[1..] {
            let Some((k, v)) = t.split_once('=') else {
                continue;
            };
            let k = k.to_lowercase();
            if k == "reason" {
                m.reason = Some(unquote(v));
            } else if k.contains('.') {
                m.props.push((k, unquote(v)));
            }
        }
        results.push(m);
    }
    Some(AuthResults {
        authserv_id,
        results,
    })
}

/// A DKIM-Signature field's useful tags (RFC 6376 section 3.5). The signature itself is never kept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DkimSignature {
    pub domain: String,
    pub selector: String,
    pub algorithm: String,
    pub identity: Option<String>,
}

pub fn parse_dkim_signature(value: &str) -> Option<DkimSignature> {
    let mut d = None;
    let mut s = String::new();
    let mut a = String::new();
    let mut i = None;
    for tag in value.split(';') {
        let Some((k, v)) = tag.split_once('=') else {
            continue;
        };
        let v: String = v.split_whitespace().collect();
        match k.trim() {
            "d" => d = Some(v.to_lowercase()),
            "s" => s = v,
            "a" => a = v.to_lowercase(),
            "i" => i = Some(v.to_lowercase()),
            _ => {}
        }
    }
    Some(DkimSignature {
        domain: d?,
        selector: s,
        algorithm: a,
        identity: i,
    })
}

/// Result keyword and `envelope-from` of a Received-SPF field (RFC 7208 section 9.1).
pub fn parse_received_spf(value: &str) -> Option<(String, Option<String>)> {
    let result = value.split_whitespace().next()?.to_lowercase();
    if !matches!(
        result.as_str(),
        "pass" | "fail" | "softfail" | "neutral" | "none" | "temperror" | "permerror"
    ) {
        return None;
    }
    let ef = value.find("envelope-from=").map(|i| {
        let rest = &value[i + "envelope-from=".len()..];
        let end = rest.find(';').unwrap_or(rest.len());
        unquote(rest[..end].split_whitespace().next().unwrap_or(""))
    });
    Some((result, ef))
}

//! Kytheos email header check.
//!
//! Paste the raw headers of an email (RFC 5322); get the signs of spoofing and phishing, each as a
//! [`Check`] with evidence, a plain fix and the RFC it rests on, graded by the shared Kytheos
//! evidence model. Everything runs offline in this crate: no DNS, no network, and the message
//! body is never read, kept or returned (parsing stops at the first blank line).
//!
//! What the headers cannot prove is reported as `info`; a result that is simply absent is "not
//! assessed" (status `error`) so the grade is withheld instead of guessed. Authentication results
//! come from the receiving server's Authentication-Results header (RFC 8601); we never verify a
//! signature ourselves.

pub mod auth;
pub mod authres;
pub mod dom;
pub mod identity;
pub mod parse;
pub mod trace;

use kytheos_core::{Check, Evidence, Report, Status};
use parse::{parse_headers, parse_mailboxes, Header, Mailbox};
use serde::Serialize;
use std::fmt;

pub use kytheos_core;

pub const ENGINE_VERSION: &str = concat!("emailcheck/", env!("CARGO_PKG_VERSION"));
/// Largest header block we check, in bytes.
pub const MAX_HEADER_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HeaderError {
    Empty,
    TooLarge,
    NoHeaders,
}

impl fmt::Display for HeaderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HeaderError::Empty => f.write_str("Paste the email headers you want to check."),
            HeaderError::TooLarge => write!(
                f,
                "Those headers are larger than {} KB. Paste only the header block, not the message.",
                MAX_HEADER_BYTES / 1024
            ),
            HeaderError::NoHeaders => f.write_str(
                "We could not find any email headers. Paste lines like \"From: ...\" and \"Received: ...\".",
            ),
        }
    }
}

impl std::error::Error for HeaderError {}

#[derive(Debug, Clone, Serialize)]
pub struct EmailResult {
    pub report: Report,
    /// Header fields read (the body is never read).
    pub headers: usize,
    pub received_hops: usize,
    /// True when the receiving server's SPF, DKIM and DMARC results were all present.
    pub authentication_assessed: bool,
}

/// Parsed headers plus lookups the checks share.
pub struct Ctx {
    pub headers: Vec<Header>,
    pub from: Vec<Mailbox>,
}

impl Ctx {
    fn new(headers: Vec<Header>) -> Self {
        let from = headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case("from"))
            .map(|h| parse_mailboxes(&h.value))
            .unwrap_or_default();
        Ctx { headers, from }
    }

    /// Every header with this name (case-insensitive), topmost first.
    pub fn all(&self, name: &str) -> Vec<&Header> {
        self.headers
            .iter()
            .filter(|h| h.name.eq_ignore_ascii_case(name))
            .collect()
    }

    pub fn first(&self, name: &str) -> Option<&Header> {
        self.headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case(name))
    }

    /// Domain of the Return-Path, `None` for the null sender `<>` or when absent.
    pub fn return_path_domain(&self) -> Option<String> {
        let h = self.first("return-path")?;
        parse_mailboxes(&h.value).first().map(|m| m.domain.clone())
    }
}

/// Read bytes as UTF-8, or as Windows-1252 when they are not valid UTF-8 (old 8-bit headers).
fn decode_bytes(bytes: &[u8]) -> String {
    match std::str::from_utf8(bytes) {
        Ok(s) => s.to_string(),
        Err(_) => encoding_rs::WINDOWS_1252.decode(bytes).0.into_owned(),
    }
}

/// Check headers given as raw bytes (a file or standard input).
pub fn check_header_bytes(bytes: &[u8]) -> Result<EmailResult, HeaderError> {
    if bytes.len() > MAX_HEADER_BYTES {
        return Err(HeaderError::TooLarge);
    }
    check_headers(&decode_bytes(bytes))
}

/// Check a pasted header block. Pure and offline.
pub fn check_headers(text: &str) -> Result<EmailResult, HeaderError> {
    if text.trim().is_empty() {
        return Err(HeaderError::Empty);
    }
    if text.len() > MAX_HEADER_BYTES {
        return Err(HeaderError::TooLarge);
    }
    let headers = parse_headers(text);
    if headers.is_empty() {
        return Err(HeaderError::NoHeaders);
    }
    let ctx = Ctx::new(headers);
    let from = ctx.from.first();
    let view = auth::analyse(&ctx);
    let hops = trace::hops(&ctx);
    let alignment = auth::alignment(&view, from);

    let mut checks: Vec<Check> = vec![auth::spf(&view), auth::dkim(&view), auth::dmarc(&view)];
    let aligned = alignment.aligned;
    checks.push(alignment.check);
    checks.extend(auth::trust(
        &view,
        hops.first().and_then(|h| h.by.as_deref()),
    ));
    checks.push(identity::from_domain(from));
    checks.push(identity::display_name(from));
    checks.push(identity::reply_to(&ctx, from));
    checks.push(identity::return_path(&ctx, from, aligned));
    checks.push(trace::received_chain(&hops));
    checks.push(trace::received_time(&ctx, &hops));
    checks.push(trace::received_ips(&hops));
    checks.push(trace::message_id(&ctx, from));
    checks.push(trace::mailer(&ctx));
    checks.push(trace::structure(&ctx));
    // A check that found nothing to quote still says what it looked at.
    for c in &mut checks {
        if c.evidence.is_empty() {
            c.evidence.push(Evidence::new(
                "Headers read",
                "nothing relevant present in these headers",
            ));
        }
    }
    sort_checks(&mut checks);

    let authentication_assessed =
        view.spf.is_some() && !view.dkim.is_empty() && view.dmarc.is_some();
    let subject = match from {
        Some(m) => format!("Email headers, From {}", dom::unicode(&m.domain)),
        None => "Email headers, no readable From".to_string(),
    };
    let report = Report::new(subject, "email-header-check", ENGINE_VERSION, checks);
    Ok(EmailResult {
        report,
        headers: ctx.headers.len(),
        received_hops: hops.len(),
        authentication_assessed,
    })
}

/// Failures first, then warnings, not assessed, info and passes; by severity within each.
fn sort_checks(checks: &mut [Check]) {
    fn rank(s: Status) -> u8 {
        match s {
            Status::Fail => 0,
            Status::Warn => 1,
            Status::Error => 2,
            Status::Info => 3,
            Status::Pass => 4,
        }
    }
    checks.sort_by(|a, b| {
        rank(a.status)
            .cmp(&rank(b.status))
            .then(b.severity.cmp(&a.severity))
    });
}

#[cfg(test)]
mod tests;

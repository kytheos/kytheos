//! Check which lookalike candidates are registered, and whether they are set
//! up to receive email or serve a website. Network access goes through the
//! `Resolver` trait, so this is tested with a fake resolver.

use crate::generate::{candidates, Candidate, Technique};
use futures::future::join_all;
use kytheos_core::net::{DnsStatus, RecordType, Resolver};
use serde::Serialize;

pub const ENGINE_VERSION: &str = concat!("lookalike/", env!("CARGO_PKG_VERSION"));

/// Lookups run in parallel batches of this size.
const BATCH: usize = 10;

/// Most DNS queries one candidate can cost (A, AAAA, MX).
pub const MAX_COST: usize = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Risk {
    /// Receives email and points at a website: ready for a phishing campaign.
    High,
    /// Receives email or points at a website.
    Medium,
    /// Registered but not set up for mail or web (often parked or held).
    Low,
}

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub domain: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unicode: Option<String>,
    pub technique: Technique,
    pub technique_label: &'static str,
    pub risk: Risk,
    pub website: bool,
    pub mail: bool,
    /// What we saw: address records and mail servers, shortened.
    pub evidence: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct LookalikeReport {
    pub subject: String,
    pub kind: &'static str,
    pub engine_version: &'static str,
    /// Candidates generated for this domain.
    pub generated: usize,
    /// Candidates checked (the likeliest first) within the lookup budget.
    pub checked: usize,
    /// Checked candidates that are not registered.
    pub unregistered: usize,
    /// Checked candidates whose lookup failed; they are neither counted as safe nor listed.
    pub errors: usize,
    /// True when lookups failed or the budget stopped the scan before every candidate was checked.
    pub incomplete: bool,
    /// Registered lookalikes, highest risk first.
    pub findings: Vec<Finding>,
}

enum Outcome {
    Unregistered,
    Registered(Finding),
    Failed,
}

fn shorten(v: &[String], n: usize) -> String {
    let mut s = v.iter().take(n).cloned().collect::<Vec<_>>().join(", ");
    if v.len() > n {
        s.push_str(&format!(" and {} more", v.len() - n));
    }
    s
}

async fn check_one<R: Resolver>(c: &Candidate, dns: &R) -> (Outcome, usize) {
    // A first: NXDOMAIN means the name does not exist.
    let a = match dns.query(&c.domain, RecordType::A).await {
        Ok(a) => a,
        Err(_) => return (Outcome::Failed, 1),
    };
    match a.status {
        DnsStatus::NxDomain => return (Outcome::Unregistered, 1),
        DnsStatus::NoError => {}
        _ => return (Outcome::Failed, 1),
    }
    let mut cost = 1;
    // IPv6 only sites count too: ask AAAA when there is no A record.
    let aaaa = if a.records.is_empty() {
        cost += 1;
        match dns.query(&c.domain, RecordType::Aaaa).await {
            Ok(r) if r.status == DnsStatus::NoError => r.records,
            _ => return (Outcome::Failed, cost),
        }
    } else {
        Vec::new()
    };
    cost += 1;
    // A failed MX lookup is an error, never "no mail".
    let mx = match dns.query(&c.domain, RecordType::Mx).await {
        Ok(m) if m.status == DnsStatus::NoError => m.records,
        _ => return (Outcome::Failed, cost),
    };
    let website = !a.records.is_empty() || !aaaa.is_empty();
    // RFC 7505 null MX ("0 .") means the domain refuses mail.
    let is_null = |r: &String| {
        let p: Vec<&str> = r.split_whitespace().collect();
        p.len() == 2 && p[1] == "."
    };
    let real: Vec<String> = mx.iter().filter(|r| !is_null(r)).cloned().collect();
    // RFC 5321 section 5.1: with no MX at all, mail goes to the address records.
    let implicit_mx = mx.is_empty() && website;
    let mail = !real.is_empty() || implicit_mx;
    let risk = match (website, mail) {
        (true, true) => Risk::High,
        (true, false) | (false, true) => Risk::Medium,
        (false, false) => Risk::Low,
    };
    let mut evidence = Vec::new();
    if !a.records.is_empty() {
        evidence.push(format!("A {}", shorten(&a.records, 2)));
    }
    if !aaaa.is_empty() {
        evidence.push(format!("AAAA {}", shorten(&aaaa, 2)));
    }
    if !real.is_empty() {
        evidence.push(format!("MX {}", shorten(&real, 2)));
    } else if implicit_mx {
        evidence.push("No MX record; mail goes to the address (implicit MX)".into());
    }
    if evidence.is_empty() {
        evidence.push("Registered; no website or mail records".into());
    }
    (
        Outcome::Registered(Finding {
            domain: c.domain.clone(),
            unicode: c.unicode.clone(),
            technique: c.technique,
            technique_label: c.technique.label(),
            risk,
            website,
            mail,
            evidence,
        }),
        cost,
    )
}

/// Scan lookalikes of `domain` (normalised ASCII), spending at most
/// `max_lookups` DNS queries. Each candidate costs one query if unregistered and
/// at most three if registered (A, AAAA when A is empty, MX).
pub async fn scan<R: Resolver>(domain: &str, dns: &R, max_lookups: usize) -> LookalikeReport {
    let all = candidates(domain);
    let mut report = LookalikeReport {
        subject: domain.to_string(),
        kind: "lookalike",
        engine_version: ENGINE_VERSION,
        generated: all.len(),
        checked: 0,
        unregistered: 0,
        errors: 0,
        incomplete: false,
        findings: Vec::new(),
    };
    let mut used = 0usize;
    let mut next = 0usize;
    // Reserve the maximum per candidate so a batch can never overspend the budget.
    while next < all.len() && used + MAX_COST <= max_lookups {
        let room = (max_lookups - used) / MAX_COST;
        let take = BATCH.min(room).min(all.len() - next);
        let batch = &all[next..next + take];
        let results = join_all(batch.iter().map(|c| check_one(c, dns))).await;
        for (outcome, cost) in results {
            used += cost;
            report.checked += 1;
            match outcome {
                Outcome::Unregistered => report.unregistered += 1,
                Outcome::Registered(f) => report.findings.push(f),
                Outcome::Failed => report.errors += 1,
            }
        }
        next += take;
    }
    report.incomplete = report.errors > 0 || report.checked < report.generated;
    report
        .findings
        .sort_by(|a, b| a.risk.cmp(&b.risk).then(a.technique.cmp(&b.technique)));
    report
}

/// One page of a scan: candidates `[page * page_size, (page + 1) * page_size)` in
/// likeliest-first order. Lets a caller with a small per-request budget (a
/// Cloudflare Worker on the free plan allows 50 subrequests) cover every
/// candidate over several requests. Costs at most `MAX_COST * page_size` lookups.
#[derive(Debug, Clone, Serialize)]
pub struct LookalikePage {
    pub subject: String,
    pub kind: &'static str,
    pub engine_version: &'static str,
    pub page: usize,
    pub pages: usize,
    pub generated: usize,
    pub checked: usize,
    pub unregistered: usize,
    pub errors: usize,
    pub findings: Vec<Finding>,
    /// The next page to request, or none when this was the last.
    pub next_page: Option<usize>,
}

pub async fn scan_page<R: Resolver>(
    domain: &str,
    dns: &R,
    page: usize,
    page_size: usize,
) -> LookalikePage {
    let all = candidates(domain);
    let size = page_size.max(1);
    let pages = all.len().div_ceil(size);
    let start = (page * size).min(all.len());
    let end = (start + size).min(all.len());
    let mut out = LookalikePage {
        subject: domain.to_string(),
        kind: "lookalike_page",
        engine_version: ENGINE_VERSION,
        page,
        pages,
        generated: all.len(),
        checked: 0,
        unregistered: 0,
        errors: 0,
        findings: Vec::new(),
        next_page: (page + 1 < pages).then_some(page + 1),
    };
    for batch in all[start..end].chunks(BATCH) {
        for (outcome, _) in join_all(batch.iter().map(|c| check_one(c, dns))).await {
            out.checked += 1;
            match outcome {
                Outcome::Unregistered => out.unregistered += 1,
                Outcome::Registered(f) => out.findings.push(f),
                Outcome::Failed => out.errors += 1,
            }
        }
    }
    out.findings
        .sort_by(|a, b| a.risk.cmp(&b.risk).then(a.technique.cmp(&b.technique)));
    out
}

#[cfg(test)]
#[path = "scan_tests.rs"]
mod tests;

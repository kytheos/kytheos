use super::*;
use futures::executor::block_on;
use kytheos_core::net::{DnsAnswer, NetError};
use std::cell::Cell;
use std::collections::HashMap;

/// Names listed in `a`/`mx` exist; everything else is NXDOMAIN, except names in `fail`.
#[derive(Default)]
struct FakeDns {
    a: HashMap<String, Vec<String>>,
    aaaa: HashMap<String, Vec<String>>,
    mx: HashMap<String, Vec<String>>,
    fail: Vec<String>,
    /// Names whose MX lookup fails while A works.
    fail_mx: Vec<String>,
    queries: Cell<usize>,
}

impl FakeDns {
    fn site(mut self, d: &str) -> Self {
        self.a.insert(d.into(), vec!["203.0.113.7".into()]);
        self
    }
    fn mail(mut self, d: &str, mx: &str) -> Self {
        self.a.entry(d.into()).or_default();
        self.mx.insert(d.into(), vec![mx.into()]);
        self
    }
    fn site6(mut self, d: &str) -> Self {
        self.a.entry(d.into()).or_default();
        self.aaaa.insert(d.into(), vec!["2001:db8::7".into()]);
        self
    }
    fn parked(mut self, d: &str) -> Self {
        self.a.insert(d.into(), vec![]);
        self
    }
}

impl Resolver for FakeDns {
    async fn query(&self, name: &str, rtype: RecordType) -> Result<DnsAnswer, NetError> {
        self.queries.set(self.queries.get() + 1);
        if self.fail.iter().any(|f| f == name) {
            return Err(NetError::Timeout);
        }
        if rtype == RecordType::Mx && self.fail_mx.iter().any(|f| f == name) {
            return Err(NetError::Timeout);
        }
        let exists = self.a.contains_key(name);
        let records = match rtype {
            RecordType::A => self.a.get(name).cloned().unwrap_or_default(),
            RecordType::Aaaa => self.aaaa.get(name).cloned().unwrap_or_default(),
            RecordType::Mx => self.mx.get(name).cloned().unwrap_or_default(),
            _ => vec![],
        };
        Ok(DnsAnswer {
            status: if exists {
                DnsStatus::NoError
            } else {
                DnsStatus::NxDomain
            },
            records,
            authenticated: false,
        })
    }
}

#[test]
fn rates_registered_lookalikes() {
    let dns = FakeDns::default()
        .site("kytheos.net")
        .mail("kytheos.net", "10 mx.evil.test.")
        .site("kythe0s.com")
        .mail("kytheos-login.com", "10 mx.evil.test.")
        .parked("kyteos.com");
    let r = block_on(scan("kytheos.com", &dns, 10_000));
    assert!(!r.incomplete);
    assert_eq!(r.checked, r.generated);
    let get = |d: &str| {
        r.findings
            .iter()
            .find(|f| f.domain == d)
            .unwrap_or_else(|| panic!("{d}"))
    };
    assert_eq!(get("kytheos.net").risk, Risk::High);
    // A website with no MX still receives mail (implicit MX).
    assert_eq!(get("kythe0s.com").risk, Risk::High);
    assert!(get("kythe0s.com")
        .evidence
        .iter()
        .any(|e| e.contains("implicit MX")));
    assert!(get("kytheos-login.com").mail);
    assert_eq!(get("kyteos.com").risk, Risk::Low);
    assert_eq!(r.findings.len(), 4);
    assert_eq!(r.unregistered, r.checked - 4);
    // Highest risk first.
    assert_eq!(r.findings[0].domain, "kytheos.net");
}

#[test]
fn budget_stops_the_scan_and_marks_it_incomplete() {
    let dns = FakeDns::default();
    let r = block_on(scan("kytheos.com", &dns, 40));
    assert!(dns.queries.get() <= 40, "spent {}", dns.queries.get());
    assert!(r.checked > 0 && r.checked < r.generated);
    assert!(r.incomplete);
}

#[test]
fn failed_lookups_are_counted_not_hidden() {
    let dns = FakeDns {
        fail: vec!["kytheos.co".into()],
        ..Default::default()
    };
    let r = block_on(scan("kytheos.com", &dns, 10_000));
    assert_eq!(r.errors, 1);
    assert!(r.incomplete);
    assert!(r.findings.iter().all(|f| f.domain != "kytheos.co"));
}

#[test]
fn null_mx_is_not_mail() {
    let dns = FakeDns::default()
        .site("kytheos.org")
        .mail("kytheos.org", "0 .");
    let r = block_on(scan("kytheos.com", &dns, 10_000));
    let f = r
        .findings
        .iter()
        .find(|f| f.domain == "kytheos.org")
        .unwrap_or_else(|| panic!("finding"));
    assert!(!f.mail);
    assert_eq!(f.risk, Risk::Medium);
}

#[test]
fn report_serialises() {
    let dns = FakeDns::default().site("kytheos.net");
    let r = block_on(scan("kytheos.com", &dns, 100));
    let json = serde_json::to_string(&r).unwrap_or_default();
    assert!(json.contains("\"kind\":\"lookalike\""));
    assert!(json.contains("\"technique\":\"tld_swap\""));
}

#[test]
fn pages_cover_every_candidate_exactly_once() {
    let dns = FakeDns::default().site("kytheos.net").site("kyteos.com");
    let mut page = Some(0);
    let mut checked = 0;
    let mut found = Vec::new();
    let mut max_queries_per_page = 0;
    while let Some(p) = page {
        let before = dns.queries.get();
        let r = block_on(scan_page("kytheos.com", &dns, p, 15));
        max_queries_per_page = max_queries_per_page.max(dns.queries.get() - before);
        checked += r.checked;
        found.extend(r.findings.into_iter().map(|f| f.domain));
        page = r.next_page;
    }
    assert_eq!(checked, crate::candidates("kytheos.com").len());
    found.sort();
    assert_eq!(found, vec!["kyteos.com", "kytheos.net"]);
    // A Cloudflare Worker on the free plan may make 50 subrequests.
    assert!(
        max_queries_per_page <= 15 * MAX_COST,
        "{max_queries_per_page}"
    );
    const { assert!(15 * MAX_COST <= 45) };
}

#[test]
fn page_past_the_end_is_empty() {
    let dns = FakeDns::default();
    let r = block_on(scan_page("kytheos.com", &dns, 999, 20));
    assert_eq!(r.checked, 0);
    assert_eq!(r.next_page, None);
}

#[test]
fn failed_mx_lookup_is_an_error_not_no_mail() {
    let dns = FakeDns {
        fail_mx: vec!["kytheos.net".into()],
        ..Default::default()
    }
    .site("kytheos.net");
    let r = block_on(scan("kytheos.com", &dns, 10_000));
    assert_eq!(r.errors, 1);
    assert!(r.incomplete);
    assert!(r.findings.iter().all(|f| f.domain != "kytheos.net"));
}

#[test]
fn ipv6_only_site_is_a_website() {
    let dns = FakeDns::default()
        .site6("kytheos.io")
        .mail("kytheos.io", "0 .");
    let r = block_on(scan("kytheos.com", &dns, 10_000));
    let f = r
        .findings
        .iter()
        .find(|f| f.domain == "kytheos.io")
        .unwrap_or_else(|| panic!("finding"));
    assert!(f.website);
    assert!(!f.mail);
    assert_eq!(f.risk, Risk::Medium);
    assert!(f.evidence.iter().any(|e| e.starts_with("AAAA ")));
}

#[test]
fn budget_holds_with_three_lookups_per_candidate() {
    // Every candidate registered with no A record costs the full three.
    let mut dns = FakeDns::default();
    for c in crate::candidates("kytheos.com") {
        dns = dns.parked(&c.domain);
    }
    let r = block_on(scan("kytheos.com", &dns, 31));
    assert!(dns.queries.get() <= 31, "spent {}", dns.queries.get());
    assert_eq!(r.checked, 10);
}

#[test]
fn long_brand_names_page_past_forty() {
    // A 60 letter label gives more than 600 candidates: more than 40 pages of 15.
    let d = "yhfbtafowgaefgoejlafqwqajkovdfihmcnacvufgqgluqdsgnhjgywufsva.com";
    let total = crate::candidates(d).len();
    let dns = FakeDns::default();
    let mut page = Some(0);
    let mut checked = 0;
    let mut last = 0;
    while let Some(p) = page {
        let r = block_on(scan_page(d, &dns, p, 15));
        checked += r.checked;
        last = p;
        page = r.next_page;
    }
    assert!(last >= 40, "{last}");
    assert_eq!(checked, total);
}

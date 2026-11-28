use super::*;
use crate::rdap::{days_from_civil, Bootstrap};
use futures::executor::block_on;
use kytheos_core::net::{DnsAnswer, HttpResponse, NetError};
use std::cell::RefCell;
use std::collections::HashMap;

/// DNS: names in `a` exist (with those A records); everything else is NXDOMAIN.
#[derive(Default)]
pub(crate) struct FakeDns {
    pub a: HashMap<String, Vec<String>>,
    pub fail: Vec<String>,
}

impl Resolver for FakeDns {
    async fn query(&self, name: &str, rtype: RecordType) -> Result<DnsAnswer, NetError> {
        if self.fail.iter().any(|f| f == name) {
            return Err(NetError::Timeout);
        }
        Ok(match self.a.get(name) {
            Some(r) if rtype == RecordType::A => DnsAnswer {
                status: DnsStatus::NoError,
                records: r.clone(),
                authenticated: false,
            },
            Some(_) => DnsAnswer::empty(DnsStatus::NoError),
            None => DnsAnswer::empty(DnsStatus::NxDomain),
        })
    }
}

/// HTTP: canned answers by exact URL; anything else fails. Records every URL asked for.
#[derive(Default)]
pub(crate) struct FakeHttp {
    pub answers: HashMap<String, HttpResponse>,
    pub asked: RefCell<Vec<String>>,
}

impl FakeHttp {
    pub fn redirect(mut self, from: &str, to: &str) -> Self {
        self.answers.insert(
            from.into(),
            HttpResponse {
                status: 301,
                headers: vec![("location".into(), to.into())],
                body: String::new(),
            },
        );
        self
    }
    pub fn rdap(mut self, url: &str, date: &str) -> Self {
        self.answers.insert(
            url.into(),
            HttpResponse {
                status: 200,
                headers: vec![],
                body: format!(
                    r#"{{"events":[{{"eventAction":"registration","eventDate":"{date}T00:00:00Z"}}]}}"#
                ),
            },
        );
        self
    }
}

impl Http for FakeHttp {
    async fn get(&self, url: &str, _headers: &[(&str, &str)]) -> Result<HttpResponse, NetError> {
        self.asked.borrow_mut().push(url.to_string());
        self.answers
            .get(url)
            .cloned()
            .ok_or_else(|| NetError::Connect("no route".into()))
    }
}

pub(crate) fn bootstrap() -> Bootstrap {
    Bootstrap::parse(
        r#"{"services": [
            [["com", "net"], ["https://rdap.test/com/"]],
            [["xyz", "top"], ["https://rdap.test/xyz/"]],
            [["in"], ["https://rdap.test/in/"]]
        ]}"#,
    )
    .unwrap_or_default()
}

/// 7 October 2026, noon UTC.
pub(crate) fn now() -> i64 {
    days_from_civil(2026, 10, 7) * 86_400 + 43_200
}

fn run(input: &str, dns: &FakeDns, http: &FakeHttp) -> LinkResult {
    let b = bootstrap();
    let env = Env {
        dns,
        http,
        rdap: Some(&b),
        now_unix: now(),
    };
    match block_on(check_link(input, &env)) {
        Ok(r) => r,
        Err(e) => panic!("{input}: {e}"),
    }
}

fn site(names: &[&str]) -> FakeDns {
    let mut d = FakeDns::default();
    for n in names {
        d.a.insert((*n).into(), vec!["203.0.113.9".into()]);
    }
    d
}

fn check<'a>(r: &'a LinkResult, id: &str) -> &'a Check {
    r.checks.iter().find(|c| c.id == id).unwrap_or_else(|| {
        panic!(
            "no {id} in {:?}",
            r.checks.iter().map(|c| &c.id).collect::<Vec<_>>()
        )
    })
}

#[test]
fn parses_what_people_paste() {
    assert_eq!(
        parse("example.com/x").map(|u| u.to_string()),
        Ok("https://example.com/x".into())
    );
    assert_eq!(
        parse(" <HTTP://Example.COM> ").map(|u| u.to_string()),
        Ok("http://example.com/".into())
    );
    assert_eq!(parse(""), Err(LinkError::Empty));
    assert_eq!(parse("hello"), Err(LinkError::NotALink));
    assert_eq!(
        parse("mailto:a@b.com"),
        Err(LinkError::UnsupportedScheme("mailto".into()))
    );
    assert_eq!(
        parse("ftp://example.com"),
        Err(LinkError::UnsupportedScheme("ftp".into()))
    );
    assert!(parse("www.example.com:8080/x").is_ok());
    assert!(parse(&"a".repeat(MAX_LINK_CHARS + 1)).is_err());
}

#[test]
fn fake_bank_page_is_high_risk() {
    let dns = site(&["hdfc-kyc.top"]);
    let http = FakeHttp::default().rdap("https://rdap.test/xyz/domain/hdfc-kyc.top", "2026-10-01");
    let r = run("http://hdfc-kyc.top/update", &dns, &http);
    assert_eq!(r.verdict, Verdict::HighRisk);
    assert!(!r.incomplete);
    let brand = check(&r, "link.brand");
    assert_eq!(brand.status, Status::Fail);
    assert!(brand.summary.contains("HDFC Bank"), "{}", brand.summary);
    let age = check(&r, "link.age");
    assert_eq!(age.status, Status::Fail);
    assert!(age.summary.contains("6 days ago"), "{}", age.summary);
    // Minor observations are notes, not warnings.
    assert_eq!(check(&r, "link.http").status, Status::Info);
    // Failures come first.
    assert_eq!(r.checks[0].status, Status::Fail);
}

#[test]
fn official_address_is_not_flagged_and_costs_no_lookups() {
    let dns = FakeDns::default();
    let http = FakeHttp::default();
    let r = run("https://netbanking.hdfcbank.com/netbanking/", &dns, &http);
    assert_eq!(r.verdict, Verdict::NoWarningSigns);
    assert_eq!(check(&r, "link.brand").status, Status::Pass);
    assert!(http.asked.borrow().is_empty());
    let r = run("https://www.onlinesbi.sbi/", &dns, &http);
    assert_eq!(r.verdict, Verdict::NoWarningSigns);
    let r = run("https://www.sbi.bank.in/", &dns, &http);
    assert!(check(&r, "link.brand").summary.contains(".bank.in"));
}

#[test]
fn ordinary_old_site_has_no_warning_signs() {
    let dns = site(&["example.com"]);
    let http = FakeHttp::default().rdap("https://rdap.test/com/domain/example.com", "1995-08-14");
    let r = run("https://example.com/", &dns, &http);
    assert_eq!(r.verdict, Verdict::NoWarningSigns);
    assert!(!r.incomplete);
    let age = check(&r, "link.age");
    assert_eq!(age.status, Status::Pass);
    assert!(
        age.summary.contains("about 31 years ago"),
        "{}",
        age.summary
    );
}

#[test]
fn tricks_in_the_address() {
    let dns = FakeDns::default();
    let http = FakeHttp::default();
    let r = run("https://www.paypal.com@203.0.113.5/login", &dns, &http);
    assert_eq!(check(&r, "link.userinfo").status, Status::Fail);
    assert_eq!(check(&r, "link.ip").status, Status::Fail);
    assert_eq!(r.verdict, Verdict::HighRisk);

    let r = run("https://update.example.org/app/sbi-yono.apk", &dns, &http);
    assert_eq!(check(&r, "link.file").status, Status::Fail);

    let r = run("javascript:alert(1)", &dns, &http);
    assert_eq!(check(&r, "link.scheme").severity, Severity::Critical);
    assert!(http.asked.borrow().is_empty());
}

#[test]
fn brand_as_subdomain() {
    let dns = site(&["sbi.co.in.kyc-verify.xyz"]);
    let http = FakeHttp::default();
    let r = run("https://sbi.co.in.kyc-verify.xyz/", &dns, &http);
    let b = check(&r, "link.brand");
    assert_eq!(b.status, Status::Fail);
    assert!(b.summary.contains("kyc-verify.xyz"), "{}", b.summary);
    // RDAP failed in the fake: counted as not checked, never as a pass.
    assert_eq!(check(&r, "link.age").status, Status::Error);
    assert!(r.incomplete);
    assert_eq!(r.verdict, Verdict::HighRisk);
}

#[test]
fn foreign_letters() {
    let dns = FakeDns::default();
    let http = FakeHttp::default();
    // "pаypal" with a Cyrillic а.
    let r = run("https://pаypal.com/", &dns, &http);
    assert!(r.host.starts_with("xn--"), "{}", r.host);
    assert_eq!(r.host_unicode.as_deref(), Some("pаypal.com"));
    assert_eq!(check(&r, "link.script").status, Status::Fail);
    assert_eq!(check(&r, "link.brand").severity, Severity::Critical);
    // A genuine name in another script is only informational.
    let r = run("https://भारत.example/", &dns, &http);
    assert_eq!(check(&r, "link.script").status, Status::Info);
}

#[test]
fn short_links_are_expanded_through_shorteners_only() {
    let dns = site(&["icici-rewards.xyz"]);
    let http = FakeHttp::default()
        .redirect("https://bit.ly/abc", "https://tinyurl.com/xyz")
        .redirect("https://tinyurl.com/xyz", "https://icici-rewards.xyz/claim")
        .rdap(
            "https://rdap.test/xyz/domain/icici-rewards.xyz",
            "2026-09-30",
        );
    let r = run("bit.ly/abc", &dns, &http);
    assert_eq!(
        r.destination.as_deref(),
        Some("https://icici-rewards.xyz/claim")
    );
    assert_eq!(r.host, "icici-rewards.xyz");
    let s = check(&r, "link.shortener");
    assert_eq!(s.status, Status::Info);
    assert_eq!(s.evidence.len(), 3);
    assert_eq!(r.verdict, Verdict::HighRisk);
    // The destination itself was never fetched.
    assert!(!http
        .asked
        .borrow()
        .iter()
        .any(|u| u.contains("icici-rewards.xyz/claim")));
}

#[test]
fn a_silent_shortener_is_not_checked_not_passed() {
    let dns = FakeDns::default();
    let http = FakeHttp::default();
    let r = run("https://bit.ly/zzz", &dns, &http);
    assert_eq!(check(&r, "link.shortener").status, Status::Error);
    assert!(r.incomplete);
    assert!(r.destination.is_none());
}

#[test]
fn dead_and_unknown_domains() {
    let dns = FakeDns::default();
    let http = FakeHttp::default();
    let r = run("https://gone-site.com/", &dns, &http);
    assert!(check(&r, "link.dns").summary.contains("does not exist"));
    // No RDAP lookup for a name that does not exist.
    assert!(http.asked.borrow().is_empty());

    let dns = site(&["shop.ae"]);
    let r = run("https://shop.ae/", &dns, &http);
    let age = check(&r, "link.age");
    assert_eq!(age.status, Status::Info);
    assert!(age.summary.contains(".ae"));
}

#[test]
fn dns_failure_is_an_error() {
    let dns = FakeDns {
        fail: vec!["flaky.com".into()],
        ..Default::default()
    };
    let http = FakeHttp::default().rdap("https://rdap.test/com/domain/flaky.com", "2010-01-01");
    let r = run("https://flaky.com/", &dns, &http);
    assert_eq!(check(&r, "link.dns").status, Status::Error);
    assert!(r.incomplete);
}

#[test]
fn missing_bootstrap_marks_age_not_checked() {
    let dns = site(&["example.com"]);
    let http = FakeHttp::default();
    let env = Env {
        dns: &dns,
        http: &http,
        rdap: None,
        now_unix: now(),
    };
    let r = block_on(check_link("https://example.com", &env)).map_err(|e| e.to_string());
    let r = r.unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(check(&r, "link.age").status, Status::Error);
    assert!(r.incomplete);
}

#[test]
fn network_cost_is_bounded() {
    let dns = site(&["new-site.com"]);
    let http = FakeHttp::default()
        .redirect("https://bit.ly/1", "https://bit.ly/2")
        .redirect("https://bit.ly/2", "https://bit.ly/3")
        .redirect("https://bit.ly/3", "https://bit.ly/4")
        .redirect("https://bit.ly/4", "https://new-site.com/");
    let r = run("https://bit.ly/1", &dns, &http);
    // Three hops is the limit: the chain is reported, not followed further.
    assert_eq!(check(&r, "link.shortener").status, Status::Warn);
    assert_eq!(http.asked.borrow().len(), MAX_HOPS);
    const { assert!(MAX_HOPS + 4 <= MAX_LINK_REQUESTS) };
}

#[test]
fn result_serialises() {
    let dns = FakeDns::default();
    let http = FakeHttp::default();
    let r = run("javascript:void(0)", &dns, &http);
    let json = serde_json::to_string(&r).unwrap_or_default();
    assert!(json.contains("\"verdict\":\"high_risk\""), "{json}");
    assert!(json.contains("\"kind\":\"guardian_link\""));
}

#[test]
fn hosting_platforms_are_never_official() {
    let dns = site(&["evil-bucket.s3.ap-south-1.amazonaws.com", "sbi-kyc.web.app"]);
    let http = FakeHttp::default();
    let r = run(
        "https://evil-bucket.s3.ap-south-1.amazonaws.com/login.html",
        &dns,
        &http,
    );
    assert_eq!(check(&r, "link.hosting").status, Status::Info);
    assert!(r
        .checks
        .iter()
        .all(|c| !c.summary.contains("own addresses")));
    // The platform's age is not the page's age: no RDAP lookup.
    assert!(r.checks.iter().all(|c| c.id != "link.age"));
    assert!(http.asked.borrow().is_empty());

    // The customer chosen part is checked for brand imitation.
    let r = run("https://sbi-kyc.web.app/", &dns, &http);
    let b = check(&r, "link.brand");
    assert_eq!(b.status, Status::Fail);
    assert!(b.summary.contains("State Bank of India"), "{}", b.summary);
    assert_eq!(r.verdict, Verdict::HighRisk);
}

#[test]
fn an_old_http_site_is_not_flagged_as_suspicious() {
    let dns = site(&["example.com"]);
    let http = FakeHttp::default().rdap("https://rdap.test/com/domain/example.com", "1995-08-14");
    let r = run("http://example.com/", &dns, &http);
    assert_eq!(r.verdict, Verdict::NoWarningSigns);
    assert!(r.checks.iter().all(|c| c.status != Status::Warn));
}

#[test]
fn look_alikes_in_any_script() {
    let dns = FakeDns::default();
    let http = FakeHttp::default();
    // Greek rho in place of p.
    let r = run("https://ρaypal.com/", &dns, &http);
    let s = check(&r, "link.script");
    assert_eq!(s.status, Status::Fail);
    assert!(s.summary.contains("Greek and Latin"), "{}", s.summary);
    let b = check(&r, "link.brand");
    assert_eq!(b.severity, Severity::Critical);
    assert!(b.summary.contains("PayPal"));
    // Armenian օ in place of o.
    let r = run("https://gօօgle.com/", &dns, &http);
    let b = check(&r, "link.brand");
    assert_eq!(b.status, Status::Fail);
    assert!(b.summary.contains("Google"), "{}", b.summary);
    assert_eq!(r.verdict, Verdict::HighRisk);
}

#[test]
fn genuine_names_in_other_languages_are_not_flagged() {
    let dns = FakeDns::default();
    let http = FakeHttp::default();
    for (link, script) in [
        ("https://例え.jp/", "Han"),
        ("https://مثال.example/", "Arabic"),
        ("https://пример.example/", "Cyrillic"),
        ("https://ドメイン名例.jp/", "Katakana"),
    ] {
        let r = run(link, &dns, &http);
        let s = check(&r, "link.script");
        assert_eq!(s.status, Status::Info, "{link}: {}", s.summary);
        assert!(s.summary.contains(script), "{link}: {}", s.summary);
        assert_ne!(r.verdict, Verdict::HighRisk, "{link}");
    }
}

#[test]
fn regional_sites_of_global_brands() {
    let dns = FakeDns::default();
    let http = FakeHttp::default();
    // Listed regional sites are the brand's own.
    let r = run("https://www.hsbc.com.sg/", &dns, &http);
    assert_eq!(check(&r, "link.brand").status, Status::Pass);
    // An unlisted country site with the exact name is a warning, not a verdict.
    let r = run("https://www.hsbc.com.ph/", &dns, &http);
    let b = check(&r, "link.brand");
    assert_eq!(b.status, Status::Warn);
    assert!(b.summary.contains("regional"), "{}", b.summary);
    assert_eq!(r.verdict, Verdict::Suspicious);
    // A generic ending stays high risk.
    let r = run("https://hsbc.top/", &dns, &http);
    assert_eq!(check(&r, "link.brand").status, Status::Fail);
    assert_eq!(r.verdict, Verdict::HighRisk);
}
